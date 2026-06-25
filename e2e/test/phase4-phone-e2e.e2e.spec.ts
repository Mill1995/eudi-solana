import { readFileSync } from "node:fs";

import { holderKeyHash } from "@eudi/adapter-solana";
import { deriveCommitment } from "@eudi/proof-core";
import { extractKbJwt, presentationToEnvelope, recomputeSdHash } from "@eudi/signer-credo";
import {
  Connection,
  Keypair,
  LAMPORTS_PER_SOL,
  PublicKey,
  sendAndConfirmTransaction,
  Transaction,
} from "@solana/web3.js";
import { beforeAll, describe, expect, it } from "vitest";

import { buildGateInstructions } from "../src/gate-tx";
import {
  bootstrapTrustedHolder,
  ensureGateConfig,
  fixtureAttestationInputs,
  loadAdminKeypair,
  resolveGateProgramId,
} from "../src/registry-setup";

// Phase-4 e2e (P4-T02): the captured real-phone presentation flows through the Phase-2 hardened
// pipeline unchanged — off-chain SD-JWT validation parity (sd_hash, aud, nonce; the EU hosted
// verifier accepted it at capture — see fixture `verifierBaseUrl` / `capturedAt`) AND the on-chain
// gate on a live solana-test-validator. Mirrors phase2-real-flow.e2e.spec.ts (P2-T19) but substitutes
// the phone fixture + `presentationToEnvelope` for live CredoSigner / `presentOverChallenge`, and
// `ensureGateConfig(fixture.aud)` for the self-hosted verifier's `https://verifier.eudi.example`.
// The one-time nonce is fixed in the fixture — run on a FRESH validator (`solana-test-validator
// --reset`) before this file; replay coverage is the second test and depends on the first.
// Expired-negative coverage stays on phase2-real-flow (a new phone capture would be needed to sign a
// past-expiry commitment). Run:
//   anchor build && anchor keys sync
//   solana-test-validator --reset
//   anchor deploy
//   pnpm --filter @eudi/e2e exec vitest run phase4-phone-e2e

const RPC_URL = process.env["SOLANA_RPC_URL"] ?? "http://127.0.0.1:8899";

/** GateError custom codes (offset 6000): NonceConsumed = variant 3. */
const NONCE_CONSUMED_CODE = 6003;

interface PhoneFixture {
  readonly capturedAt: string;
  readonly verifierBaseUrl: string;
  readonly aud: string;
  readonly commitment: string;
  readonly expiry: number;
  readonly actionTagHex: string;
  readonly freshnessRandomHex: string;
  readonly agentSecretKey: number[];
  readonly compact: string;
}
const FIXTURE_URL = new URL("./fixtures/phone-presentation.json", import.meta.url);
const fixture = JSON.parse(readFileSync(FIXTURE_URL, "utf8")) as PhoneFixture;

const hex = (s: string): Uint8Array => Uint8Array.from(Buffer.from(s, "hex"));

describe.sequential("Phase 4 e2e: real-phone presentation passes the hardened pipeline (P4-T02)", () => {
  const connection = new Connection(RPC_URL, "confirmed");
  const agent = Keypair.fromSecretKey(Uint8Array.from(fixture.agentSecretKey));
  const actionTag = hex(fixture.actionTagHex);
  const freshnessRandom = hex(fixture.freshnessRandomHex);
  const expiry = fixture.expiry;
  const envelope = presentationToEnvelope(fixture.compact, { expiry });
  let programId: PublicKey;
  let issuerId: Uint8Array;

  async function fund(pubkey: PublicKey): Promise<void> {
    const signature = await connection.requestAirdrop(pubkey, LAMPORTS_PER_SOL);
    const blockhash = await connection.getLatestBlockhash();
    await connection.confirmTransaction({ signature, ...blockhash }, "confirmed");
  }

  beforeAll(async () => {
    try {
      await connection.getVersion();
    } catch (cause) {
      throw new Error(
        `No solana-test-validator reachable at ${RPC_URL}. Start one with \`solana-test-validator --reset\`.`,
        { cause },
      );
    }
    programId = resolveGateProgramId();

    const inputs = fixtureAttestationInputs(fixture.compact);
    issuerId = inputs.issuerId;
    const gateHolderHash = holderKeyHash(envelope.pubkeyCompressed);
    if (Buffer.compare(Buffer.from(gateHolderHash), Buffer.from(inputs.holderKeyHash)) !== 0) {
      throw new Error("phone cnf key ≠ attested holder key — attest_holder and the gate disagree");
    }

    const admin = loadAdminKeypair();
    await fund(agent.publicKey);
    await fund(admin.publicKey);
    await ensureGateConfig({ connection, programId, admin, expectedAud: fixture.aud });
    await bootstrapTrustedHolder({
      connection,
      programId,
      admin,
      issuerId,
      holderKeyHash: inputs.holderKeyHash,
    });
  });

  it("off-chain pipeline parity holds and the gate accepts the bound KB-JWT", async () => {
    const commitment = deriveCommitment({
      solanaPubkey: agent.publicKey.toBytes(),
      actionTag,
      freshnessRandom,
      expiry,
    });
    expect(commitment).toBe(fixture.commitment);

    // Off-chain hemisphere (ADR-0006): the EU hosted verifier validated this presentation at
    // capture; offline parity asserts the same checks the hardened pipeline relies on.
    const kbJwt = extractKbJwt(fixture.compact);
    expect(kbJwt.payload.aud).toBe(fixture.aud);
    expect(kbJwt.payload.nonce).toBe(commitment);
    expect(recomputeSdHash(fixture.compact)).toBe(kbJwt.payload.sd_hash);

    // On-chain hemisphere: the SAME commitment binds the KB-JWT; the gate accepts it on the validator.
    const [precompileIx, gateIx] = buildGateInstructions({
      programId,
      boundPubkey: agent.publicKey,
      signer: agent.publicKey,
      envelope,
      actionTag,
      freshnessRandom,
      expiry,
      issuerId,
    });
    const signature = await sendAndConfirmTransaction(
      connection,
      new Transaction().add(precompileIx).add(gateIx),
      [agent],
    );
    expect(typeof signature).toBe("string");
  });

  it("replaying the consumed nonce reverts with GateError::NonceConsumed", async () => {
    const [precompileIx, gateIx] = buildGateInstructions({
      programId,
      boundPubkey: agent.publicKey,
      signer: agent.publicKey,
      envelope,
      actionTag,
      freshnessRandom,
      expiry,
      issuerId,
    });
    const replay = new Transaction().add(precompileIx).add(gateIx);
    replay.feePayer = agent.publicKey;
    replay.recentBlockhash = (await connection.getLatestBlockhash()).blockhash;
    const { value } = await connection.simulateTransaction(replay, [agent]);
    expect(value.err).not.toBeNull();
    expect(JSON.stringify(value.err)).toMatch(
      new RegExp(`"Custom":\\s*${NONCE_CONSUMED_CODE}`, "u"),
    );
  });
});
