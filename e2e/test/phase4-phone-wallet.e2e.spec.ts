import { readFileSync } from "node:fs";

import { holderKeyHash } from "@eudi/adapter-solana";
import { deriveCommitment } from "@eudi/proof-core";
import { presentationToEnvelope } from "@eudi/signer-credo";
import {
  Connection,
  Keypair,
  LAMPORTS_PER_SOL,
  PublicKey,
  sendAndConfirmTransaction,
  Transaction,
} from "@solana/web3.js";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { buildGateInstructions } from "../src/gate-tx";
import {
  bootstrapTrustedHolder,
  ensureGateConfig,
  fixtureAttestationInputs,
  loadAdminKeypair,
  resolveGateProgramId,
} from "../src/registry-setup";

// Phase-4 e2e (P4-T01 GUARD, on-chain half): a presentation captured from a REAL EUDI Android wallet
// — presented to the EU hosted verifier, its KB-JWT signed on-device under the holder's P-256 cnf key,
// bound to a Solana action via the folded commitment nonce — gates a real transaction on a live
// solana-test-validator, with NO changes to the gate handler beyond making condition 4's audience
// admin-configurable. The fixture is produced by `pnpm --filter @eudi/e2e exec tsx
// bin/capture-phone-presentation.ts` (see that file for the wallet flow). Run, with the toolchain
// installed (Solana 4.0.3 + Anchor 1.0.2) and a FRESH validator (the captured proof is one-time-use —
// its nonce is fixed, so it gates exactly once per validator):
//   anchor build && anchor keys sync
//   solana-test-validator                         # RPC at http://127.0.0.1:8899
//   anchor deploy                                 # deployer = the gate/config admin (upgrade authority)
//   pnpm --filter @eudi/e2e exec vitest run phase4-phone-wallet
// The validator-free crypto-compatibility half (low-S P-256, nonce re-derivation, x509 aud) is
// phase4-phone-capture.spec.ts; the configurable-audience condition + its negatives are pinned in
// litesvm (tests/gate/tests/phase4_configurable_aud.rs). Here we assert observable real-runtime parity:
// the real phone proof is accepted, and its replay is rejected.

const RPC_URL = process.env["SOLANA_RPC_URL"] ?? "http://127.0.0.1:8899";

/** GateError::NonceConsumed — variant 3, so Anchor's custom error code is 6003 (offset 6000). */
const NONCE_CONSUMED_CODE = 6003;

interface PhoneFixture {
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

describe("Phase 4 e2e: a real phone-wallet presentation gates a Solana action (P4-T01)", () => {
  const connection = new Connection(RPC_URL, "confirmed");
  // The exact account the capture bound the presentation to — its key is folded into the signed nonce
  // (condition 2) and must be the tx signer (condition 3).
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
        `No solana-test-validator reachable at ${RPC_URL}. Start one with \`solana-test-validator\`.`,
        { cause },
      );
    }
    programId = resolveGateProgramId();

    // Off-chain (Option A): verify the phone credential's issuer against the EUDI PID Issuer CA root
    // (the captured wallet's PID chains to the same `PID Issuer CA - UT 02` as the Credo fixture) and
    // derive condition-7's issuer id + holder-key hash.
    const inputs = fixtureAttestationInputs(fixture.compact);
    issuerId = inputs.issuerId;
    // The holder key the gate sees (the precompile-verified cnf key in the envelope) must hash to what
    // we attest, else condition 7 disagrees.
    const gateHolderHash = holderKeyHash(envelope.pubkeyCompressed);
    if (Buffer.compare(Buffer.from(gateHolderHash), Buffer.from(inputs.holderKeyHash)) !== 0) {
      throw new Error("phone cnf key ≠ attested holder key — attest_holder and the gate disagree");
    }

    const admin = loadAdminKeypair();
    await fund(agent.publicKey);
    await fund(admin.publicKey);
    // Condition 4: point the gate's configurable audience at the real wallet's verifier client_id.
    await ensureGateConfig({ connection, programId, admin, expectedAud: fixture.aud });
    // Condition 7: bootstrap the on-chain trust anchor for the phone's holder key.
    await bootstrapTrustedHolder({
      connection,
      programId,
      admin,
      issuerId,
      holderKeyHash: inputs.holderKeyHash,
    });
  });

  afterAll(() => {
    // No live holder to shut down — the presentation was captured on-device.
  });

  it("accepts the real phone-wallet KB-JWT, gating the bound action", async () => {
    // Sanity: the commitment the gate re-derives from the bound inputs is the nonce the phone signed.
    const commitment = deriveCommitment({
      solanaPubkey: agent.publicKey.toBytes(),
      actionTag,
      freshnessRandom,
      expiry,
    });
    expect(commitment).toBe(fixture.commitment);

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
    const tx = new Transaction().add(precompileIx).add(gateIx);
    const signature = await sendAndConfirmTransaction(connection, tx, [agent]);
    expect(typeof signature).toBe("string");
  });

  it("rejects a replay of the now-consumed nonce (GateError::NonceConsumed)", async () => {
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
    const tx = new Transaction().add(precompileIx).add(gateIx);
    tx.feePayer = agent.publicKey;
    tx.recentBlockhash = (await connection.getLatestBlockhash()).blockhash;
    // The first test consumed the one-time nonce PDA, so re-running the SAME proof must revert.
    const { value } = await connection.simulateTransaction(tx, [agent]);
    expect(value.err).not.toBeNull();
    expect(JSON.stringify(value.err)).toMatch(
      new RegExp(`"Custom":\\s*${NONCE_CONSUMED_CODE}`, "u"),
    );
  });
});
