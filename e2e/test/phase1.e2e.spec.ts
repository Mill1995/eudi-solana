import { readFileSync } from "node:fs";

import { holderKeyHash } from "@eudi/adapter-solana";
import { deriveCommitment } from "@eudi/proof-core";
import { type CredoHolder, CredoSigner, createCredoHolder } from "@eudi/signer-credo";
import {
  Connection,
  Keypair,
  LAMPORTS_PER_SOL,
  PublicKey,
  sendAndConfirmTransaction,
  Transaction,
  type TransactionInstruction,
} from "@solana/web3.js";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { buildGateInstructions } from "../src/gate-tx";
import {
  bootstrapTrustedHolder,
  ensureGateConfig,
  fixtureAttestationInputs,
  gateIssuedAt,
  loadAdminKeypair,
  resolveGateProgramId,
} from "../src/registry-setup";

// Phase-1 e2e (P1-T08), the tracer-bullet acceptance: a genuine Credo-emitted SD-JWT VC KB-JWT,
// bound to a Solana account via the folded commitment, gates a real transaction on a live
// solana-test-validator. Unlike the Phase-0 e2e (native precompile only), this DEPLOYS the
// eudi-gate program. Run, with the toolchain installed (Solana 4.0.3 + Anchor 1.0.2):
//   anchor build && anchor keys sync      # first build; writes the real program id into the IDL
//   solana-test-validator                 # RPC at http://127.0.0.1:8899
//   anchor deploy                         # deploy eudi-gate to localnet (the deployer = the admin)
//   pnpm --filter @eudi/e2e test          # then run this
// Since the condition-7 issuer trust landed (P2-T07 + the F3 cascade), the gate tx is 6 accounts and
// requires the holder to be attested as rooted in a trusted issuer — so this now bootstraps the
// on-chain trust anchor (init registry → add issuer → attest holder, admin = the upgrade authority)
// before gating, via the shared @eudi/agent off-chain bridge. This closes the ISSUE-0004 breakage
// (the spec previously built the stale 4-account tx). The 6 on-chain conditions + the SPECIFIC
// GateError variants are pinned in litesvm (tests/gate/tests/phase2_*.rs); here we assert observable
// real-runtime parity.

const RPC_URL = process.env["SOLANA_RPC_URL"] ?? "http://127.0.0.1:8899";
const AUDIENCE = "https://verifier.eudi.example";

/** GateError::SignerMismatch — variant 0, so Anchor's custom error code is 6000 (offset 6000). */
const SIGNER_MISMATCH_CODE = 6000;

// The real EU PID fixture lives in signer-credo (single source of truth); read it directly.
interface EudiFixture {
  readonly holderSeed: string;
  readonly compact: string;
}
const FIXTURE_URL = new URL(
  "../../packages/signer-credo/test/fixtures/eudi-sdjwt-vc.json",
  import.meta.url,
);
const fixture = JSON.parse(readFileSync(FIXTURE_URL, "utf8")) as EudiFixture;

describe("Phase 1 e2e: a genuine KB-JWT gates a Solana action on a real validator", () => {
  const connection = new Connection(RPC_URL, "confirmed");
  const agent = Keypair.generate();
  const attacker = Keypair.generate();
  const actionTag = new Uint8Array(32).fill(0xa1);
  const freshnessRandom = new Uint8Array(32).fill(0xf0);
  const expiry = 1_900_000_000;
  let programId: PublicKey;
  let holder: CredoHolder;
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
    holder = await createCredoHolder({
      deviceKeySeed: new TextEncoder().encode(fixture.holderSeed),
    });

    // Off-chain (Option A): verify the issuer + derive the gate's condition-7 ids from the credential.
    const inputs = fixtureAttestationInputs(fixture.compact);
    issuerId = inputs.issuerId;
    // The holder the gate sees (its device key) must hash to what we attest, else condition 7 disagrees.
    const gateHolderHash = holderKeyHash(holder.publicKeyCompressed);
    if (Buffer.compare(Buffer.from(gateHolderHash), Buffer.from(inputs.holderKeyHash)) !== 0) {
      throw new Error(
        "holder device key ≠ credential cnf key — attest_holder and the gate disagree",
      );
    }

    const admin = loadAdminKeypair();
    await fund(agent.publicKey);
    await fund(attacker.publicKey);
    await fund(admin.publicKey);
    await ensureGateConfig({ connection, programId, admin, expectedAud: AUDIENCE });
    await bootstrapTrustedHolder({
      connection,
      programId,
      admin,
      issuerId,
      holderKeyHash: inputs.holderKeyHash,
    });
  });

  afterAll(async () => {
    await holder.shutdown();
  });

  /** A real KB-JWT bound to `boundPubkey`, packed into the precompile + 6-account gate instructions. */
  async function gateInstructions(
    boundPubkey: PublicKey,
    signer: PublicKey,
  ): Promise<[TransactionInstruction, TransactionInstruction]> {
    const solanaPubkey = boundPubkey.toBytes();
    const commitment = deriveCommitment({ solanaPubkey, actionTag, freshnessRandom, expiry });
    const envelope = await new CredoSigner({
      holder,
      compactSdJwtVc: fixture.compact,
      audience: AUDIENCE,
      issuedAt: await gateIssuedAt(connection),
    }).produceProof(commitment);
    return buildGateInstructions({
      programId,
      boundPubkey,
      signer,
      envelope,
      actionTag,
      freshnessRandom,
      expiry,
      issuerId,
    });
  }

  it("accepts a transaction whose bound pubkey is the actual tx signer", async () => {
    const [precompileIx, gateIx] = await gateInstructions(agent.publicKey, agent.publicKey);
    const tx = new Transaction().add(precompileIx).add(gateIx);
    const signature = await sendAndConfirmTransaction(connection, tx, [agent]);
    expect(typeof signature).toBe("string");
  });

  it("rejects a presentation carried by a different signer (GateError::SignerMismatch)", async () => {
    // Same presentation bound to the agent, but the gate's signer account + tx signer is the
    // attacker — condition 2 (commitment) still passes, condition 3 (signer binding) must fail.
    const [precompileIx, gateIx] = await gateInstructions(agent.publicKey, attacker.publicKey);
    const tx = new Transaction().add(precompileIx).add(gateIx);
    tx.feePayer = attacker.publicKey;
    tx.recentBlockhash = (await connection.getLatestBlockhash()).blockhash;
    const { value } = await connection.simulateTransaction(tx, [attacker]);
    expect(value.err).not.toBeNull();
    expect(JSON.stringify(value.err)).toMatch(
      new RegExp(`"Custom":\\s*${SIGNER_MISMATCH_CODE}`, "u"),
    );
  });
});
