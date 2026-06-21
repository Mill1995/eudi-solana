import { readFileSync } from "node:fs";

import {
  buildSecp256r1InstructionData,
  buildVerifyBoundPresentationData,
  SECP256R1_PROGRAM_ID,
} from "@eudi/adapter-solana";
import { deriveCommitment } from "@eudi/proof-core";
import type { ProofEnvelope } from "@eudi/proof-core";
import { type CredoHolder, CredoSigner, createCredoHolder } from "@eudi/signer-credo";
import {
  Connection,
  Keypair,
  LAMPORTS_PER_SOL,
  PublicKey,
  sendAndConfirmTransaction,
  SystemProgram,
  SYSVAR_INSTRUCTIONS_PUBKEY,
  Transaction,
  TransactionInstruction,
} from "@solana/web3.js";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

// Phase-1 e2e (P1-T08), the tracer-bullet acceptance: a genuine Credo-emitted SD-JWT VC KB-JWT,
// bound to a Solana account via the folded commitment, gates a real transaction on a live
// solana-test-validator. Unlike the Phase-0 e2e (native precompile only), this DEPLOYS the
// eudi-gate program. Run, with the toolchain installed (Solana 4.0.3 + Anchor 1.0.2):
//   anchor build && anchor keys sync      # first build; writes the real program id into the IDL
//   solana-test-validator                 # RPC at http://127.0.0.1:8899
//   anchor deploy                         # deploy eudi-gate to localnet
//   pnpm --filter @eudi/e2e test          # then run this
// The litesvm gate (phase1_gate_happy.rs, phase1_signer_binding.rs) already pins conditions 2 & 3
// and the SPECIFIC GateError variants; here we assert observable real-runtime parity.

const RPC_URL = process.env["SOLANA_RPC_URL"] ?? "http://127.0.0.1:8899";
const SECP_PROGRAM = new PublicKey(SECP256R1_PROGRAM_ID);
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

/** The gate program id: env override, else the Anchor-generated IDL `address` (post keys-sync). */
function gateProgramId(): PublicKey {
  const fromEnv = process.env["EUDI_GATE_PROGRAM_ID"];
  if (fromEnv !== undefined && fromEnv !== "") return new PublicKey(fromEnv);
  const idlUrl = new URL("../../target/idl/eudi_gate.json", import.meta.url);
  let address: string | undefined;
  try {
    address = (JSON.parse(readFileSync(idlUrl, "utf8")) as { address?: string }).address;
  } catch (cause) {
    throw new Error(
      "Cannot read target/idl/eudi_gate.json — run `anchor build && anchor keys sync` first, " +
        "or set EUDI_GATE_PROGRAM_ID.",
      { cause },
    );
  }
  if (address === undefined || address === "11111111111111111111111111111111") {
    throw new Error("eudi_gate program id is unset/placeholder — run `anchor keys sync` first.");
  }
  return new PublicKey(address);
}

/** The secp256r1 precompile instruction (index 0 — the gate introspects this exact index). */
function precompileInstruction(envelope: ProofEnvelope): TransactionInstruction {
  return new TransactionInstruction({
    programId: SECP_PROGRAM,
    keys: [],
    data: Buffer.from(buildSecp256r1InstructionData(envelope)),
  });
}

describe("Phase 1 e2e: a genuine KB-JWT gates a Solana action on a real validator", () => {
  const connection = new Connection(RPC_URL, "confirmed");
  const agent = Keypair.generate();
  const attacker = Keypair.generate();
  const actionTag = new Uint8Array(32).fill(0xa1);
  const freshnessRandom = new Uint8Array(32).fill(0xf0);
  const expiry = 1_900_000_000;
  let programId: PublicKey;
  let holder: CredoHolder;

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
    programId = gateProgramId();
    holder = await createCredoHolder({
      deviceKeySeed: new TextEncoder().encode(fixture.holderSeed),
    });
    await fund(agent.publicKey);
    await fund(attacker.publicKey);
  });

  afterAll(async () => {
    await holder.shutdown();
  });

  /** A real KB-JWT bound to `boundPubkey`, packed into the precompile + gate instructions. */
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
    }).produceProof(commitment);
    // The one-time nonce PDA is seeded by the 32-byte commitment digest (the value `commitment`
    // base64url-encodes); the gate creates + consumes it. Mirrors `eudi_gate::nonce::derive_nonce_pda`.
    const commitmentDigest = Buffer.from(commitment, "base64url");
    const [noncePda] = PublicKey.findProgramAddressSync(
      [Buffer.from("nonce"), commitmentDigest],
      programId,
    );
    const gateIx = new TransactionInstruction({
      programId,
      keys: [
        { pubkey: signer, isSigner: true, isWritable: true },
        { pubkey: SYSVAR_INSTRUCTIONS_PUBKEY, isSigner: false, isWritable: false },
        { pubkey: noncePda, isSigner: false, isWritable: true },
        { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
      ],
      data: Buffer.from(
        buildVerifyBoundPresentationData({ solanaPubkey, actionTag, freshnessRandom, expiry }),
      ),
    });
    return [precompileInstruction(envelope), gateIx];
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
