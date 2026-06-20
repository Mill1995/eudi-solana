import { SECP256R1_PROGRAM_ID, SolanaAdapter } from "@eudi/adapter-solana";
import { MockSigner } from "@eudi/signer-mock";
import {
  Connection,
  Keypair,
  LAMPORTS_PER_SOL,
  PublicKey,
  sendAndConfirmTransaction,
  Transaction,
  TransactionInstruction,
} from "@solana/web3.js";
import { beforeAll, describe, expect, it } from "vitest";

// Phase-0 e2e (P0-T10): the SAME mock -> adapter pipeline the litesvm tests cover, but against
// a REAL solana-test-validator — proving real-runtime parity. Start a validator first:
//   solana-test-validator        (RPC at http://127.0.0.1:8899)
// then: pnpm --filter @eudi/e2e test
//
// The litesvm gate already pins the exact rejection (PrecompileError::InvalidSignature); here we
// assert the observable parity: a valid mock-signed precompile tx is accepted, a one-bit-tampered
// one is rejected by the real runtime.

const RPC_URL = process.env["SOLANA_RPC_URL"] ?? "http://127.0.0.1:8899";
const SECP_PROGRAM = new PublicKey(SECP256R1_PROGRAM_ID);
const CHALLENGE = "sU_KScuserCj-7bHIZ3HkP6isRTlGid56Q__veqWP7A";

// The same 32-byte test scalar the litesvm + signer suites use. Test-only; never a real key.
const TEST_SK = new Uint8Array([
  0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01,
  0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x20,
]);

function precompileTransaction(feePayer: PublicKey, data: Uint8Array): Transaction {
  const instruction = new TransactionInstruction({
    programId: SECP_PROGRAM,
    keys: [],
    data: Buffer.from(data),
  });
  const transaction = new Transaction().add(instruction);
  transaction.feePayer = feePayer;
  return transaction;
}

describe("Phase 0 e2e: secp256r1 precompile parity on a real validator", () => {
  const connection = new Connection(RPC_URL, "confirmed");
  const payer = Keypair.generate();
  const adapter = new SolanaAdapter();

  beforeAll(async () => {
    try {
      await connection.getVersion();
    } catch (cause) {
      throw new Error(
        `No solana-test-validator reachable at ${RPC_URL}. Start one with \`solana-test-validator\`.`,
        { cause },
      );
    }
    const airdrop = await connection.requestAirdrop(payer.publicKey, LAMPORTS_PER_SOL);
    const blockhash = await connection.getLatestBlockhash();
    await connection.confirmTransaction({ signature: airdrop, ...blockhash }, "confirmed");
  });

  it("accepts a valid mock-signed precompile transaction", async () => {
    const envelope = await new MockSigner(TEST_SK).produceProof(CHALLENGE);
    const { payload } = await adapter.bind(envelope);
    const signature = await sendAndConfirmTransaction(
      connection,
      precompileTransaction(payer.publicKey, payload),
      [payer],
    );
    expect(typeof signature).toBe("string");
  });

  it("rejects a tampered signature with the precompile InvalidSignature error (litesvm parity)", async () => {
    // The valid case above shares this EXACT setup (key, message, payer, validator) and is accepted,
    // so the precompile is active and the harness is sound. Here only one signature byte differs.
    const envelope = await new MockSigner(TEST_SK).produceProof(CHALLENGE);
    const tampered = Uint8Array.from(envelope.signature);
    tampered[10] = (tampered[10] ?? 0) ^ 0x01;
    const { payload } = await adapter.bind({ ...envelope, signature: tampered });
    const tx = precompileTransaction(payer.publicKey, payload);
    tx.recentBlockhash = (await connection.getLatestBlockhash()).blockhash;

    // Simulate (sigVerify on, via signers) so the runtime returns the STRUCTURED transaction error.
    const { value } = await connection.simulateTransaction(tx, [payer]);

    // Custom code 2 == PrecompileError::InvalidSignature — the exact variant the litesvm twin pins
    // as InstructionError(0, Custom(2)). Asserting the specific code (not merely "rejected") also
    // makes the SIMD-0075-active assumption self-checking: an inactive precompile, a structural
    // error (Custom 3/4), or a setup problem would NOT carry Custom(2).
    expect(value.err).not.toBeNull();
    expect(JSON.stringify(value.err)).toMatch(/"Custom":\s*2/u);
  });
});
