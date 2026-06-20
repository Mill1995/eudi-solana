import type { ChainAdapter, ProofEnvelope, TxArtifact } from "@eudi/proof-core";

/**
 * The SIMD-0075 secp256r1 precompile program id. A transaction that carries an instruction to
 * this program with a valid signature is verified by the runtime at the transaction level
 * (precompiles are not CPI-callable). Cross-checked against `solana_secp256r1_program::id()` in
 * the litesvm gate tests.
 */
export const SECP256R1_PROGRAM_ID = "Secp256r1SigVerify1111111111111111111111111";

/** Byte layout produced by the canonical `new_secp256r1_instruction_with_signature` builder. */
const NUM_SIGNATURES = 1;
const OFFSETS_START = 2;
// 2-byte header + one 14-byte Secp256r1SignatureOffsets block.
const DATA_START = 16;
const COMPRESSED_PUBKEY_SIZE = 33;
const SIGNATURE_SIZE = 64;
// message_data_size is encoded as a u16.
const MAX_MESSAGE_SIZE = 0xffff;
/** "this instruction" sentinel: pubkey/sig/message all live in this instruction's own data. */
const THIS_INSTRUCTION = 0xffff;

/**
 * Build the secp256r1 precompile instruction DATA for a single, self-contained signature from a
 * {@link ProofEnvelope} — byte-for-byte identical to Solana's canonical
 * `new_secp256r1_instruction_with_signature` (validated by a cross-language known-answer vector).
 *
 * Layout: `[num_signatures, 0]` then one 14-byte offsets block (7 little-endian u16:
 * signature_offset, signature_ix_index, pubkey_offset, pubkey_ix_index, message_offset,
 * message_size, message_ix_index), then the appended pubkey ‖ signature ‖ message. All index
 * fields are `0xFFFF` so the verified bytes are exactly this instruction's own appended data.
 *
 * @param envelope - the proof to bind; uses `pubkeyCompressed`, `signature`, and `rawMessage`.
 * @returns the precompile instruction data bytes.
 */
export function buildSecp256r1InstructionData(envelope: ProofEnvelope): Uint8Array {
  const { pubkeyCompressed, signature, rawMessage } = envelope;
  if (pubkeyCompressed.length !== COMPRESSED_PUBKEY_SIZE) {
    throw new RangeError(`pubkeyCompressed must be ${COMPRESSED_PUBKEY_SIZE} bytes`);
  }
  if (signature.length !== SIGNATURE_SIZE) {
    throw new RangeError(`signature must be ${SIGNATURE_SIZE} bytes`);
  }
  if (rawMessage.length > MAX_MESSAGE_SIZE) {
    throw new RangeError(`rawMessage must be at most ${MAX_MESSAGE_SIZE} bytes`);
  }

  const publicKeyOffset = DATA_START;
  const signatureOffset = publicKeyOffset + COMPRESSED_PUBKEY_SIZE;
  const messageOffset = signatureOffset + SIGNATURE_SIZE;
  const data = new Uint8Array(messageOffset + rawMessage.length);
  const view = new DataView(data.buffer);

  data[0] = NUM_SIGNATURES;
  // data[1] padding stays 0.
  view.setUint16(OFFSETS_START, signatureOffset, true);
  view.setUint16(OFFSETS_START + 2, THIS_INSTRUCTION, true);
  view.setUint16(OFFSETS_START + 4, publicKeyOffset, true);
  view.setUint16(OFFSETS_START + 6, THIS_INSTRUCTION, true);
  view.setUint16(OFFSETS_START + 8, messageOffset, true);
  view.setUint16(OFFSETS_START + 10, rawMessage.length, true);
  view.setUint16(OFFSETS_START + 12, THIS_INSTRUCTION, true);

  data.set(pubkeyCompressed, publicKeyOffset);
  data.set(signature, signatureOffset);
  data.set(rawMessage, messageOffset);
  return data;
}

/**
 * The Solana {@link ChainAdapter}: binds a {@link ProofEnvelope} to the secp256r1 precompile
 * instruction the runtime verifies. The returned artifact's `payload` is the instruction data;
 * a caller pairs it with {@link SECP256R1_PROGRAM_ID} (no accounts) to form the transaction.
 */
export class SolanaAdapter implements ChainAdapter {
  bind(envelope: ProofEnvelope): Promise<TxArtifact> {
    return Promise.resolve({ chain: "solana", payload: buildSecp256r1InstructionData(envelope) });
  }
}
