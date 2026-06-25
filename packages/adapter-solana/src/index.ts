import { createHash } from "node:crypto";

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

/** Required byte length of each fixed-width binding field (matches `@eudi/proof-core`). */
const FIELD_BYTES = 32;
/** Anchor instruction discriminator length (first 8 bytes of `sha256("global:<name>")`). */
const DISCRIMINATOR_BYTES = 8;
/** The gate instruction whose discriminator + args this encodes. */
const VERIFY_BOUND_PRESENTATION = "verify_bound_presentation";

/** The bound inputs the gate re-derives the commitment from and binds to the tx signer. */
export interface BoundPresentationArgs {
  /** The agent's Ed25519 account pubkey (raw 32 bytes) that must co-sign the tx. */
  readonly solanaPubkey: Uint8Array;
  /** Identifies the gated on-chain action (32 bytes). */
  readonly actionTag: Uint8Array;
  /** Per-request freshness value folded into the commitment (32 bytes). */
  readonly freshnessRandom: Uint8Array;
  /** Unix-seconds validity bound (encoded as a Borsh `u64`, little-endian). */
  readonly expiry: number;
}

/** Anchor's instruction discriminator: the first 8 bytes of `sha256("global:<name>")`. */
function anchorDiscriminator(instruction: string): Uint8Array {
  const digest = createHash("sha256").update(`global:${instruction}`).digest();
  return Uint8Array.prototype.slice.call(digest, 0, DISCRIMINATOR_BYTES);
}

function requireFixed(name: string, bytes: Uint8Array): void {
  if (bytes.length !== FIELD_BYTES) {
    throw new RangeError(`${name} must be ${FIELD_BYTES} bytes, got ${bytes.length}`);
  }
}

/**
 * Build the Anchor instruction data for the gate's `verify_bound_presentation` instruction:
 * the 8-byte discriminator followed by the Borsh-encoded args (three fixed 32-byte arrays then a
 * little-endian `u64` expiry). Pair it with the gate program id and the accounts
 * `[signer (Signer), Instructions sysvar]` to form the second instruction of the gate transaction
 * (the secp256r1 precompile instruction is first, at the program-controlled index 0).
 *
 * @param args - the bound inputs; `solanaPubkey`/`actionTag`/`freshnessRandom` are each 32 bytes.
 * @returns the 112-byte instruction data (8 discriminator + 32·3 arrays + 8 expiry).
 */
export function buildVerifyBoundPresentationData(args: BoundPresentationArgs): Uint8Array {
  requireFixed("solanaPubkey", args.solanaPubkey);
  requireFixed("actionTag", args.actionTag);
  requireFixed("freshnessRandom", args.freshnessRandom);
  if (!Number.isInteger(args.expiry) || args.expiry < 0) {
    throw new RangeError(`expiry must be a non-negative integer, got ${args.expiry}`);
  }

  const data = new Uint8Array(DISCRIMINATOR_BYTES + FIELD_BYTES * 3 + 8);
  data.set(anchorDiscriminator(VERIFY_BOUND_PRESENTATION), 0);
  data.set(args.solanaPubkey, DISCRIMINATOR_BYTES);
  data.set(args.actionTag, DISCRIMINATOR_BYTES + FIELD_BYTES);
  data.set(args.freshnessRandom, DISCRIMINATOR_BYTES + FIELD_BYTES * 2);
  new DataView(data.buffer).setBigUint64(
    DISCRIMINATOR_BYTES + FIELD_BYTES * 3,
    BigInt(args.expiry),
    true,
  );
  return data;
}

/** The trusted-issuer registry instructions whose discriminators these encode (gate condition 7). */
const INIT_ISSUER_REGISTRY = "init_issuer_registry";
const ADD_TRUSTED_ISSUER = "add_trusted_issuer";
const ATTEST_HOLDER = "attest_holder";

/**
 * Build the Anchor instruction data for `init_issuer_registry` — the bare 8-byte discriminator (the
 * instruction takes no args; its accounts carry the registry PDA + the upgrade-authority proof). Pair
 * it with the gate program id and the accounts
 * `[admin (Signer, mut), registry (mut), program, program_data, system_program]`.
 *
 * @returns the 8-byte instruction data.
 */
export function buildInitIssuerRegistryData(): Uint8Array {
  const data = new Uint8Array(DISCRIMINATOR_BYTES);
  data.set(anchorDiscriminator(INIT_ISSUER_REGISTRY), 0);
  return data;
}

/**
 * Build the Anchor instruction data for `add_trusted_issuer`: the 8-byte discriminator followed by
 * the 32-byte issuer id (Borsh `pubkey` — the off-chain issuer id from the trust bridge, e.g.
 * `@eudi/agent`'s `credentialAttestationInputs().issuerId`). Pair it with the accounts
 * `[admin (Signer, mut), registry, attestation (mut), system_program]`.
 *
 * @param issuer - the 32-byte trusted-issuer identifier.
 * @returns the 40-byte instruction data (8 discriminator + 32 issuer).
 */
export function buildAddTrustedIssuerData(issuer: Uint8Array): Uint8Array {
  requireFixed("issuer", issuer);
  const data = new Uint8Array(DISCRIMINATOR_BYTES + FIELD_BYTES);
  data.set(anchorDiscriminator(ADD_TRUSTED_ISSUER), 0);
  data.set(issuer, DISCRIMINATOR_BYTES);
  return data;
}

/**
 * Build the Anchor instruction data for `attest_holder`: the 8-byte discriminator then the Borsh args
 * `holder_key_hash` (`[u8; 32]`) and `issuer` (`pubkey`), each 32 raw bytes. The two ids come from the
 * off-chain trust bridge ({@link holderKeyHash} over the credential's compressed `cnf` key, and the
 * issuer id `add_trusted_issuer` registered). Pair it with the accounts
 * `[admin (Signer, mut), registry, issuer_attestation, holder_binding (mut), system_program]`.
 *
 * @param holderKeyHash - SHA-256 of the holder's 33-byte SEC1-compressed P-256 key (the binding PDA seed).
 * @param issuer - the 32-byte trusted-issuer identifier the holder is bridged to.
 * @returns the 72-byte instruction data (8 discriminator + 32 holder_key_hash + 32 issuer).
 */
export function buildAttestHolderData(
  holderKeyHashBytes: Uint8Array,
  issuer: Uint8Array,
): Uint8Array {
  requireFixed("holderKeyHash", holderKeyHashBytes);
  requireFixed("issuer", issuer);
  const data = new Uint8Array(DISCRIMINATOR_BYTES + FIELD_BYTES * 2);
  data.set(anchorDiscriminator(ATTEST_HOLDER), 0);
  data.set(holderKeyHashBytes, DISCRIMINATOR_BYTES);
  data.set(issuer, DISCRIMINATOR_BYTES + FIELD_BYTES);
  return data;
}

/** The gate-config instructions whose discriminators these encode (gate condition 4). */
const INIT_GATE_CONFIG = "init_gate_config";
const SET_EXPECTED_AUD = "set_expected_aud";

/** Borsh-encode a `String`: a 4-byte little-endian length prefix then the UTF-8 content bytes. */
function encodeBorshString(value: string): Uint8Array {
  const content = new TextEncoder().encode(value);
  const data = new Uint8Array(4 + content.length);
  new DataView(data.buffer).setUint32(0, content.length, true);
  data.set(content, 4);
  return data;
}

/**
 * Build the Anchor instruction data for `init_gate_config`: the 8-byte discriminator then the Borsh
 * `String` `expected_aud` (gate condition 4's configurable verifier `client_id`). Pair it with the
 * accounts `[admin (Signer, mut), gate_config (mut), program, program_data, system_program]`.
 *
 * @param expectedAud - the verifier `client_id` a presentation's KB-JWT `aud` must equal.
 * @returns the instruction data (8 discriminator + 4 length + `expected_aud` bytes).
 */
export function buildInitGateConfigData(expectedAud: string): Uint8Array {
  const aud = encodeBorshString(expectedAud);
  const data = new Uint8Array(DISCRIMINATOR_BYTES + aud.length);
  data.set(anchorDiscriminator(INIT_GATE_CONFIG), 0);
  data.set(aud, DISCRIMINATOR_BYTES);
  return data;
}

/**
 * Build the Anchor instruction data for `set_expected_aud`: the 8-byte discriminator then the Borsh
 * `String` `expected_aud`. Pair it with the accounts `[admin (Signer), gate_config (mut)]`.
 *
 * @param expectedAud - the new verifier `client_id` condition 4 will accept.
 * @returns the instruction data (8 discriminator + 4 length + `expected_aud` bytes).
 */
export function buildSetExpectedAudData(expectedAud: string): Uint8Array {
  const aud = encodeBorshString(expectedAud);
  const data = new Uint8Array(DISCRIMINATOR_BYTES + aud.length);
  data.set(anchorDiscriminator(SET_EXPECTED_AUD), 0);
  data.set(aud, DISCRIMINATOR_BYTES);
  return data;
}

/** SEC1-compressed P-256 public key length (the holder-binding PDA seed input). */
const COMPRESSED_PUBKEY_BYTES = 33;

/**
 * The gate's condition-7 holder-binding PDA seed: SHA-256 of the holder's 33-byte SEC1-compressed
 * P-256 device key.
 *
 * Computed identically on-chain (`eudi_gate::issuer::holder_key_hash`, over the precompile-verified
 * key) and here (over `ProofEnvelope.pubkeyCompressed`), so the off-chain orchestrator derives the
 * same `HolderBinding` PDA it attests after verifying the issuer off-chain (Option A). Cross-language
 * parity is pinned by a known-answer vector shared with the Rust gate test.
 *
 * @param pubkeyCompressed - the 33-byte SEC1-compressed P-256 holder key.
 * @returns the 32-byte SHA-256 digest used as the holder-binding PDA seed.
 */
export function holderKeyHash(pubkeyCompressed: Uint8Array): Uint8Array {
  if (pubkeyCompressed.length !== COMPRESSED_PUBKEY_BYTES) {
    throw new RangeError(`pubkeyCompressed must be ${COMPRESSED_PUBKEY_BYTES} bytes`);
  }
  return Uint8Array.prototype.slice.call(createHash("sha256").update(pubkeyCompressed).digest(), 0);
}
