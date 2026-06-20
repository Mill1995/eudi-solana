import { createHash } from "node:crypto";

/**
 * The binding commitment: the value folded into the OpenID4VP `nonce` so an identity
 * proof is valid for exactly one Solana account + action and cannot be replayed.
 *
 *   nonce_string = base64url_nopad( SHA-256(
 *       domain_separator || solana_pubkey_32 || action_tag_32 ||
 *       freshness_random_32 || expiry_u64_be ) )
 *
 * Every field is fixed-width so the pre-image is unambiguous: the domain separator is a
 * constant ASCII string; `solanaPubkey`, `actionTag`, and `freshnessRandom` are each
 * exactly 32 bytes; `expiry` is a big-endian u64. The output is a 43-char base64url-nopad
 * string, legal as an OpenID4VP nonce. The on-chain Rust gate re-derives the identical
 * value (validated by a shared known-answer vector, P0-T05). Uses Node built-ins only so
 * this package stays dependency-free.
 */

/** Required byte length of each fixed-width binding field. */
const FIELD_BYTES = 32;

/** Domain separator mixed into every binding commitment. */
export const DOMAIN_SEPARATOR = "SOLANA-EUDI-BIND-v1" as const;

/** Inputs to the binding commitment, stored verifier-side keyed by transaction. */
export interface ChallengeInput {
  /** The agent's Ed25519 account pubkey (raw 32 bytes) that must co-sign the tx. */
  readonly solanaPubkey: Uint8Array;
  /** Identifies the gated on-chain action (32 bytes; hash a longer identifier to 32). */
  readonly actionTag: Uint8Array;
  /** Per-request CSPRNG value supplying OpenID4VP freshness (32 bytes). */
  readonly freshnessRandom: Uint8Array;
  /** Unix-seconds validity bound, encoded as a big-endian u64. */
  readonly expiry: number;
}

function requireFixed(name: string, bytes: Uint8Array): Uint8Array {
  if (bytes.length !== FIELD_BYTES) {
    throw new RangeError(`${name} must be ${FIELD_BYTES} bytes, got ${bytes.length}`);
  }
  return bytes;
}

function expiryBigEndian(expiry: number): Uint8Array {
  if (!Number.isInteger(expiry) || expiry < 0) {
    throw new RangeError(`expiry must be a non-negative integer, got ${expiry}`);
  }
  const buf = new Uint8Array(8);
  new DataView(buf.buffer).setBigUint64(0, BigInt(expiry), false);
  return buf;
}

/**
 * Re-derive the OpenID4VP nonce string from the bound inputs. Must match the on-chain
 * Rust `derive_commitment` byte-for-byte.
 *
 * @param input - The fixed-width binding fields.
 * @returns The 43-char base64url-nopad commitment string.
 */
export function deriveCommitment(input: ChallengeInput): string {
  const preimage = Buffer.concat([
    Buffer.from(DOMAIN_SEPARATOR),
    requireFixed("solanaPubkey", input.solanaPubkey),
    requireFixed("actionTag", input.actionTag),
    requireFixed("freshnessRandom", input.freshnessRandom),
    expiryBigEndian(input.expiry),
  ]);
  return createHash("sha256").update(preimage).digest("base64url");
}
