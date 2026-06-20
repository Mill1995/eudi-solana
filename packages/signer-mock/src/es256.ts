import { p256 } from "@noble/curves/nist.js";
import { sha256 } from "@noble/hashes/sha2.js";

/**
 * A P-256 keypair carrying both SEC1 public-key encodings the {@link ProofEnvelope} needs:
 * 33-byte compressed (Solana precompile) and 64-byte uncompressed without the `0x04` tag (EVM).
 */
export interface Es256KeyPair {
  readonly secretKey: Uint8Array;
  readonly publicKeyCompressed: Uint8Array;
  readonly publicKeyUncompressed: Uint8Array;
}

/**
 * Derive the keypair for a fixed 32-byte secret scalar (deterministic).
 *
 * @param secretKey - 32-byte P-256 secret scalar.
 * @returns The keypair with both SEC1 public-key encodings.
 */
export function deriveEs256KeyPair(secretKey: Uint8Array): Es256KeyPair {
  return {
    secretKey,
    publicKeyCompressed: p256.getPublicKey(secretKey, true),
    // getPublicKey(false) is 65 bytes (0x04 || X || Y); the envelope wants the 64-byte body.
    publicKeyUncompressed: p256.getPublicKey(secretKey, false).slice(1),
  };
}

/**
 * Generate a fresh random P-256 keypair.
 *
 * @returns A new keypair with a SEC1-compressed (33-byte) public key.
 */
export function generateEs256KeyPair(): Es256KeyPair {
  return deriveEs256KeyPair(p256.keygen().secretKey);
}

/**
 * Sign `message` with ES256: SHA-256 the message, then ECDSA-P256, returning a 64-byte
 * low-S compact `r || s` signature — the exact shape the SIMD-0075 precompile verifies.
 *
 * @param message - The raw message bytes (hashed internally, matching the precompile).
 * @param secretKey - 32-byte P-256 secret scalar.
 * @returns 64-byte low-S signature.
 */
export function signEs256(message: Uint8Array, secretKey: Uint8Array): Uint8Array {
  return p256.sign(message, secretKey, { prehash: true, lowS: true, format: "compact" });
}

/**
 * Verify a 64-byte ES256 signature over `message` against a SEC1 public key.
 *
 * @param signature - 64-byte compact `r || s` signature.
 * @param message - The raw message bytes (hashed internally).
 * @param publicKey - SEC1 public key (compressed or uncompressed).
 * @returns Whether the signature is valid.
 */
export function verifyEs256(
  signature: Uint8Array,
  message: Uint8Array,
  publicKey: Uint8Array,
): boolean {
  return p256.verify(signature, message, publicKey, {
    prehash: true,
    lowS: true,
    format: "compact",
  });
}

/**
 * SHA-256 digest of `message` — the bytes the precompile hashes internally.
 *
 * @param message - The raw message bytes.
 * @returns 32-byte SHA-256 digest.
 */
export function sha256Digest(message: Uint8Array): Uint8Array {
  return sha256(message);
}

/**
 * Whether a 64-byte compact signature is low-S (non-malleable; required by SIMD-0075).
 *
 * @param signature - 64-byte compact `r || s` signature.
 * @returns True iff `s <= n/2`.
 */
export function isLowS(signature: Uint8Array): boolean {
  return !p256.Signature.fromBytes(signature, "compact").hasHighS();
}
