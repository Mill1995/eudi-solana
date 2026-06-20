/**
 * The binding commitment: the value folded into the OpenID4VP `nonce` so an identity
 * proof is valid for exactly one Solana account + action and cannot be replayed.
 *
 *   nonce_string = base64url_nopad( SHA-256(
 *       domain_separator || solana_pubkey_32 || action_tag ||
 *       freshness_random || expiry ) )
 *
 * The hashing/encoding implementation is built test-first in Phase 0 (task P0-T05),
 * validated against known-answer vectors shared byte-for-byte with the on-chain
 * Rust re-derivation. This module currently defines only the inputs and the domain
 * constant — no business logic yet.
 */

/** Domain separator mixed into every binding commitment. */
export const DOMAIN_SEPARATOR = "SOLANA-EUDI-BIND-v1" as const;

/** Inputs to the binding commitment, stored verifier-side keyed by transaction. */
export interface ChallengeInput {
  /** The agent's Ed25519 account pubkey (raw 32 bytes) that must co-sign the tx. */
  readonly solanaPubkey: Uint8Array;
  /** Identifies the gated on-chain action. */
  readonly actionTag: Uint8Array;
  /** Per-request CSPRNG value supplying OpenID4VP freshness. */
  readonly freshnessRandom: Uint8Array;
  /** Unix-seconds validity bound. */
  readonly expiry: number;
}
