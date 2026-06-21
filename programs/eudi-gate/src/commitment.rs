//! Binding commitment re-derivation — must match the off-chain TypeScript
//! `deriveCommitment` (proof-core) byte-for-byte.
//!
//!   nonce = base64url_nopad( SHA-256(
//!       domain || solana_pubkey(32) || action_tag(32) || freshness(32) || expiry_u64_be ) )
//!
//! Parity with the TS side is locked by a shared known-answer vector (see the test below).
//!
//! SHA-256 is computed with the pure-Rust `sha2` crate so the program stays on a single
//! Solana crate line (no `solana-hash` 3.x/4.x mixing) and builds identically on host and
//! BPF. CU note: a later optimization can swap this for the on-chain `sol_sha256` syscall
//! (via `solana-sha256-hasher`) once the crate matrix allows it (Phase 2).

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use sha2::{Digest, Sha256};

/// Domain separator mixed into every binding commitment (matches `DOMAIN_SEPARATOR` in proof-core).
pub const DOMAIN_SEPARATOR: &[u8] = b"SOLANA-EUDI-BIND-v1";

/// Compute the 32-byte binding-commitment digest from the bound inputs.
///
/// The pre-image concatenates fixed-width fields so it is unambiguous; `expiry` is encoded
/// big-endian. This raw SHA-256 digest is both the value the OpenID4VP `nonce` base64url-encodes
/// (see [`derive_commitment`]) and the seed of the one-time nonce PDA (see
/// `crate::nonce::derive_nonce_pda`) — so the address binds to exactly the signed commitment.
pub fn commitment_digest(
    solana_pubkey: &[u8; 32],
    action_tag: &[u8; 32],
    freshness_random: &[u8; 32],
    expiry: u64,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN_SEPARATOR);
    hasher.update(solana_pubkey);
    hasher.update(action_tag);
    hasher.update(freshness_random);
    hasher.update(expiry.to_be_bytes());
    hasher.finalize().into()
}

/// Re-derive the OpenID4VP nonce string from the bound inputs.
///
/// Returns the 43-char base64url-nopad encoding of [`commitment_digest`].
pub fn derive_commitment(
    solana_pubkey: &[u8; 32],
    action_tag: &[u8; 32],
    freshness_random: &[u8; 32],
    expiry: u64,
) -> String {
    URL_SAFE_NO_PAD.encode(commitment_digest(
        solana_pubkey,
        action_tag,
        freshness_random,
        expiry,
    ))
}

#[cfg(test)]
mod tests {
    use super::derive_commitment;

    /// Cross-language known-answer vector: identical inputs must produce the identical nonce
    /// computed independently (python3) and by the TS `deriveCommitment` (proof-core).
    #[test]
    fn matches_cross_language_kat() {
        let nonce = derive_commitment(&[1u8; 32], &[2u8; 32], &[3u8; 32], 1_700_000_000);
        assert_eq!(nonce, "yQRu1y2-H2rTU6PCvPS0O0NeSiTL5tCWyxtx_1Bwahc");
        assert_eq!(nonce.len(), 43);
    }

    /// Changing any bound field changes the commitment.
    #[test]
    fn distinct_per_input() {
        let base = derive_commitment(&[1u8; 32], &[2u8; 32], &[3u8; 32], 1_700_000_000);
        assert_ne!(
            base,
            derive_commitment(&[9u8; 32], &[2u8; 32], &[3u8; 32], 1_700_000_000)
        );
        assert_ne!(
            base,
            derive_commitment(&[1u8; 32], &[2u8; 32], &[3u8; 32], 1_700_000_001)
        );
    }
}
