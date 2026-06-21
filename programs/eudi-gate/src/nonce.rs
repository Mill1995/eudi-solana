//! One-time nonce PDA — the on-chain anti-replay account (gate condition 6).
//!
//! Each presentation's binding commitment maps to a unique program-derived address. The validating
//! instruction creates this account and marks it consumed atomically (P2-T02); a replay re-derives
//! the SAME address and fails to create it again — so a consumed nonce can never pass twice.
//!
//! Derivation is canonical here so the off-chain caller (which must pass the PDA as an account) and
//! the on-chain `#[account(seeds = [NONCE_SEED_PREFIX, &digest], bump)]` constraint agree exactly.
//! The seed is the 32-byte commitment digest (`crate::commitment::commitment_digest`) — the value
//! the OpenID4VP `nonce` base64url-encodes. The 43-char nonce string is >32 bytes (so it cannot be
//! a seed), while the digest is exactly 32 and is what the gate already re-derives on-chain, so it
//! needs no extra base64 work there. Seeds are documented in `docs/protocol/nonce-commitment.md`.

use anchor_lang::prelude::Pubkey;

/// Static namespace prefix for the one-time nonce PDA — keeps the nonce address space disjoint from
/// any future PDA the program derives.
pub const NONCE_SEED_PREFIX: &[u8] = b"nonce";

/// Derive the one-time nonce PDA address + canonical bump for a binding-commitment digest.
///
/// `find_program_address` searches for the canonical (highest) off-curve bump, matching Anchor's
/// `#[account(seeds = [NONCE_SEED_PREFIX, commitment_digest], bump)]` default.
pub fn derive_nonce_pda(commitment_digest: &[u8; 32]) -> (Pubkey, u8) {
    Pubkey::find_program_address(&[NONCE_SEED_PREFIX, commitment_digest], &crate::ID)
}
