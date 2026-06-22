//! Trusted-issuer registry (Option A) — the on-chain bridge for issuer trust (gate condition 7).
//!
//! Revocation and the issuer's own signature are verified OFF-chain against the eIDAS Trusted List
//! (irreducibly off-chain); an admin then records "this issuer is trusted" ON-chain as a per-issuer
//! attestation PDA. The gate (P2-T07) asserts that PDA exists for a presentation's issuer, and the
//! unknown-issuer must-fail (P2-T16) reverts with [`crate::error::GateError::UntrustedIssuer`] when
//! it does not.
//!
//! Two account kinds, both program-derived so the off-chain caller and the on-chain `seeds`
//! constraint agree byte-for-byte:
//!   - the singleton **registry** (`[b"issuer_registry"]`) stores the admin authority;
//!   - a per-issuer **attestation** (`[b"issuer_attestation", issuer]`) whose mere existence
//!     (program-owned) marks the issuer trusted — an O(1) lookup by address, no on-chain scan.

use anchor_lang::prelude::*;

/// Seed for the singleton registry config PDA (holds the admin authority).
pub const ISSUER_REGISTRY_SEED: &[u8] = b"issuer_registry";

/// Seed prefix for a per-issuer attestation PDA (one marker account per trusted issuer).
pub const ISSUER_ATTESTATION_SEED: &[u8] = b"issuer_attestation";

/// Singleton registry config: names the admin authorized to add/remove trusted issuers.
#[account]
pub struct IssuerRegistry {
    /// The authority allowed to add/remove trusted-issuer attestations.
    pub admin: Pubkey,
    /// Canonical bump for the registry PDA.
    pub bump: u8,
}

impl IssuerRegistry {
    /// Account size: 8-byte Anchor discriminator + `admin` (32) + `bump` (1).
    pub const SIZE: usize = 8 + 32 + 1;
}

/// Per-issuer attestation: its existence (program-owned) means the issuer was verified off-chain
/// (signature + revocation, Option A) and is trusted.
#[account]
pub struct IssuerAttestation {
    /// The 32-byte trusted-issuer identifier this attestation vouches for.
    pub issuer: Pubkey,
    /// Canonical bump for this attestation PDA.
    pub bump: u8,
}

impl IssuerAttestation {
    /// Account size: 8-byte Anchor discriminator + `issuer` (32) + `bump` (1).
    pub const SIZE: usize = 8 + 32 + 1;
}

/// Derive the singleton registry PDA + canonical bump.
///
/// `find_program_address` searches for the canonical (highest) off-curve bump, matching Anchor's
/// `#[account(seeds = [ISSUER_REGISTRY_SEED], bump)]` default.
pub fn derive_registry_pda() -> (Pubkey, u8) {
    Pubkey::find_program_address(&[ISSUER_REGISTRY_SEED], &crate::ID)
}

/// Derive the attestation PDA + canonical bump for a 32-byte trusted-issuer identifier.
///
/// Reused by the gate's condition-7 check (P2-T07): it derives this address from a presentation's
/// issuer and requires the account to exist.
pub fn derive_attestation_pda(issuer: &Pubkey) -> (Pubkey, u8) {
    Pubkey::find_program_address(&[ISSUER_ATTESTATION_SEED, issuer.as_ref()], &crate::ID)
}
