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
use sha2::{Digest, Sha256};

use crate::error::GateError;

/// Seed for the singleton registry config PDA (holds the admin authority).
pub const ISSUER_REGISTRY_SEED: &[u8] = b"issuer_registry";

/// Seed prefix for a per-issuer attestation PDA (one marker account per trusted issuer).
pub const ISSUER_ATTESTATION_SEED: &[u8] = b"issuer_attestation";

/// Seed prefix for a per-holder binding PDA (the "holder key X is rooted in a trusted issuer"
/// bridge — gate condition 7).
pub const HOLDER_BINDING_SEED: &[u8] = b"holder_binding";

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
pub fn derive_attestation_pda(issuer: &Pubkey) -> (Pubkey, u8) {
    Pubkey::find_program_address(&[ISSUER_ATTESTATION_SEED, issuer.as_ref()], &crate::ID)
}

/// The per-holder bridge: its existence (program-owned) attests that this holder's P-256 device
/// key is rooted in a trusted issuer (the verifier checked the issuer signature + revocation
/// off-chain). The gate (condition 7) requires it; an admin creates it only for an issuer that has
/// an [`IssuerAttestation`].
#[account]
pub struct HolderBinding {
    /// SHA-256 of the holder's compressed P-256 key (the PDA seed) — stored so the account is
    /// self-describing for off-chain inspection.
    pub holder_key_hash: [u8; 32],
    /// The trusted issuer this holder key is attested to be rooted in.
    pub issuer: Pubkey,
    /// Canonical bump for this binding PDA.
    pub bump: u8,
}

impl HolderBinding {
    /// Account size: 8-byte Anchor discriminator + `holder_key_hash` (32) + `issuer` (32) + `bump` (1).
    pub const SIZE: usize = 8 + 32 + 32 + 1;
}

/// SHA-256 of the 33-byte SEC1-compressed P-256 holder pubkey — the holder-binding PDA's seed.
///
/// The 33-byte key exceeds the 32-byte PDA-seed limit, so it is hashed to 32. Both the on-chain
/// gate (over the precompile-verified pubkey) and the off-chain orchestrator (over the same
/// compressed-point bytes — `ProofEnvelope.pubkeyCompressed`) compute this identically.
pub fn holder_key_hash(holder_pubkey: &[u8; 33]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(holder_pubkey);
    hasher.finalize().into()
}

/// Derive the holder-binding PDA + canonical bump for a holder-key hash.
pub fn derive_holder_binding_pda(holder_key_hash: &[u8; 32]) -> (Pubkey, u8) {
    Pubkey::find_program_address(&[HOLDER_BINDING_SEED, holder_key_hash], &crate::ID)
}

/// Assert the holder key the precompile verified is attested as rooted in a *currently*-trusted
/// issuer (gate condition 7).
///
/// Self-contained address validation (both accounts are unchecked because their seeds — a SHA-256 of
/// the pubkey, and the binding's stored issuer — are not IDL-encodable):
///   1. Re-derive the canonical binding PDA from `SHA-256(holder_pubkey)` and require `holder_binding`
///      to be it ([`GateError::HolderBindingPdaMismatch`]), then require it be program-owned — a
///      non-existent binding is System-owned, so an un-attested holder reverts with
///      [`GateError::UntrustedIssuer`].
///   2. Read the issuer this holder is bound to, re-derive its attestation PDA, and require
///      `issuer_attestation` to be it ([`GateError::IssuerAttestationPdaMismatch`] — so a substituted
///      attestation cannot mask a revoked issuer) and still be program-owned. Revoking an issuer
///      closes its attestation, so a previously-bridged holder then reverts with
///      [`GateError::UntrustedIssuer`] — the revocation cascades (security audit F3, ISSUE-0005).
pub fn assert_holder_trusted(
    holder_binding: &UncheckedAccount,
    issuer_attestation: &UncheckedAccount,
    holder_pubkey: &[u8; 33],
) -> Result<()> {
    let (expected_binding, _bump) = derive_holder_binding_pda(&holder_key_hash(holder_pubkey));
    let binding_info = holder_binding.to_account_info();
    require_keys_eq!(
        binding_info.key(),
        expected_binding,
        GateError::HolderBindingPdaMismatch
    );
    require_keys_eq!(*binding_info.owner, crate::ID, GateError::UntrustedIssuer);

    let binding = {
        let data = binding_info.try_borrow_data()?;
        HolderBinding::try_deserialize(&mut &data[..])?
    };
    let (expected_attestation, _bump) = derive_attestation_pda(&binding.issuer);
    let attestation_info = issuer_attestation.to_account_info();
    require_keys_eq!(
        attestation_info.key(),
        expected_attestation,
        GateError::IssuerAttestationPdaMismatch
    );
    require_keys_eq!(
        *attestation_info.owner,
        crate::ID,
        GateError::UntrustedIssuer
    );
    Ok(())
}
