//! Deployment-configurable gate config (gate condition 4's expected audience).
//!
//! Condition 4 pins a presentation's KB-JWT `aud` to the verifier the deployment trusts, so a proof
//! made for one verifier cannot be replayed at another. The PoC originally hardcoded that value
//! ([`crate::binding::VERIFIER_CLIENT_ID`], a single self-hosted verifier). Phase 4 swaps the headless
//! holder for a real EUDI wallet presenting through the EU's hosted verifier, whose `client_id` is an
//! `x509_hash:<hash>` value the deployer cannot know at compile time — so the expected `aud` becomes
//! admin-configurable on-chain, exactly as foreshadowed in `binding.rs`.
//!
//! A singleton **config** PDA (`[b"gate_config"]`) stores the admin authority and the expected `aud`
//! string. It is created by [`crate::eudi_gate::init_gate_config`] — gated to the program's upgrade
//! authority, closing the same deploy→init front-run the issuer registry closes (security audit F1) —
//! with `VERIFIER_CLIENT_ID` as the default, and updated by the admin via
//! [`crate::eudi_gate::set_expected_aud`]. The gate reads `expected_aud` from this account instead of
//! the constant, so the two cannot drift.

use anchor_lang::prelude::*;

use crate::error::GateError;

/// Seed for the singleton gate-config PDA (holds the admin authority + the expected audience).
pub const GATE_CONFIG_SEED: &[u8] = b"gate_config";

/// Maximum byte length of the configurable expected `aud`. Comfortably fits an `x509_hash:<base64url
/// SHA-256>` value (~50 bytes), an `x509_san_dns:<host>`, or an `https://…` client_id, while bounding
/// the account's rent-paid size.
pub const MAX_EXPECTED_AUD_LEN: usize = 256;

/// Singleton gate config: the admin authorized to set the expected audience, and that audience.
#[account]
pub struct GateConfig {
    /// The authority allowed to update [`GateConfig::expected_aud`].
    pub admin: Pubkey,
    /// Canonical bump for the config PDA.
    pub bump: u8,
    /// The verifier `client_id` a presentation's KB-JWT `aud` must equal (gate condition 4).
    pub expected_aud: String,
}

impl GateConfig {
    /// Account size: 8-byte Anchor discriminator + `admin` (32) + `bump` (1) + a Borsh `String`
    /// (4-byte length prefix + up to [`MAX_EXPECTED_AUD_LEN`] content bytes).
    pub const SIZE: usize = 8 + 32 + 1 + 4 + MAX_EXPECTED_AUD_LEN;
}

/// Derive the singleton gate-config PDA + canonical bump.
///
/// `find_program_address` searches for the canonical (highest) off-curve bump, matching Anchor's
/// `#[account(seeds = [GATE_CONFIG_SEED], bump)]` default.
pub fn derive_gate_config_pda() -> (Pubkey, u8) {
    Pubkey::find_program_address(&[GATE_CONFIG_SEED], &crate::ID)
}

/// Reject an expected `aud` longer than [`MAX_EXPECTED_AUD_LEN`] with [`GateError::AudienceTooLong`],
/// so a config write can never exceed the rent-paid account size.
pub fn require_valid_aud_len(expected_aud: &str) -> Result<()> {
    require!(
        expected_aud.len() <= MAX_EXPECTED_AUD_LEN,
        GateError::AudienceTooLong
    );
    Ok(())
}
