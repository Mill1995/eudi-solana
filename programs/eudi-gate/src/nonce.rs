//! One-time nonce PDA — the on-chain anti-replay account (gate condition 6).
//!
//! Each presentation's binding commitment maps to a unique program-derived address. The validating
//! instruction creates this account and marks it consumed in the SAME instruction (atomic — Solana
//! instructions commit or revert as a whole, so there is no check-then-act gap); a replay re-derives
//! the SAME address, finds it already owned by this program, and reverts with
//! [`GateError::NonceConsumed`].
//!
//! Derivation is canonical here so the off-chain caller (which passes the PDA as an account) and the
//! on-chain `#[account(seeds = …, bump)]` constraint agree byte-for-byte. The seed is the 32-byte
//! commitment digest (`crate::commitment::commitment_digest`) — the value the OpenID4VP `nonce`
//! base64url-encodes. The 43-char nonce string is >32 bytes (so it cannot be a seed), while the
//! digest is exactly 32 and is what the gate already re-derives on-chain, so it needs no extra
//! base64 work there. Seeds are documented in `docs/protocol/nonce-commitment.md`.

use anchor_lang::prelude::*;
use anchor_lang::system_program;

use crate::error::GateError;

/// Static namespace prefix for the one-time nonce PDA — keeps the nonce address space disjoint from
/// any future PDA the program derives.
pub const NONCE_SEED_PREFIX: &[u8] = b"nonce";

/// The consumed-nonce marker account. Its mere existence (owned by this program) means the nonce
/// has been spent; the stored `bump` records the canonical PDA bump.
#[account]
pub struct NonceState {
    /// The canonical bump for this nonce PDA.
    pub bump: u8,
}

impl NonceState {
    /// Account size: the 8-byte Anchor discriminator + the `bump` byte.
    pub const SIZE: usize = 8 + 1;
}

/// Derive the one-time nonce PDA address + canonical bump for a binding-commitment digest.
///
/// `find_program_address` searches for the canonical (highest) off-curve bump, matching Anchor's
/// `#[account(seeds = [NONCE_SEED_PREFIX, commitment_digest], bump)]` default.
pub fn derive_nonce_pda(commitment_digest: &[u8; 32]) -> (Pubkey, u8) {
    Pubkey::find_program_address(&[NONCE_SEED_PREFIX, commitment_digest], &crate::ID)
}

/// Create-and-consume the nonce PDA atomically, or reject a replay.
///
/// Self-contained address validation (the account is a plain unchecked account, since the seed is a
/// SHA-256 of the instruction args — not an IDL-encodable seed expression): re-derive the canonical
/// PDA from `commitment_digest` and require `nonce` to be it (`NoncePdaMismatch`). Then enforce
/// one-time use — a still-unspent nonce is a non-existent account (owned by the System Program), a
/// spent one is owned by THIS program, so require system-owned (else `NonceConsumed`) — and create
/// the marker account signed by the PDA, writing its discriminator + bump.
pub fn consume_nonce<'info>(
    nonce: &UncheckedAccount<'info>,
    payer: &Signer<'info>,
    system_program: &Program<'info, System>,
    commitment_digest: &[u8; 32],
) -> Result<()> {
    let (expected_pda, bump) = derive_nonce_pda(commitment_digest);
    let nonce_info = nonce.to_account_info();
    require_keys_eq!(nonce_info.key(), expected_pda, GateError::NoncePdaMismatch);
    require_keys_eq!(
        *nonce_info.owner,
        system_program.key(),
        GateError::NonceConsumed
    );

    let lamports = Rent::get()?.minimum_balance(NonceState::SIZE);
    let bump_seed = [bump];
    let signer_seeds: &[&[u8]] = &[NONCE_SEED_PREFIX, commitment_digest, &bump_seed];
    system_program::create_account(
        CpiContext::new_with_signer(
            system_program.key(),
            system_program::CreateAccount {
                from: payer.to_account_info(),
                to: nonce_info.clone(),
            },
            &[signer_seeds],
        ),
        lamports,
        NonceState::SIZE as u64,
        &crate::ID,
    )?;

    let discriminator = NonceState::DISCRIMINATOR;
    let mut data = nonce_info.try_borrow_mut_data()?;
    data[..discriminator.len()].copy_from_slice(discriminator);
    data[discriminator.len()] = bump;
    Ok(())
}
