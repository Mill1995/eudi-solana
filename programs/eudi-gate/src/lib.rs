//! EUDI ↔ Solana gate program.
//!
//! Verifies that a P-256 (secp256r1) EUDI holder signature, carried by the SIMD-0075
//! precompile, is bound to exactly one Solana account + action and is fresh, then gates
//! an on-chain action on that proof. Precompile introspection and commitment re-derivation
//! are in place; `verify_bound_presentation` enforces gate conditions 2 (the re-derived
//! commitment is the signed nonce) and 3 (the bound pubkey is the tx's Ed25519 signer). PDA
//! state and issuer trust are built test-first across Phase 2.
//!
//! See the design reference: docs/design/EUDI-Wallet-and-Solana.md and plans/ROADMAP.md.

// Anchor's `#[program]` dispatch codegen trips `clippy::diverging_sub_expression` on
// instructions that use `?`/`require!`; the instruction logic itself is panic-free and
// `cargo test` passes. This is a macro false positive, allowed crate-wide.
#![allow(clippy::diverging_sub_expression)]

use anchor_lang::prelude::*;

pub mod binding;
pub mod commitment;
pub mod error;
pub mod introspection;
pub mod nonce;

// Program id derived from the eudi-gate keypair (target/deploy/eudi_gate-keypair.json), written
// here and into Anchor.toml by `anchor keys sync` on the first build (P1-T08).
declare_id!("2JSsvSRzKJG2t6aW5rjd2fjYZfkiCRtrYKiYsi98CsKS");

/// Program entrypoints.
#[program]
pub mod eudi_gate {
    use super::*;

    /// No-op health check. Remaining instructions (register_issuer, attest_issuer_chain,
    /// consume_nonce) arrive in Phase 2.
    pub fn health(_ctx: Context<Health>) -> Result<()> {
        Ok(())
    }

    /// Phase-1 binding: introspect the sibling secp256r1 precompile and require that
    /// (condition 2) the commitment re-derived from the bound inputs equals the `nonce` the holder
    /// signed in the KB-JWT, and (condition 3) the bound `solana_pubkey` equals the transaction's
    /// actual Ed25519 signer. Fails with `GateError::CommitmentMismatch` or
    /// `GateError::SignerMismatch` respectively.
    ///
    /// The nonce PDA / freshness storage and the validity window (condition 6), `aud`/`sd_hash`,
    /// and issuer trust are Phase 2 — so the bound inputs are passed as arguments here.
    pub fn verify_bound_presentation(
        ctx: Context<VerifyBoundPresentation>,
        solana_pubkey: [u8; 32],
        action_tag: [u8; 32],
        freshness_random: [u8; 32],
        expiry: u64,
    ) -> Result<()> {
        let verified =
            introspection::load_verified_message(&ctx.accounts.instructions.to_account_info(), 0)?;
        binding::assert_commitment_is_signed_nonce(
            &verified,
            &solana_pubkey,
            &action_tag,
            &freshness_random,
            expiry,
        )?;
        binding::assert_bound_signer(&solana_pubkey, &ctx.accounts.signer.key().to_bytes())?;
        Ok(())
    }
}

/// Accounts for the no-op [`eudi_gate::health`] entrypoint.
#[derive(Accounts)]
pub struct Health<'info> {
    /// The caller; present only so the skeleton has a valid (lifetime-bearing) instruction.
    pub caller: Signer<'info>,
}

/// Accounts for [`eudi_gate::verify_bound_presentation`].
#[derive(Accounts)]
pub struct VerifyBoundPresentation<'info> {
    /// The account authorizing this transaction. Its key must equal the bound `solana_pubkey`
    /// (condition 3), so a presentation cannot be replayed under a different signer.
    pub signer: Signer<'info>,
    /// CHECK: the Instructions sysvar; its address is validated inside
    /// `load_instruction_at_checked` (rejects any other account). The precompile instruction is
    /// read at a program-controlled index (0), never a caller-supplied one.
    pub instructions: UncheckedAccount<'info>,
}
