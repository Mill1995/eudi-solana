//! EUDI ↔ Solana gate program.
//!
//! Verifies that a P-256 (secp256r1) EUDI holder signature, carried by the SIMD-0075
//! precompile, is bound to exactly one Solana account + action and is fresh, then gates
//! an on-chain action on that proof. Precompile introspection and commitment re-derivation
//! are in place; `verify_bound_presentation` enforces gate condition 2 (the re-derived
//! commitment is the signed nonce). Signer binding, PDA state, and issuer trust are built
//! test-first across the remaining Phase 1–2 tasks.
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

// PLACEHOLDER id — replaced by `anchor keys sync` after the first build (also updated in
// Anchor.toml). The 32-zero placeholder is intentional and obvious.
declare_id!("11111111111111111111111111111111");

/// Program entrypoints.
#[program]
pub mod eudi_gate {
    use super::*;

    /// No-op health check. Remaining instructions (register_issuer, attest_issuer_chain,
    /// consume_nonce) arrive in Phase 2.
    pub fn health(_ctx: Context<Health>) -> Result<()> {
        Ok(())
    }

    /// Phase-1 binding (gate condition 2): introspect the sibling secp256r1 precompile, re-derive
    /// the commitment from the bound inputs, and require it to equal the `nonce` the holder signed
    /// in the KB-JWT. Fails with `GateError::CommitmentMismatch` otherwise.
    ///
    /// Binding the bound `solana_pubkey` to the tx's actual Ed25519 signer (condition 3) is
    /// P1-T06; the nonce PDA / freshness storage and the validity window (condition 6) are
    /// Phase 2 — so the bound inputs are passed as arguments here.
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
    /// CHECK: the Instructions sysvar; its address is validated inside
    /// `load_instruction_at_checked` (rejects any other account). The precompile instruction is
    /// read at a program-controlled index (0), never a caller-supplied one.
    pub instructions: UncheckedAccount<'info>,
}
