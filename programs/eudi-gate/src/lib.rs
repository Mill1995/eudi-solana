//! EUDI ↔ Solana gate program.
//!
//! Verifies that a P-256 (secp256r1) EUDI holder signature, carried by the SIMD-0075
//! precompile, is bound to exactly one Solana account + action and is fresh, then gates
//! an on-chain action on that proof. The real instructions, PDA state, precompile
//! introspection, and commitment re-derivation are built test-first across Phases 1–2;
//! this skeleton compiles and exposes a no-op health entrypoint plus the typed error set.
//!
//! See the design reference: docs/design/EUDI-Wallet-and-Solana.md and plans/ROADMAP.md.

use anchor_lang::prelude::*;

pub mod commitment;
pub mod error;

// PLACEHOLDER id — replaced by `anchor keys sync` after the first build (also updated in
// Anchor.toml). The 32-zero placeholder is intentional and obvious.
declare_id!("11111111111111111111111111111111");

/// Program entrypoints.
#[program]
pub mod eudi_gate {
    use super::*;

    /// No-op health check. Real instructions (verify_bound_presentation, register_issuer,
    /// attest_issuer_chain, consume_nonce) arrive in Phases 1–2.
    pub fn health(_ctx: Context<Health>) -> Result<()> {
        Ok(())
    }
}

/// Accounts for the no-op [`eudi_gate::health`] entrypoint.
#[derive(Accounts)]
pub struct Health<'info> {
    /// The caller; present only so the skeleton has a valid (lifetime-bearing) instruction.
    pub caller: Signer<'info>,
}
