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
pub mod config;
pub mod error;
pub mod introspection;
pub mod issuer;
pub mod nonce;

use crate::config::GateConfig;
use crate::error::GateError;
use crate::issuer::{HolderBinding, IssuerAttestation, IssuerRegistry};

// Program id derived from the eudi-gate keypair (target/deploy/eudi_gate-keypair.json), written
// here and into Anchor.toml by `anchor keys sync` on the first build (P1-T08).
declare_id!("2JSsvSRzKJG2t6aW5rjd2fjYZfkiCRtrYKiYsi98CsKS");

/// Program entrypoints.
#[program]
pub mod eudi_gate {
    use super::*;

    /// No-op health check, retained from the Phase-0 skeleton. Nonce consumption now lives inside
    /// [`eudi_gate::verify_bound_presentation`]; the trusted-issuer registry instructions are below.
    pub fn health(_ctx: Context<Health>) -> Result<()> {
        Ok(())
    }

    /// Phase-1 binding: introspect the sibling secp256r1 precompile and require that
    /// (condition 2) the commitment re-derived from the bound inputs equals the `nonce` the holder
    /// signed in the KB-JWT, and (condition 3) the bound `solana_pubkey` equals the transaction's
    /// actual Ed25519 signer. Fails with `GateError::CommitmentMismatch` or
    /// `GateError::SignerMismatch` respectively.
    ///
    /// Issuer trust (condition 7) is a later Phase-2 condition; condition 5 (`sd_hash`) is verified
    /// off-chain by the verifier, never on-chain (docs/plan/adr/0006-sd-hash-verified-off-chain.md).
    /// Now enforced: the commitment binding (2), signer binding (3), the `aud` audience (4, against the
    /// admin-configured `gate_config.expected_aud`), and condition 6 — the `iat ≤ now < expiry` window
    /// (against the on-chain clock) and the one-time nonce PDA (created-and-consumed).
    pub fn verify_bound_presentation(
        ctx: Context<VerifyBoundPresentation>,
        solana_pubkey: [u8; 32],
        action_tag: [u8; 32],
        freshness_random: [u8; 32],
        expiry: u64,
    ) -> Result<()> {
        let (verified, holder_pubkey) =
            introspection::load_verified(&ctx.accounts.instructions.to_account_info(), 0)?;
        binding::assert_commitment_is_signed_nonce(
            &verified,
            &solana_pubkey,
            &action_tag,
            &freshness_random,
            expiry,
        )?;
        binding::assert_bound_signer(&solana_pubkey, &ctx.accounts.signer.key().to_bytes())?;
        binding::assert_audience(&verified, &ctx.accounts.gate_config.expected_aud)?;
        binding::assert_within_validity_window(&verified, expiry, Clock::get()?.unix_timestamp)?;
        // Condition 7: the holder key the precompile verified is attested as rooted in a STILL-
        // trusted issuer (the attestation is re-checked, so a revoked issuer cascades). Checked
        // before consuming the nonce, so an untrusted holder reverts cleanly.
        issuer::assert_holder_trusted(
            &ctx.accounts.holder_binding,
            &ctx.accounts.issuer_attestation,
            &holder_pubkey,
        )?;

        let digest =
            commitment::commitment_digest(&solana_pubkey, &action_tag, &freshness_random, expiry);
        nonce::consume_nonce(
            &ctx.accounts.nonce,
            &ctx.accounts.signer,
            &ctx.accounts.system_program,
            &digest,
        )?;
        Ok(())
    }

    /// Initialize the singleton trusted-issuer registry, recording the signer as its admin (Option
    /// A, gate condition 7). The admin alone may add or remove trusted-issuer attestations.
    ///
    /// The signer must be the program's **upgrade authority** (the deployer), enforced by the
    /// `InitIssuerRegistry` account constraints. This closes the deploy→init front-run: without it,
    /// any first caller could seize the permanent registry admin (there is no `set_admin`) and forge
    /// the condition-7 trust anchor (security audit F1, ISSUE-0005).
    pub fn init_issuer_registry(ctx: Context<InitIssuerRegistry>) -> Result<()> {
        let registry = &mut ctx.accounts.registry;
        registry.admin = ctx.accounts.admin.key();
        registry.bump = ctx.bumps.registry;
        Ok(())
    }

    /// Record a trusted issuer by creating its attestation PDA — the issuer's signature and
    /// revocation having been verified off-chain (Option A). Admin-only: the registry's
    /// `has_one = admin` reverts a non-admin with [`GateError::UnauthorizedRegistryAdmin`].
    pub fn add_trusted_issuer(ctx: Context<AddTrustedIssuer>, issuer: Pubkey) -> Result<()> {
        let attestation = &mut ctx.accounts.attestation;
        attestation.issuer = issuer;
        attestation.bump = ctx.bumps.attestation;
        Ok(())
    }

    /// Revoke a trusted issuer by closing its attestation PDA (rent returned to the admin).
    /// Admin-only via the registry's `has_one = admin`; the `close` constraint does the work.
    pub fn remove_trusted_issuer(_ctx: Context<RemoveTrustedIssuer>) -> Result<()> {
        Ok(())
    }

    /// Attest that a holder key is rooted in a trusted issuer (the Option-A bridge, gate condition
    /// 7): create a [`HolderBinding`] PDA keyed by `holder_key_hash` = SHA-256(holder pubkey),
    /// recording the issuer. Admin-only (`has_one = admin`); the `issuer_attestation` account must
    /// EXIST, so a holder can only be bound to an already-trusted issuer.
    pub fn attest_holder(
        ctx: Context<AttestHolder>,
        holder_key_hash: [u8; 32],
        issuer: Pubkey,
    ) -> Result<()> {
        let binding = &mut ctx.accounts.holder_binding;
        binding.holder_key_hash = holder_key_hash;
        binding.issuer = issuer;
        binding.bump = ctx.bumps.holder_binding;
        Ok(())
    }

    /// Initialize the singleton gate config, recording the signer as its admin and `expected_aud` as
    /// the verifier `client_id` the gate's condition 4 will accept (gate condition 4 is configurable
    /// from here on, replacing the compile-time `VERIFIER_CLIENT_ID`).
    ///
    /// Like the issuer registry, the signer must be the program's **upgrade authority** (the
    /// deployer), enforced by the `InitGateConfig` account constraints — this closes the deploy→init
    /// front-run where a first caller could seize the config admin and point condition 4 at an
    /// attacker-chosen verifier (security audit F1, ISSUE-0005).
    pub fn init_gate_config(ctx: Context<InitGateConfig>, expected_aud: String) -> Result<()> {
        config::require_valid_aud_len(&expected_aud)?;
        let gate_config = &mut ctx.accounts.gate_config;
        gate_config.admin = ctx.accounts.admin.key();
        gate_config.bump = ctx.bumps.gate_config;
        gate_config.expected_aud = expected_aud;
        Ok(())
    }

    /// Update the expected audience (gate condition 4). Admin-only: the config's
    /// `has_one = admin` reverts a non-admin with [`GateError::UnauthorizedGateAdmin`].
    pub fn set_expected_aud(ctx: Context<SetExpectedAud>, expected_aud: String) -> Result<()> {
        config::require_valid_aud_len(&expected_aud)?;
        ctx.accounts.gate_config.expected_aud = expected_aud;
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
///
/// The nonce PDA's address depends on the commitment digest, which is a SHA-256 of the instruction
/// args — not an expression Anchor can encode into the IDL's seed inference. So the address is
/// re-derived and validated inside `nonce::consume_nonce` (a plain unchecked account here) rather
/// than via a `seeds` constraint. `signer` is `mut` because it funds the nonce account's rent.
#[derive(Accounts)]
pub struct VerifyBoundPresentation<'info> {
    /// The account authorizing this transaction. Its key must equal the bound `solana_pubkey`
    /// (condition 3), so a presentation cannot be replayed under a different signer; it also pays
    /// the nonce account's rent.
    #[account(mut)]
    pub signer: Signer<'info>,
    /// CHECK: the Instructions sysvar; its address is validated inside
    /// `load_instruction_at_checked` (rejects any other account). The precompile instruction is
    /// read at a program-controlled index (0), never a caller-supplied one.
    pub instructions: UncheckedAccount<'info>,
    /// The singleton gate config holding the expected audience (gate condition 4). Seeds confirm it
    /// is the canonical config PDA; the gate reads `expected_aud` from it instead of a compile-time
    /// constant, so the trusted value is deployment-configurable by the admin.
    #[account(
        seeds = [config::GATE_CONFIG_SEED],
        bump = gate_config.bump,
    )]
    pub gate_config: Account<'info, GateConfig>,
    /// CHECK: the one-time nonce PDA. `nonce::consume_nonce` re-derives its canonical address from
    /// the commitment digest and requires this account to match (`NoncePdaMismatch`), then creates
    /// it (first use) or reverts with `NonceConsumed` (replay). `mut` — the handler creates + writes
    /// it.
    #[account(mut)]
    pub nonce: UncheckedAccount<'info>,
    /// CHECK: the per-holder binding PDA (condition 7). `issuer::assert_holder_trusted` re-derives
    /// its canonical address from `SHA-256(holder pubkey)` (the precompile-verified key), requires
    /// this account to match (`HolderBindingPdaMismatch`), and requires it be program-owned — an
    /// un-attested holder's binding is System-owned, so the gate reverts with `UntrustedIssuer`.
    /// Read-only: the gate only reads the bound issuer from it.
    pub holder_binding: UncheckedAccount<'info>,
    /// CHECK: the per-issuer attestation PDA for the issuer the holder is bound to (condition 7
    /// revocation cascade — security audit F3). `issuer::assert_holder_trusted` re-derives its
    /// canonical address from the `HolderBinding`'s stored issuer, requires this account to match
    /// (`IssuerAttestationPdaMismatch`), and requires it still be program-owned — a revoked issuer's
    /// attestation is closed (System-owned), so its holders' presentations revert with
    /// `UntrustedIssuer`. Read-only: the gate only checks existence.
    pub issuer_attestation: UncheckedAccount<'info>,
    /// The System Program, invoked to create the nonce account (signed by the PDA).
    pub system_program: Program<'info, System>,
}

/// Accounts for [`eudi_gate::attest_holder`].
#[derive(Accounts)]
#[instruction(holder_key_hash: [u8; 32], issuer: Pubkey)]
pub struct AttestHolder<'info> {
    /// Must be the registry admin (`has_one`); signs and funds the binding rent.
    #[account(mut)]
    pub admin: Signer<'info>,
    /// The registry config, gating this instruction to its admin.
    #[account(
        seeds = [issuer::ISSUER_REGISTRY_SEED],
        bump = registry.bump,
        has_one = admin @ GateError::UnauthorizedRegistryAdmin,
    )]
    pub registry: Account<'info, IssuerRegistry>,
    /// The issuer's attestation — required to EXIST (Anchor errors if absent), so a holder can only
    /// be bound to an already-trusted issuer. Seeds confirm it is the attestation for `issuer`.
    #[account(
        seeds = [issuer::ISSUER_ATTESTATION_SEED, issuer.as_ref()],
        bump = issuer_attestation.bump,
    )]
    pub issuer_attestation: Account<'info, IssuerAttestation>,
    /// The per-holder binding PDA, created here — its existence is what the gate's condition 7
    /// requires for this holder key.
    #[account(
        init,
        payer = admin,
        space = HolderBinding::SIZE,
        seeds = [issuer::HOLDER_BINDING_SEED, holder_key_hash.as_ref()],
        bump,
    )]
    pub holder_binding: Account<'info, HolderBinding>,
    /// The System Program, invoked to create the binding account.
    pub system_program: Program<'info, System>,
}

/// Accounts for [`eudi_gate::init_issuer_registry`].
///
/// The admin is bound to the program's **upgrade authority** (the deployer): only it may create the
/// singleton registry, closing the deploy→init front-run where a first caller would otherwise seize
/// the permanent condition-7 trust anchor (security audit F1, ISSUE-0005). No hardcoded key — the
/// authority is whatever the deployer set, rotatable via `solana program set-upgrade-authority`. The
/// registry must therefore be initialized before the program is ever made immutable (an immutable
/// program has `upgrade_authority_address == None`, which no signer can satisfy).
#[derive(Accounts)]
pub struct InitIssuerRegistry<'info> {
    /// The admin authority: signs, pays the registry rent, and is recorded as the registry admin.
    /// Constrained below to equal the program's upgrade authority.
    #[account(mut)]
    pub admin: Signer<'info>,
    /// The singleton registry config PDA, created here.
    #[account(
        init,
        payer = admin,
        space = IssuerRegistry::SIZE,
        seeds = [issuer::ISSUER_REGISTRY_SEED],
        bump,
    )]
    pub registry: Account<'info, IssuerRegistry>,
    /// This gate program's own account; its `programdata_address` must equal the passed
    /// `program_data`, tying the upgrade-authority check below to THIS program.
    #[account(
        constraint = program.programdata_address()? == Some(program_data.key())
            @ GateError::UnauthorizedRegistryAdmin,
    )]
    pub program: Program<'info, program::EudiGate>,
    /// The program's ProgramData account: only its `upgrade_authority` (the deployer) may initialize
    /// the registry. A non-authority reverts with [`GateError::UnauthorizedRegistryAdmin`].
    #[account(
        constraint = program_data.upgrade_authority_address == Some(admin.key())
            @ GateError::UnauthorizedRegistryAdmin,
    )]
    pub program_data: Account<'info, ProgramData>,
    /// The System Program, invoked to create the registry account.
    pub system_program: Program<'info, System>,
}

/// Accounts for [`eudi_gate::add_trusted_issuer`].
#[derive(Accounts)]
#[instruction(issuer: Pubkey)]
pub struct AddTrustedIssuer<'info> {
    /// Must be the registry admin (`has_one`); signs and funds the attestation rent.
    #[account(mut)]
    pub admin: Signer<'info>,
    /// The registry config, gating this instruction to its admin.
    #[account(
        seeds = [issuer::ISSUER_REGISTRY_SEED],
        bump = registry.bump,
        has_one = admin @ GateError::UnauthorizedRegistryAdmin,
    )]
    pub registry: Account<'info, IssuerRegistry>,
    /// The per-issuer attestation PDA, created here — its existence marks the issuer trusted.
    #[account(
        init,
        payer = admin,
        space = IssuerAttestation::SIZE,
        seeds = [issuer::ISSUER_ATTESTATION_SEED, issuer.as_ref()],
        bump,
    )]
    pub attestation: Account<'info, IssuerAttestation>,
    /// The System Program, invoked to create the attestation account.
    pub system_program: Program<'info, System>,
}

/// Accounts for [`eudi_gate::remove_trusted_issuer`].
#[derive(Accounts)]
pub struct RemoveTrustedIssuer<'info> {
    /// Must be the registry admin (`has_one`); receives the closed account's rent.
    #[account(mut)]
    pub admin: Signer<'info>,
    /// The registry config, gating this instruction to its admin.
    #[account(
        seeds = [issuer::ISSUER_REGISTRY_SEED],
        bump = registry.bump,
        has_one = admin @ GateError::UnauthorizedRegistryAdmin,
    )]
    pub registry: Account<'info, IssuerRegistry>,
    /// The attestation to revoke; `close` returns its rent to the admin. The self-referential seeds
    /// verify it is the canonical PDA for its stored issuer.
    #[account(
        mut,
        close = admin,
        seeds = [issuer::ISSUER_ATTESTATION_SEED, attestation.issuer.as_ref()],
        bump = attestation.bump,
    )]
    pub attestation: Account<'info, IssuerAttestation>,
}

/// Accounts for [`eudi_gate::init_gate_config`].
///
/// The admin is bound to the program's **upgrade authority** (the deployer): only it may create the
/// singleton gate config, closing the deploy→init front-run where a first caller would otherwise
/// seize the config admin and aim condition 4 at an attacker-chosen verifier (security audit F1,
/// ISSUE-0005). Mirrors [`InitIssuerRegistry`].
#[derive(Accounts)]
pub struct InitGateConfig<'info> {
    /// The admin authority: signs, pays the config rent, and is recorded as the config admin.
    /// Constrained below to equal the program's upgrade authority.
    #[account(mut)]
    pub admin: Signer<'info>,
    /// The singleton gate-config PDA, created here.
    #[account(
        init,
        payer = admin,
        space = GateConfig::SIZE,
        seeds = [config::GATE_CONFIG_SEED],
        bump,
    )]
    pub gate_config: Account<'info, GateConfig>,
    /// This gate program's own account; its `programdata_address` must equal the passed
    /// `program_data`, tying the upgrade-authority check below to THIS program.
    #[account(
        constraint = program.programdata_address()? == Some(program_data.key())
            @ GateError::UnauthorizedGateAdmin,
    )]
    pub program: Program<'info, program::EudiGate>,
    /// The program's ProgramData account: only its `upgrade_authority` (the deployer) may initialize
    /// the config. A non-authority reverts with [`GateError::UnauthorizedGateAdmin`].
    #[account(
        constraint = program_data.upgrade_authority_address == Some(admin.key())
            @ GateError::UnauthorizedGateAdmin,
    )]
    pub program_data: Account<'info, ProgramData>,
    /// The System Program, invoked to create the config account.
    pub system_program: Program<'info, System>,
}

/// Accounts for [`eudi_gate::set_expected_aud`].
#[derive(Accounts)]
pub struct SetExpectedAud<'info> {
    /// Must be the config admin (`has_one`); signs the update.
    pub admin: Signer<'info>,
    /// The singleton gate config, gating this instruction to its admin.
    #[account(
        mut,
        seeds = [config::GATE_CONFIG_SEED],
        bump = gate_config.bump,
        has_one = admin @ GateError::UnauthorizedGateAdmin,
    )]
    pub gate_config: Account<'info, GateConfig>,
}
