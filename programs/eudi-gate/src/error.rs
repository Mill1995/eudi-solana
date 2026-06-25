//! Typed gate errors.
//!
//! Every negative-path test asserts a SPECIFIC variant from this enum (never "any
//! failure"), so a guard can never be silently relaxed to "fails for some reason".
//! Variants are introduced as the phases that need them land; they are declared here
//! up front so the Phase-2 must-fail tests have a stable target to assert against.
//!
//! Gate condition 5 (`sd_hash`) has no variant here: it is verified off-chain by the
//! verifier, not the gate (see docs/plan/adr/0006-sd-hash-verified-off-chain.md).

use anchor_lang::prelude::*;

/// Errors returned by the gate when a bound presentation fails verification.
#[error_code]
pub enum GateError {
    /// The bound `solana_pubkey` does not equal the transaction's Ed25519 signer.
    #[msg("Bound Solana pubkey does not match the transaction signer")]
    SignerMismatch,
    /// The re-derived commitment does not equal the signed `nonce`.
    #[msg("Re-derived commitment does not match the signed nonce")]
    CommitmentMismatch,
    /// The KB-JWT `aud` does not equal the configured verifier client_id.
    #[msg("Audience does not match the configured verifier")]
    AudienceMismatch,
    /// The nonce PDA has already been consumed (replay).
    #[msg("Nonce already consumed")]
    NonceConsumed,
    /// The proof is expired (`now >= expiry`).
    #[msg("Proof has expired")]
    Expired,
    /// The proof is not yet valid (`now < iat`).
    #[msg("Proof is not yet valid")]
    NotYetValid,
    /// The holder key is not attested as rooted in a trusted issuer.
    #[msg("Issuer is not trusted")]
    UntrustedIssuer,
    /// The expected secp256r1 precompile instruction was missing or malformed.
    #[msg("Missing or malformed secp256r1 precompile instruction")]
    PrecompileIntrospectionFailed,
    /// The provided nonce account is not the PDA derived from this presentation's commitment.
    #[msg("Nonce account is not the expected commitment PDA")]
    NoncePdaMismatch,
    /// The signer is not the trusted-issuer registry admin authorized to add/remove issuers.
    /// New variants are appended here so the existing ones keep their Anchor custom error codes.
    #[msg("Signer is not the trusted-issuer registry admin")]
    UnauthorizedRegistryAdmin,
    /// The provided holder-binding account is not the PDA derived from the verified holder key.
    #[msg("Holder-binding account is not the expected PDA for the holder key")]
    HolderBindingPdaMismatch,
    /// The provided issuer-attestation account is not the PDA derived from the holder binding's
    /// stored issuer (the revocation-cascade guard — a substituted attestation cannot mask a
    /// revoked issuer).
    #[msg("Issuer-attestation account is not the expected PDA for the holder's issuer")]
    IssuerAttestationPdaMismatch,
    /// The signer is not the gate-config admin authorized to set the expected audience.
    #[msg("Signer is not the gate-config admin")]
    UnauthorizedGateAdmin,
    /// The supplied expected audience exceeds the gate config's maximum length.
    #[msg("Expected audience exceeds the maximum length")]
    AudienceTooLong,
}
