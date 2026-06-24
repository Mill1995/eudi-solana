//! Phase 2 · security audit F6 (ISSUE-0005) — the gate's account-substitution guards must PROVABLY
//! fail. `verify_bound_presentation` derives the canonical nonce PDA and holder-binding PDA in-handler
//! (their seeds are SHA-256 of args / the verified key, not IDL-encodable), then requires the passed
//! accounts to MATCH. Without a negative test, a refactor weakening any `require_keys_eq!` would
//! merge green — yet these guards stop an attacker from pointing the gate at an unrelated (e.g.
//! attacker-prefunded or another holder's) account. This pins all three:
//!   - a substituted nonce account ⇒ `GateError::NoncePdaMismatch` (custom code 6008);
//!   - a substituted holder-binding account ⇒ `GateError::HolderBindingPdaMismatch` (custom code 6010);
//!   - a substituted issuer-attestation account ⇒ `GateError::IssuerAttestationPdaMismatch` (custom
//!     code 6011) — stops a still-trusted issuer's attestation from masking the holder's actual
//!     (possibly revoked) issuer (security audit F3, ISSUE-0005).
//!
//! Behind the `bpf-program` cargo feature (loads `target/deploy/eudi_gate.so`); run after
//! `anchor build` with `cargo test -p gate-tests --features bpf-program`.
#![cfg(feature = "bpf-program")]

mod common;

use common::{
    attestation_pda, build_gate_instructions, gate_loaded_svm_with_trusted_holder, gate_program_id,
    holder_binding_pda, nonce_pda, GateTxSpec, GATE_IX_INDEX, HOLDER_BINDING_PDA_MISMATCH_CODE,
    ISSUER_ATTESTATION_PDA_MISMATCH_CODE, NONCE_PDA_MISMATCH_CODE,
};
use solana_instruction_error::InstructionError;
use solana_keypair::Keypair;
use solana_signer::Signer as _;
use solana_transaction::Transaction;
use solana_transaction_error::TransactionError;

/// Build a gate tx for the shared (attested) test holder via `spec`, submit it co-signed by the
/// agent, and require the deployed handler to revert with `expected_code` at the gate instruction.
/// Everything but the substituted account is valid (trusted-holder SVM, in-window clock), so the
/// rejection is attributable to the substituted account alone.
fn assert_gate_rejects(spec: GateTxSpec, expected_code: u32) {
    let program_id = gate_program_id();
    let agent = Keypair::new();
    let mut svm = gate_loaded_svm_with_trusted_holder();
    svm.airdrop(&agent.pubkey(), 1_000_000_000)
        .expect("airdrop to agent");

    let ixs = build_gate_instructions(&spec, &agent.pubkey(), &agent.pubkey(), &program_id);
    let tx = Transaction::new_signed_with_payer(
        &ixs,
        Some(&agent.pubkey()),
        &[&agent],
        svm.latest_blockhash(),
    );
    let failure = svm
        .send_transaction(tx)
        .map(|_| ())
        .expect_err("a substituted PDA account must be rejected");
    match failure.err {
        TransactionError::InstructionError(GATE_IX_INDEX, InstructionError::Custom(code))
            if code == expected_code => {}
        other => panic!(
            "expected gate rejection InstructionError({GATE_IX_INDEX}, Custom({expected_code})), \
             got {other:?}"
        ),
    }
}

#[test]
fn a_substituted_nonce_account_reverts_with_nonce_pda_mismatch() {
    // The gate ix carries a nonce account that is NOT the canonical PDA for this presentation's
    // commitment; consume_nonce re-derives the real PDA and rejects the mismatch before consuming.
    let wrong_nonce = nonce_pda(&[0u8; 32]);
    assert_gate_rejects(
        GateTxSpec::valid().with_nonce_account(wrong_nonce),
        NONCE_PDA_MISMATCH_CODE,
    );
}

#[test]
fn a_substituted_holder_binding_account_reverts_with_holder_binding_pda_mismatch() {
    // The gate ix carries some OTHER holder's binding PDA, not the one for the precompile-verified
    // key; assert_holder_trusted re-derives the expected PDA and rejects the mismatch (this fires
    // before the program-ownership / UntrustedIssuer check).
    let wrong_binding = holder_binding_pda(&[0xCDu8; 32]);
    assert_gate_rejects(
        GateTxSpec::valid().with_holder_binding_account(wrong_binding),
        HOLDER_BINDING_PDA_MISMATCH_CODE,
    );
}

#[test]
fn a_substituted_issuer_attestation_account_reverts_with_issuer_attestation_pda_mismatch() {
    // The gate ix carries the attestation PDA for some OTHER issuer, not the one the holder is bound
    // to; assert_holder_trusted re-derives the expected attestation PDA from the binding's stored
    // issuer and rejects the mismatch — so a still-trusted issuer's attestation cannot be substituted
    // for the holder's actual (possibly revoked) issuer to defeat the revocation cascade (F3).
    let wrong_attestation = attestation_pda(&[0x99u8; 32]);
    assert_gate_rejects(
        GateTxSpec::valid().with_issuer_attestation_account(wrong_attestation),
        ISSUER_ATTESTATION_PDA_MISMATCH_CODE,
    );
}
