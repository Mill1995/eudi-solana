//! Phase 4 · P4-T01 (on-chain half) — the gate's condition 4 audience is admin-configurable.
//!
//! Swapping the headless holder for a real EUDI wallet means the verifier is the EU's hosted one,
//! whose `client_id` is an `x509_hash:<hash>` value unknown at compile time. The gate therefore reads
//! the expected `aud` from the admin-set `GateConfig` PDA instead of the compile-time
//! `VERIFIER_CLIENT_ID`. These tests pin that behavior through the REAL two-instruction transaction
//! `[secp256r1 verify (index 0), verify_bound_presentation (index 1)]` against the deployed
//! `eudi_gate.so`:
//!   - a presentation addressed to the ADMIN-CONFIGURED audience is ACCEPTED (the captured real-phone
//!     `aud` stands in as that deployment-chosen value);
//!   - the SAME presentation is REJECTED with `AudienceMismatch` under the DEFAULT config — proving
//!     the gate compares against the configured value, not the constant;
//!   - a non-admin CANNOT change the expected audience (`UnauthorizedGateAdmin`), so condition 4's
//!     trust anchor cannot be hijacked post-deploy.
//!
//! Behind the `bpf-program` cargo feature (loads `target/deploy/eudi_gate.so`); run after
//! `anchor build` with `cargo test -p gate-tests --features bpf-program`.
#![cfg(feature = "bpf-program")]

mod common;

use common::{
    build_gate_instructions, gate_loaded_svm_with_admin, gate_loaded_svm_with_trusted_holder,
    gate_loaded_svm_with_trusted_holder_aud, gate_program_id, send_signed, set_expected_aud_ix,
    GateTxSpec, AUDIENCE_MISMATCH_CODE, GATE_IX_INDEX, UNAUTHORIZED_GATE_ADMIN_CODE,
};
use solana_instruction_error::InstructionError;
use solana_keypair::Keypair;
use solana_signer::Signer as _;
use solana_transaction::Transaction;
use solana_transaction_error::TransactionError;

/// A real EUDI-wallet verifier `client_id` (the `x509_hash` scheme the EU hosted verifier emits), as
/// captured in `e2e/test/fixtures/phone-presentation.json`. Unknowable at compile time — hence the
/// need for the configurable audience this test exercises.
const EU_VERIFIER_AUD: &str = "x509_hash:LTHlBmrN6Wc9oE3TxFZp47fET6iFBQIiwMJiu3BLcqw";

#[test]
fn deployed_gate_accepts_a_presentation_for_the_admin_configured_audience() {
    let program_id = gate_program_id();
    let agent = Keypair::new();

    // The admin configures the expected audience to the EU verifier's client_id; the presentation is
    // addressed to exactly that value. Only condition 4's source (config vs constant) differs from the
    // all-conditions-hold happy path.
    let mut svm = gate_loaded_svm_with_trusted_holder_aud(EU_VERIFIER_AUD);
    svm.airdrop(&agent.pubkey(), 1_000_000_000)
        .expect("airdrop to agent");

    let spec = GateTxSpec::valid().with_signed_aud(EU_VERIFIER_AUD);
    let ixs = build_gate_instructions(&spec, &agent.pubkey(), &agent.pubkey(), &program_id);
    let tx = Transaction::new_signed_with_payer(
        &ixs,
        Some(&agent.pubkey()),
        &[&agent],
        svm.latest_blockhash(),
    );

    svm.send_transaction(tx).map(|_| ()).expect(
        "a presentation addressed to the admin-configured audience must be accepted by the gate",
    );
}

#[test]
fn the_default_config_rejects_a_presentation_for_a_different_audience() {
    let program_id = gate_program_id();
    let agent = Keypair::new();

    // Same EU-addressed presentation, but the config keeps the DEFAULT audience. If the gate compared
    // against the configured value (it does), condition 4 fails; if it still used the constant, this
    // would also fail — so to be a meaningful twin of the accept-test above, the ONLY difference is the
    // configured audience.
    let mut svm = gate_loaded_svm_with_trusted_holder();
    svm.airdrop(&agent.pubkey(), 1_000_000_000)
        .expect("airdrop to agent");

    let spec = GateTxSpec::valid().with_signed_aud(EU_VERIFIER_AUD);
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
        .expect_err("the default-configured gate must reject a presentation for another audience");
    match failure.err {
        TransactionError::InstructionError(GATE_IX_INDEX, InstructionError::Custom(code))
            if code == AUDIENCE_MISMATCH_CODE => {}
        other => panic!(
            "expected gate rejection InstructionError({GATE_IX_INDEX}, \
             Custom({AUDIENCE_MISMATCH_CODE})) = GateError::AudienceMismatch, got {other:?}"
        ),
    }
}

#[test]
fn a_non_admin_cannot_change_the_expected_audience() {
    // The config admin (the program's upgrade authority) is the only key allowed to retarget condition
    // 4. A different signer's `set_expected_aud` must revert with `UnauthorizedGateAdmin`, so the trust
    // anchor cannot be hijacked after deploy.
    let (mut svm, _admin) = gate_loaded_svm_with_admin();
    let attacker = Keypair::new();
    svm.airdrop(&attacker.pubkey(), 1_000_000_000)
        .expect("airdrop to attacker");

    let failure = send_signed(
        &mut svm,
        &[set_expected_aud_ix(
            &attacker.pubkey(),
            "x509_hash:attacker-chosen-verifier",
        )],
        &[&attacker],
    )
    .expect_err("a non-admin must not be able to change the expected audience");
    match failure {
        TransactionError::InstructionError(0, InstructionError::Custom(code))
            if code == UNAUTHORIZED_GATE_ADMIN_CODE => {}
        other => panic!(
            "expected InstructionError(0, Custom({UNAUTHORIZED_GATE_ADMIN_CODE})) = \
             GateError::UnauthorizedGateAdmin, got {other:?}"
        ),
    }
}
