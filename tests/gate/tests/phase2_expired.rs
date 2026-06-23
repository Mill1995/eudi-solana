//! Phase 2 · P2-T14 — a presentation outside its validity window must PROVABLY fail: `Expired` when
//! `now ≥ expiry`, `NotYetValid` when `now < iat`.
//!
//! The deployed handler reads `iat` from the precompile-verified KB-JWT, takes `now` from the `Clock`
//! sysvar, and uses the commitment-bound `expiry` argument (gate condition 6's time bound). Warping
//! the on-chain clock to or past `expiry` reverts with the SPECIFIC `Expired` (custom code 6004);
//! warping it below `iat` reverts with the SPECIFIC `NotYetValid` (custom code 6005) — both at the
//! gate instruction (index 1). Everything else holds (the trusted holder is attested, the commitment
//! and audience match), so the rejection is attributable to the validity window alone. The happy
//! boundaries (`now == iat`, `now == expiry-1`) are the P2-T03 positive.
//!
//! Behind the `bpf-program` cargo feature (loads `target/deploy/eudi_gate.so`); run after
//! `anchor build` with `cargo test -p gate-tests --features bpf-program`.
#![cfg(feature = "bpf-program")]

mod common;

use common::{
    gate_instructions, gate_loaded_svm_with_trusted_holder, gate_program_id, set_unix_timestamp,
    EXPIRED_CODE, EXPIRY, GATE_IX_INDEX, KB_JWT_IAT, NOT_YET_VALID_CODE,
};
use solana_instruction_error::InstructionError;
use solana_keypair::Keypair;
use solana_signer::Signer as _;
use solana_transaction::Transaction;
use solana_transaction_error::TransactionError;

/// Submit a validly-bound, co-signed presentation with the on-chain clock warped to `now`, and
/// require the deployed handler to revert with `expected_code` at the gate instruction (index 1). A
/// fresh SVM + agent per call keeps every other condition valid, so the rejection turns solely on the
/// validity window.
fn gate_rejects_with_clock_at(now: i64, expected_code: u32) {
    let program_id = gate_program_id();
    let agent = Keypair::new();

    let mut svm = gate_loaded_svm_with_trusted_holder();
    set_unix_timestamp(&mut svm, now);
    svm.airdrop(&agent.pubkey(), 1_000_000_000)
        .expect("airdrop to agent");

    let ixs = gate_instructions(&agent.pubkey(), &agent.pubkey(), &program_id);
    let tx = Transaction::new_signed_with_payer(
        &ixs,
        Some(&agent.pubkey()),
        &[&agent],
        svm.latest_blockhash(),
    );
    let failure = svm
        .send_transaction(tx)
        .map(|_| ())
        .expect_err("a presentation outside its validity window must be rejected");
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
fn at_or_after_expiry_reverts_with_expired() {
    // now == expiry: the upper bound is exclusive, so this is the first instant that is expired.
    gate_rejects_with_clock_at(EXPIRY as i64, EXPIRED_CODE);
}

#[test]
fn before_iat_reverts_with_not_yet_valid() {
    // now == iat - 1: one second before the holder-signed issued-at.
    gate_rejects_with_clock_at(KB_JWT_IAT - 1, NOT_YET_VALID_CODE);
}
