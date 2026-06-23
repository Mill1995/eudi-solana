//! Phase 2 · P2-T15 — a KB-JWT addressed to a different verifier must PROVABLY fail with
//! `GateError::AudienceMismatch`.
//!
//! The holder signs a KB-JWT whose `aud` is NOT the gate's configured verifier `client_id`, while the
//! nonce still commits correctly. Conditions 1–3 hold; the deployed handler reaches condition 4,
//! finds the audience does not match `binding::VERIFIER_CLIENT_ID`, and reverts with the SPECIFIC
//! `AudienceMismatch` (custom code 6002) at the gate instruction (index 1). This stops a presentation
//! made for one verifier from being replayed at another (`aud` is not folded into the commitment, so
//! the gate pins it against trusted program config — see P2-T04).
//!
//! Behind the `bpf-program` cargo feature (loads `target/deploy/eudi_gate.so`); run after
//! `anchor build` with `cargo test -p gate-tests --features bpf-program`.
#![cfg(feature = "bpf-program")]

mod common;

use common::{
    build_gate_instructions, gate_loaded_svm_with_trusted_holder, gate_program_id, GateTxSpec,
    AUDIENCE_MISMATCH_CODE, GATE_IX_INDEX,
};
use solana_instruction_error::InstructionError;
use solana_keypair::Keypair;
use solana_signer::Signer as _;
use solana_transaction::Transaction;
use solana_transaction_error::TransactionError;

#[test]
fn a_presentation_for_another_verifier_reverts_with_audience_mismatch() {
    let program_id = gate_program_id();
    let agent = Keypair::new();

    let mut svm = gate_loaded_svm_with_trusted_holder();
    svm.airdrop(&agent.pubkey(), 1_000_000_000)
        .expect("airdrop to agent");

    // The signed KB-JWT is addressed to a different verifier; the nonce still commits correctly, so
    // ONLY condition 4 (audience) is broken.
    let spec = GateTxSpec::valid().with_signed_aud("https://verifier.attacker.example");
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
        .expect_err("a presentation addressed to another verifier must be rejected");
    match failure.err {
        TransactionError::InstructionError(GATE_IX_INDEX, InstructionError::Custom(code))
            if code == AUDIENCE_MISMATCH_CODE => {}
        other => panic!(
            "expected gate rejection InstructionError({GATE_IX_INDEX}, \
             Custom({AUDIENCE_MISMATCH_CODE})) = GateError::AudienceMismatch, got {other:?}"
        ),
    }
}
