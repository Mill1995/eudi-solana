//! Phase 2 · P2-T12 — a wrong signer must PROVABLY fail with `GateError::SignerMismatch`.
//!
//! A presentation validly bound to one account (the commitment + the gate's `solana_pubkey` arg fold
//! in the agent's key) is carried by a DIFFERENT Ed25519 signer. Conditions 1 (precompile) and 2
//! (commitment == signed nonce) still hold, so the deployed handler reaches condition 3 and reverts
//! with the SPECIFIC `SignerMismatch` (custom code 6000) at the gate instruction (index 1) — before
//! the nonce is consumed. This stops a captured presentation from being replayed under another key.
//!
//! Behind the `bpf-program` cargo feature (loads `target/deploy/eudi_gate.so`); run after
//! `anchor build` with `cargo test -p gate-tests --features bpf-program`.
#![cfg(feature = "bpf-program")]

mod common;

use common::{
    gate_instructions, gate_loaded_svm, gate_program_id, GATE_IX_INDEX, SIGNER_MISMATCH_CODE,
};
use solana_instruction_error::InstructionError;
use solana_keypair::Keypair;
use solana_signer::Signer as _;
use solana_transaction::Transaction;
use solana_transaction_error::TransactionError;

#[test]
fn a_presentation_carried_by_the_wrong_signer_reverts_with_signer_mismatch() {
    let program_id = gate_program_id();
    let agent = Keypair::new(); // the presentation is bound to this account ...
    let attacker = Keypair::new(); // ... but the attacker tries to carry it.

    let mut svm = gate_loaded_svm();
    svm.airdrop(&attacker.pubkey(), 1_000_000_000)
        .expect("airdrop to attacker");

    // Bound to the agent, signed by the attacker: condition 3 fails before the nonce is consumed and
    // before the condition-7 holder check, so the plain SVM (no trusted holder) suffices.
    let ixs = gate_instructions(&agent.pubkey(), &attacker.pubkey(), &program_id);
    let tx = Transaction::new_signed_with_payer(
        &ixs,
        Some(&attacker.pubkey()),
        &[&attacker],
        svm.latest_blockhash(),
    );

    let failure = svm
        .send_transaction(tx)
        .map(|_| ())
        .expect_err("a presentation carried by a different signer must be rejected");
    match failure.err {
        TransactionError::InstructionError(GATE_IX_INDEX, InstructionError::Custom(code))
            if code == SIGNER_MISMATCH_CODE => {}
        other => panic!(
            "expected gate rejection InstructionError({GATE_IX_INDEX}, \
             Custom({SIGNER_MISMATCH_CODE})) = GateError::SignerMismatch, got {other:?}"
        ),
    }
}
