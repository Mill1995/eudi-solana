//! Phase 2 · P2-T13 — a stale nonce (the gate re-derives a commitment that is NOT the signed nonce)
//! must PROVABLY fail with `GateError::CommitmentMismatch`.
//!
//! The holder signs a KB-JWT whose `nonce` commits to one freshness, but the gate instruction's
//! arguments carry a DIFFERENT freshness. The deployed handler re-derives the commitment from its
//! arguments and finds it is not the signed nonce, reverting with the SPECIFIC `CommitmentMismatch`
//! (custom code 6001) at the gate instruction (index 1). Every other condition holds — the precompile
//! still verifies the real signature (condition 1), the agent co-signs (3), the audience (4), window
//! (6) and issuer trust (7) are valid — so the rejection is attributable to the commitment binding
//! alone. (Equivalent stale variants: altering the action tag or expiry; freshness stands in for any
//! bound field the gate folds into the commitment.)
//!
//! Behind the `bpf-program` cargo feature (loads `target/deploy/eudi_gate.so`); run after
//! `anchor build` with `cargo test -p gate-tests --features bpf-program`.
#![cfg(feature = "bpf-program")]

mod common;

use common::{
    build_gate_instructions, gate_loaded_svm_with_trusted_holder, gate_program_id, GateTxSpec,
    COMMITMENT_MISMATCH_CODE, GATE_IX_INDEX,
};
use solana_instruction_error::InstructionError;
use solana_keypair::Keypair;
use solana_signer::Signer as _;
use solana_transaction::Transaction;
use solana_transaction_error::TransactionError;

#[test]
fn a_stale_nonce_reverts_with_commitment_mismatch() {
    let program_id = gate_program_id();
    let agent = Keypair::new();

    let mut svm = gate_loaded_svm_with_trusted_holder();
    svm.airdrop(&agent.pubkey(), 1_000_000_000)
        .expect("airdrop to agent");

    // The signed nonce commits to the canonical freshness; the gate ARGS carry a different one, so
    // the re-derived commitment ≠ the signed nonce — breaking ONLY condition 2.
    let spec = GateTxSpec::valid().with_arg_freshness([0xF2u8; 32]);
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
        .expect_err("a re-derived commitment that is not the signed nonce must be rejected");
    match failure.err {
        TransactionError::InstructionError(GATE_IX_INDEX, InstructionError::Custom(code))
            if code == COMMITMENT_MISMATCH_CODE => {}
        other => panic!(
            "expected gate rejection InstructionError({GATE_IX_INDEX}, \
             Custom({COMMITMENT_MISMATCH_CODE})) = GateError::CommitmentMismatch, got {other:?}"
        ),
    }
}
