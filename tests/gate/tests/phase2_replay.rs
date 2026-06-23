//! Phase 2 · P2-T11 — replay of a consumed nonce must PROVABLY fail with `GateError::NonceConsumed`.
//!
//! The first valid presentation creates + consumes the one-time nonce PDA (P2-T02). A replay folds
//! the SAME binding commitment, so it re-derives the SAME nonce PDA — now owned by the gate program —
//! and the deployed handler reverts at nonce consumption with the SPECIFIC `NonceConsumed` (custom
//! code 6003) at the gate instruction (index 1). This is the anti-replay guarantee.
//!
//! The replay must be a DISTINCT transaction, not a byte-identical resubmission: litesvm runs with
//! sigverify on, so a transaction whose signature is already in history is dropped as
//! `AlreadyProcessed` BEFORE the handler runs. Expiring the blockhash gives the replay a fresh recent
//! blockhash (hence a new signature), so it reaches the handler and fails for the RIGHT reason — the
//! consumed nonce — rather than transaction dedup.
//!
//! Behind the `bpf-program` cargo feature (loads `target/deploy/eudi_gate.so`); run after
//! `anchor build` with `cargo test -p gate-tests --features bpf-program`.
#![cfg(feature = "bpf-program")]

mod common;

use common::{
    gate_instructions, gate_loaded_svm_with_trusted_holder, gate_program_id, GATE_IX_INDEX,
    NONCE_CONSUMED_CODE,
};
use solana_instruction_error::InstructionError;
use solana_keypair::Keypair;
use solana_signer::Signer as _;
use solana_transaction::Transaction;
use solana_transaction_error::TransactionError;

#[test]
fn replaying_a_consumed_nonce_reverts_with_nonce_consumed() {
    let program_id = gate_program_id();
    let agent = Keypair::new();

    let mut svm = gate_loaded_svm_with_trusted_holder();
    svm.airdrop(&agent.pubkey(), 1_000_000_000)
        .expect("airdrop to agent");

    // The same bound commitment for both submissions → the SAME one-time nonce PDA.
    let ixs = gate_instructions(&agent.pubkey(), &agent.pubkey(), &program_id);

    // 1st: a valid presentation is accepted and consumes the nonce PDA.
    let first = Transaction::new_signed_with_payer(
        &ixs,
        Some(&agent.pubkey()),
        &[&agent],
        svm.latest_blockhash(),
    );
    svm.send_transaction(first)
        .map(|_| ())
        .expect("the first valid presentation must be accepted and consume the nonce");

    // Expire the blockhash so the replay is a distinct transaction (new signature) that reaches the
    // handler instead of being dropped as AlreadyProcessed.
    svm.expire_blockhash();

    // 2nd: the replay re-derives the consumed nonce PDA and must revert with the SPECIFIC variant.
    let replay = Transaction::new_signed_with_payer(
        &ixs,
        Some(&agent.pubkey()),
        &[&agent],
        svm.latest_blockhash(),
    );
    let failure = svm
        .send_transaction(replay)
        .map(|_| ())
        .expect_err("replaying a consumed nonce must be rejected");
    match failure.err {
        TransactionError::InstructionError(GATE_IX_INDEX, InstructionError::Custom(code))
            if code == NONCE_CONSUMED_CODE => {}
        other => panic!(
            "expected gate rejection InstructionError({GATE_IX_INDEX}, \
             Custom({NONCE_CONSUMED_CODE})) = GateError::NonceConsumed, got {other:?}"
        ),
    }
}
