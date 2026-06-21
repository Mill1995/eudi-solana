//! Phase 2 · P2-T02 — the nonce PDA is created AND marked consumed atomically within the validating
//! instruction (gate condition 6, the no-replay state).
//!
//! A valid, co-signed presentation drives the dispatched `verify_bound_presentation`, which — after
//! the precompile + commitment + signer checks — creates the one-time nonce PDA (seeded by the
//! commitment digest) and writes its consumed marker, all in the SAME instruction. Solana executes
//! an instruction atomically (commit-or-revert as a whole), so there is no check-then-act gap: the
//! account does not exist before the tx and is owned by the gate program after it. The replay that
//! re-derives this same PDA and must fail with `NonceConsumed` is P2-T11.
//!
//! Behind the `bpf-program` cargo feature (loads `target/deploy/eudi_gate.so`); run after
//! `anchor build` with `cargo test -p gate-tests --features bpf-program`.
#![cfg(feature = "bpf-program")]

mod common;

use common::{
    bound_commitment_digest, gate_instructions, gate_program_id, nonce_pda, GATE_SO_PATH,
};
use eudi_gate::nonce::NonceState;
use gate_tests::svm_with_precompiles;
use solana_keypair::Keypair;
use solana_signer::Signer as _;
use solana_transaction::Transaction;

#[test]
fn valid_proof_creates_and_consumes_the_nonce_pda_in_one_instruction() {
    let program_id = gate_program_id();
    let agent = Keypair::new();
    let pda = nonce_pda(&bound_commitment_digest(&agent.pubkey()));

    let mut svm = svm_with_precompiles();
    svm.add_program_from_file(program_id, GATE_SO_PATH)
        .expect("load target/deploy/eudi_gate.so — run `anchor build` first");
    svm.airdrop(&agent.pubkey(), 1_000_000_000)
        .expect("airdrop to agent");

    // Before: the nonce has never been spent, so its PDA does not exist.
    assert!(
        svm.get_account(&pda).is_none(),
        "the nonce PDA must not exist before the presentation is gated"
    );

    let ixs = gate_instructions(&agent.pubkey(), &agent.pubkey(), &program_id);
    let tx = Transaction::new_signed_with_payer(
        &ixs,
        Some(&agent.pubkey()),
        &[&agent],
        svm.latest_blockhash(),
    );
    svm.send_transaction(tx)
        .map(|_| ())
        .expect("a validly-bound, co-signed presentation must be accepted");

    // After: the SAME instruction created the nonce account and handed it to the gate program — the
    // consumed marker. Its existence is what a replay (P2-T11) will collide with.
    let consumed = svm
        .get_account(&pda)
        .expect("the nonce PDA must exist after the presentation is gated (created + consumed)");
    assert_eq!(
        consumed.owner, program_id,
        "the consumed nonce account must be owned by the gate program"
    );
    assert_eq!(
        consumed.data.len(),
        NonceState::SIZE,
        "the consumed nonce account must hold the NonceState marker"
    );
}
