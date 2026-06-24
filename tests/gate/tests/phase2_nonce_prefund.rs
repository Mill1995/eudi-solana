//! Phase 2 · security audit F5 (ISSUE-0005) — the nonce PDA's creation must be prefund-resilient.
//!
//! `consume_nonce` used `system_program::create_account`, which fails if the destination already
//! holds lamports. The nonce PDA's address is deterministic (SHA-256 of the bound inputs), so a flow
//! observer could pre-fund it by 1 lamport to permanently block that exact presentation — a griefing
//! DoS. The fix tops up only the rent shortfall then `allocate`s + `assign`s the PDA, which tolerate a
//! pre-funded (but still System-owned, data-empty) account. This pins that a valid presentation whose
//! nonce PDA was pre-funded is STILL accepted, and the nonce ends up consumed (program-owned).
//!
//! Behind the `bpf-program` cargo feature (loads `target/deploy/eudi_gate.so`); run after
//! `anchor build` with `cargo test -p gate-tests --features bpf-program`.
#![cfg(feature = "bpf-program")]

mod common;

use common::{
    bound_commitment_digest, gate_instructions, gate_loaded_svm_with_trusted_holder,
    gate_program_id, nonce_pda, SYSTEM_PROGRAM_ID,
};
use solana_keypair::Keypair;
use solana_signer::Signer as _;
use solana_transaction::Transaction;

#[test]
fn a_prefunded_nonce_pda_does_not_block_a_valid_presentation() {
    let program_id = gate_program_id();
    let agent = Keypair::new();
    let mut svm = gate_loaded_svm_with_trusted_holder();
    svm.airdrop(&agent.pubkey(), 1_000_000_000)
        .expect("airdrop to agent");

    // The attacker pre-funds the deterministic nonce PDA for this presentation's commitment — the F5
    // griefing vector that made the old `create_account` fail. The runtime forbids an account below
    // its rent-exempt minimum, so the cheapest grief is to fund the PDA to the 0-data rent-exempt
    // minimum; that is still LESS than the `NonceState` account's rent, so the gate must top up the
    // shortfall before allocating. (Any lamports on the destination broke the old `create_account`.)
    let pda = nonce_pda(&bound_commitment_digest(&agent.pubkey()));
    let prefund = svm.minimum_balance_for_rent_exemption(0);
    svm.airdrop(&pda, prefund).expect("prefund the nonce PDA");
    let prefunded = svm
        .get_account(&pda)
        .expect("the prefunded nonce PDA exists");
    assert_eq!(
        prefunded.owner, SYSTEM_PROGRAM_ID,
        "the prefunded PDA is System-owned (the griefing state)"
    );
    assert!(
        prefunded.data.is_empty(),
        "the prefunded PDA has no data yet"
    );

    // The otherwise-valid presentation must still be accepted despite the prefunding.
    let ixs = gate_instructions(&agent.pubkey(), &agent.pubkey(), &program_id);
    let tx = Transaction::new_signed_with_payer(
        &ixs,
        Some(&agent.pubkey()),
        &[&agent],
        svm.latest_blockhash(),
    );
    svm.send_transaction(tx).map(|_| ()).expect(
        "a valid presentation must still be accepted when its nonce PDA was pre-funded (F5)",
    );

    // The nonce is now consumed: program-owned with the NonceState marker written.
    let consumed = svm
        .get_account(&pda)
        .expect("the nonce PDA exists after consumption");
    assert_eq!(
        consumed.owner, program_id,
        "the consumed nonce PDA is program-owned"
    );
    assert!(
        !consumed.data.is_empty(),
        "the consumed nonce PDA holds the NonceState marker"
    );
}
