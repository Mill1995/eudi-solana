//! Phase 2 · P2-T03 — the validity window (`iat ≤ now < expiry`) is parsed from the KB-JWT and
//! enforced against the on-chain clock (gate condition 6's time bound).
//!
//! The deployed `verify_bound_presentation` reads `iat` from the precompile-verified KB-JWT, takes
//! `now` from the `Clock` sysvar, and uses the commitment-bound `expiry` argument. This proves the
//! happy boundaries through the real handler: a presentation is accepted when `now` sits at the
//! INCLUSIVE lower bound (`now == iat`) and just below the exclusive upper bound (`now == expiry-1`).
//! The must-fail twins (`now < iat` ⇒ `NotYetValid`, `now ≥ expiry` ⇒ `Expired`) are P2-T14; the
//! pure window/parsing logic is unit-tested in `eudi_gate::binding`.
//!
//! Behind the `bpf-program` cargo feature (loads `target/deploy/eudi_gate.so`); run after
//! `anchor build` with `cargo test -p gate-tests --features bpf-program`.
#![cfg(feature = "bpf-program")]

mod common;

use common::{
    gate_instructions, gate_loaded_svm_with_trusted_holder, gate_program_id, set_unix_timestamp,
    EXPIRY, KB_JWT_IAT,
};
use solana_keypair::Keypair;
use solana_signer::Signer as _;
use solana_transaction::Transaction;

/// Submit a validly-bound, co-signed presentation with the on-chain clock warped to `now`, and
/// require the dispatched handler to ACCEPT it. A fresh SVM + agent per call keeps the nonce PDA
/// unconsumed, so acceptance turns solely on the validity window.
fn gate_accepts_with_clock_at(now: i64) {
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
    svm.send_transaction(tx)
        .map(|_| ())
        .expect("a presentation with iat <= now < expiry must be accepted by the deployed handler");
}

#[test]
fn accepts_at_the_inclusive_lower_bound_now_equals_iat() {
    gate_accepts_with_clock_at(KB_JWT_IAT);
}

#[test]
fn accepts_just_inside_the_upper_bound_now_equals_expiry_minus_one() {
    gate_accepts_with_clock_at((EXPIRY - 1) as i64);
}
