//! Phase 2 · P2-T10 — the IFF-positive: a presentation satisfying ALL six on-chain conditions is
//! ACCEPTED by the deployed gate.
//!
//! This is the positive half of the Phase-2 acceptance benchmark (`plans/ROADMAP.md`): the gate
//! accepts a transaction IFF every condition the chain can check holds. Driven through the real
//! two-instruction transaction `[secp256r1 verify (index 0), verify_bound_presentation (index 1)]`
//! against the deployed `eudi_gate.so`, it exercises in one shot all six on-chain conditions:
//!   1. the secp256r1 precompile verifies the holder's P-256 KB-JWT signature (index 0);
//!   2. the commitment re-derived from the bound inputs equals the signed `nonce`;
//!   3. the bound `solana_pubkey` is the transaction's Ed25519 signer;
//!   4. the KB-JWT `aud` equals the configured verifier `client_id`;
//!   6. `iat ≤ now < expiry` against the on-chain clock AND the one-time nonce PDA is unconsumed;
//!   7. the holder key is attested as rooted in a trusted issuer.
//!
//! (Condition 5, `sd_hash`, is verified off-chain by the verifier — ADR-0006 — never on the gate.)
//! Each of the seven must-fail twins (P2-T11–T16, T18) breaks exactly ONE of these and is rejected.
//!
//! Behind the `bpf-program` cargo feature (loads `target/deploy/eudi_gate.so`); run after
//! `anchor build` with `cargo test -p gate-tests --features bpf-program`.
#![cfg(feature = "bpf-program")]

mod common;

use common::{gate_instructions, gate_loaded_svm_with_trusted_holder, gate_program_id};
use solana_keypair::Keypair;
use solana_signer::Signer as _;
use solana_transaction::Transaction;

#[test]
fn deployed_gate_accepts_a_presentation_satisfying_all_six_on_chain_conditions() {
    let program_id = gate_program_id();
    let agent = Keypair::new();

    // The shared test holder is registered + attested (condition 7) and the clock is inside the
    // validity window; the presentation is bound to the agent AND the agent co-signs.
    let mut svm = gate_loaded_svm_with_trusted_holder();
    svm.airdrop(&agent.pubkey(), 1_000_000_000)
        .expect("airdrop to agent");

    let ixs = gate_instructions(&agent.pubkey(), &agent.pubkey(), &program_id);
    let tx = Transaction::new_signed_with_payer(
        &ixs,
        Some(&agent.pubkey()),
        &[&agent],
        svm.latest_blockhash(),
    );

    svm.send_transaction(tx).map(|_| ()).expect(
        "all six on-chain conditions hold, so the deployed gate must accept the presentation",
    );
}
