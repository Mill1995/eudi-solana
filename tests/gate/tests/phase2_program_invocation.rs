//! Phase 2 · P2-T00 — load the BPF-compiled `eudi_gate` into litesvm and prove the *dispatched*
//! instruction, not just its parts.
//!
//! The phase-1 litesvm tests (phase1_gate_happy.rs, phase1_signer_binding.rs) exercise the gate's
//! binding logic as host free functions over a synthetic Instructions sysvar. They pin conditions
//! 2 and 3, but they bypass the actual deployed instruction — Anchor's account validation, the
//! Borsh deserialization of the args, and reading the precompile at the program-controlled index 0
//! of the *real* Instructions sysvar. Until now that handler path was covered only by the slower
//! validator e2e (P1-T08).
//!
//! This test closes that gap in-process: it loads `target/deploy/eudi_gate.so` at the program's own
//! `declare_id!` address and submits the real two-instruction transaction
//! `[secp256r1 verify ix (index 0), verify_bound_presentation ix (index 1)]`. The dispatched
//! handler must ACCEPT a validly-bound presentation under its bound signer, and REJECT the
//! wrong-signer twin with the SPECIFIC `GateError::SignerMismatch` (Anchor custom code 6000). Every
//! later on-chain condition (P2-T02–T07, P2-T10 and their must-fail twins) is added to this same
//! handler, so routing the happy path through here makes the litesvm layer the true primary gate.
//!
//! Behind the `bpf-program` cargo feature: it needs the `.so`, which `anchor build` produces with
//! the Solana/Anchor toolchain (outside the CC sandbox). The default `cargo test --workspace`
//! leaves the feature off and stays toolchain-free; CI runs this target after the build with
//! `cargo test -p gate-tests --features bpf-program` (mirroring the e2e being its own vitest
//! project). The two-instruction transaction (incl. the nonce PDA + system program accounts) is
//! built by the shared `common` helper, so this test and the other program tests cannot drift.
#![cfg(feature = "bpf-program")]

mod common;

use common::{
    gate_instructions, gate_program_id, GATE_IX_INDEX, GATE_SO_PATH, SIGNER_MISMATCH_CODE,
};
use gate_tests::svm_with_precompiles;
use solana_instruction_error::InstructionError;
use solana_keypair::Keypair;
use solana_signer::Signer as _;
use solana_transaction::Transaction;
use solana_transaction_error::TransactionError;

#[test]
fn deployed_gate_accepts_a_validly_bound_presentation() {
    let program_id = gate_program_id();
    let agent = Keypair::new();

    let mut svm = svm_with_precompiles();
    svm.add_program_from_file(program_id, GATE_SO_PATH)
        .expect("load target/deploy/eudi_gate.so — run `anchor build` first");
    svm.airdrop(&agent.pubkey(), 1_000_000_000)
        .expect("airdrop to agent");

    // The presentation is bound to the agent AND the agent co-signs — the IFF-positive through the
    // actual dispatched handler (account validation, Borsh arg decode, index-0 sysvar introspection,
    // and the nonce PDA's creation).
    let ixs = gate_instructions(&agent.pubkey(), &agent.pubkey(), &program_id);
    let tx = Transaction::new_signed_with_payer(
        &ixs,
        Some(&agent.pubkey()),
        &[&agent],
        svm.latest_blockhash(),
    );

    svm.send_transaction(tx).map(|_| ()).expect(
        "the dispatched verify_bound_presentation must accept a validly-bound, co-signed presentation",
    );
}

#[test]
fn deployed_gate_rejects_the_wrong_signer_twin_with_signer_mismatch() {
    let program_id = gate_program_id();
    let agent = Keypair::new(); // the presentation is bound to this account ...
    let attacker = Keypair::new(); // ... but the attacker tries to carry it.

    let mut svm = svm_with_precompiles();
    svm.add_program_from_file(program_id, GATE_SO_PATH)
        .expect("load target/deploy/eudi_gate.so — run `anchor build` first");
    svm.airdrop(&attacker.pubkey(), 1_000_000_000)
        .expect("airdrop to attacker");

    // Bound to the agent (commitment + the gate's `solana_pubkey` arg), but the gate's `signer`
    // account and the tx signer are the attacker: condition 1 (precompile) and condition 2
    // (commitment == signed nonce) still hold, so condition 3 fails BEFORE the nonce is consumed.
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
