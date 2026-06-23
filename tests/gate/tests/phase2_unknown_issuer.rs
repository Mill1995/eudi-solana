//! Phase 2 · P2-T16 — a holder not attested as rooted in a trusted issuer must PROVABLY fail with
//! `GateError::UntrustedIssuer`.
//!
//! The presentation is otherwise fully valid (precompile, commitment, signer, audience and validity
//! window all hold), but no `HolderBinding` PDA exists for the holder key — so the deployed handler's
//! condition 7 finds the binding account System-owned and reverts with the SPECIFIC `UntrustedIssuer`
//! (custom code 6006) at the gate instruction (index 1). Condition 7 is checked BEFORE nonce
//! consumption, so the nonce PDA is left unconsumed — asserted here, pinning that ordering.
//!
//! Behind the `bpf-program` cargo feature (loads `target/deploy/eudi_gate.so`); run after
//! `anchor build` with `cargo test -p gate-tests --features bpf-program`.
#![cfg(feature = "bpf-program")]

mod common;

use common::{
    bound_commitment_digest, gate_instructions, gate_loaded_svm, gate_program_id, nonce_pda,
    GATE_IX_INDEX, UNTRUSTED_ISSUER_CODE,
};
use solana_instruction_error::InstructionError;
use solana_keypair::Keypair;
use solana_signer::Signer as _;
use solana_transaction::Transaction;
use solana_transaction_error::TransactionError;

#[test]
fn a_presentation_from_an_unattested_holder_reverts_with_untrusted_issuer() {
    let program_id = gate_program_id();
    let agent = Keypair::new();

    // gate_loaded_svm (NOT the trusted-holder variant): no HolderBinding exists for the test holder.
    let mut svm = gate_loaded_svm();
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
        .expect_err("a presentation from an unattested holder must be rejected");
    match failure.err {
        TransactionError::InstructionError(GATE_IX_INDEX, InstructionError::Custom(code))
            if code == UNTRUSTED_ISSUER_CODE => {}
        other => panic!(
            "expected gate rejection InstructionError({GATE_IX_INDEX}, \
             Custom({UNTRUSTED_ISSUER_CODE})) = GateError::UntrustedIssuer, got {other:?}"
        ),
    }

    // Condition 7 precedes nonce consumption, so the one-time nonce PDA is left unconsumed.
    let pda = nonce_pda(&bound_commitment_digest(&agent.pubkey()));
    assert!(
        svm.get_account(&pda).is_none(),
        "the nonce PDA must remain unconsumed when condition 7 fails first"
    );
}
