//! Phase 2 · security audit F3 (ISSUE-0005) — issuer revocation must CASCADE to already-bridged
//! holders.
//!
//! `remove_trusted_issuer` closes the `IssuerAttestation`, but the `HolderBinding` it backed remains.
//! Before this fix the gate only checked the binding existed, so a holder kept passing condition 7
//! after its issuer was revoked. The gate now re-derives the attestation from the binding's stored
//! issuer and requires it to STILL exist, so a holder whose issuer was revoked is rejected with the
//! SPECIFIC `GateError::UntrustedIssuer` (custom code 6006) at the gate instruction (index 1) — even
//! though its binding is untouched. Condition 7 precedes nonce consumption, so the nonce is left
//! unconsumed.
//!
//! Behind the `bpf-program` cargo feature (loads `target/deploy/eudi_gate.so`); run after
//! `anchor build` with `cargo test -p gate-tests --features bpf-program`.
#![cfg(feature = "bpf-program")]

mod common;

use common::{
    add_issuer_ix, attest_holder_ix, bound_commitment_digest, gate_instructions, gate_loaded_svm,
    gate_program_id, holder_binding_pda, init_registry_ix, nonce_pda, remove_issuer_ix,
    send_signed, set_program_upgrade_authority, test_holder_key_hash, GATE_IX_INDEX, TEST_ISSUER,
    UNTRUSTED_ISSUER_CODE,
};
use solana_instruction_error::InstructionError;
use solana_keypair::Keypair;
use solana_signer::Signer as _;
use solana_transaction::Transaction;
use solana_transaction_error::TransactionError;

#[test]
fn a_presentation_from_a_holder_whose_issuer_was_revoked_reverts_with_untrusted_issuer() {
    let program_id = gate_program_id();
    let admin = Keypair::new();
    // The test drives the admin instructions directly (it must hold the admin key to revoke), so it
    // does its own registry/issuer/holder setup rather than using `gate_loaded_svm_with_trusted_holder`.
    let mut svm = gate_loaded_svm();
    svm.airdrop(&admin.pubkey(), 1_000_000_000)
        .expect("airdrop to admin");
    set_program_upgrade_authority(&mut svm, &admin.pubkey());
    send_signed(&mut svm, &[init_registry_ix(&admin.pubkey())], &[&admin]).expect("init registry");
    send_signed(
        &mut svm,
        &[add_issuer_ix(&admin.pubkey(), &TEST_ISSUER)],
        &[&admin],
    )
    .expect("register the test issuer");
    send_signed(
        &mut svm,
        &[attest_holder_ix(
            &admin.pubkey(),
            &test_holder_key_hash(),
            &TEST_ISSUER,
        )],
        &[&admin],
    )
    .expect("attest the shared test holder under the issuer");

    // Positive control: while the issuer is trusted, a presentation from this holder is ACCEPTED —
    // so the post-revocation rejection below is attributable to the revocation alone, not to some
    // other broken condition. (Uses its own agent, so it consumes only its own nonce.)
    let before = Keypair::new();
    svm.airdrop(&before.pubkey(), 1_000_000_000)
        .expect("airdrop to the pre-revocation agent");
    let accepted = gate_instructions(&before.pubkey(), &before.pubkey(), &program_id);
    let tx = Transaction::new_signed_with_payer(
        &accepted,
        Some(&before.pubkey()),
        &[&before],
        svm.latest_blockhash(),
    );
    svm.send_transaction(tx)
        .map(|_| ())
        .expect("the attested holder is accepted while its issuer is trusted");

    // Revoke the issuer: its attestation PDA is closed. The holder binding is NOT touched.
    send_signed(
        &mut svm,
        &[remove_issuer_ix(&admin.pubkey(), &TEST_ISSUER)],
        &[&admin],
    )
    .expect("revoke the test issuer");

    // A fresh presentation from the SAME holder (new agent ⇒ new commitment ⇒ unconsumed nonce) must
    // now be rejected: the binding still exists, but its issuer's attestation is gone.
    let after = Keypair::new();
    svm.airdrop(&after.pubkey(), 1_000_000_000)
        .expect("airdrop to the post-revocation agent");
    let revoked = gate_instructions(&after.pubkey(), &after.pubkey(), &program_id);
    let tx = Transaction::new_signed_with_payer(
        &revoked,
        Some(&after.pubkey()),
        &[&after],
        svm.latest_blockhash(),
    );
    let failure = svm
        .send_transaction(tx)
        .map(|_| ())
        .expect_err("a presentation whose issuer was revoked must be rejected");
    match failure.err {
        TransactionError::InstructionError(GATE_IX_INDEX, InstructionError::Custom(code))
            if code == UNTRUSTED_ISSUER_CODE => {}
        other => panic!(
            "expected gate rejection InstructionError({GATE_IX_INDEX}, \
             Custom({UNTRUSTED_ISSUER_CODE})) = GateError::UntrustedIssuer, got {other:?}"
        ),
    }

    // The rejection is the revocation cascade, NOT a missing binding: the HolderBinding is intact and
    // program-owned. (This is what distinguishes F3 from the unknown-issuer must-fail.)
    let binding = svm
        .get_account(&holder_binding_pda(&test_holder_key_hash()))
        .expect("the holder binding must still exist after the issuer is revoked");
    assert_eq!(
        binding.owner, program_id,
        "the binding is untouched and program-owned"
    );

    // Condition 7 precedes nonce consumption, so the post-revocation agent's nonce is left unconsumed.
    let pda = nonce_pda(&bound_commitment_digest(&after.pubkey()));
    assert!(
        svm.get_account(&pda).is_none(),
        "the nonce PDA must remain unconsumed when condition 7 fails first"
    );
}
