//! Phase 2 · P2-T18 — the Phase-0 malleability (high-S) and tamper rejections re-run through the
//! COMPLETE two-instruction gate transaction.
//!
//! P0-T07/P0-T08 proved the bare secp256r1 precompile rejects a tampered or high-S (malleable)
//! signature. This re-asserts that guarantee under the real gate transaction `[secp256r1 verify
//! (index 0), verify_bound_presentation (index 1)]` against the deployed `eudi_gate.so`: the
//! precompile at index 0 rejects the bad signature with the SPECIFIC `PrecompileError::InvalidSignature`
//! BEFORE the gate handler at index 1 ever runs, so no presentation with a non-canonical or tampered
//! signature can reach the gate. Everything else in the transaction is valid (correct bound key,
//! commitment, audience), so the rejection is attributable to the signature alone.
//!
//! Behind the `bpf-program` cargo feature (loads `target/deploy/eudi_gate.so`); run after
//! `anchor build` with `cargo test -p gate-tests --features bpf-program`.
#![cfg(feature = "bpf-program")]

mod common;

use common::{
    build_gate_instructions, gate_loaded_svm, gate_program_id, send_signed, GateTxSpec,
    SignatureMode,
};
use gate_tests::assert_rejected_invalid_signature;
use solana_keypair::Keypair;
use solana_signer::Signer as _;

/// Build the full gate transaction signed with `signature` mode and require the precompile (index 0)
/// to reject it with `PrecompileError::InvalidSignature` before the gate handler at index 1 runs.
fn precompile_rejects_under_the_full_gate(signature: SignatureMode) {
    let program_id = gate_program_id();
    let agent = Keypair::new();

    let mut svm = gate_loaded_svm();
    svm.airdrop(&agent.pubkey(), 1_000_000_000)
        .expect("airdrop to agent");

    let spec = GateTxSpec::valid().with_signature(signature);
    let ixs = build_gate_instructions(&spec, &agent.pubkey(), &agent.pubkey(), &program_id);
    assert_rejected_invalid_signature(send_signed(&mut svm, &ixs, &[&agent]));
}

#[test]
fn a_high_s_signature_is_rejected_under_the_full_gate() {
    precompile_rejects_under_the_full_gate(SignatureMode::HighS);
}

#[test]
fn a_tampered_signature_is_rejected_under_the_full_gate() {
    precompile_rejects_under_the_full_gate(SignatureMode::Tampered);
}
