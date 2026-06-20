//! Phase 0 · P0-T07 — a tampered signature/message must PROVABLY fail.
//!
//! Flipping a single bit of either the signature or the message breaks the secp256r1
//! verification, and the precompile must reject the whole transaction with the SPECIFIC
//! `PrecompileError::InvalidSignature` — not a panic, and not some unrelated error that
//! would only coincidentally look like a rejection.
//!
//! Each test pins the result to its valid twin: the same key, message, and submission
//! harness ([`common::run_precompile`]) are used for both the accepted and the rejected
//! case, so the flipped bit is provably the ONLY cause of the rejection. See plans/PROCESS.md.

use gate_tests::{assert_rejected_invalid_signature, run_precompile, sign_low_s, test_pubkey};

const MESSAGE: &[u8] = b"bind: agent action #7 over solana account";

#[test]
fn valid_signature_is_accepted_then_a_flipped_signature_byte_is_rejected() {
    let pubkey = test_pubkey();

    // Twin 1: the untampered signature verifies.
    let valid = run_precompile(MESSAGE, &sign_low_s(MESSAGE), &pubkey);
    assert!(valid.is_ok(), "valid twin must be accepted: {valid:?}");

    // Twin 2: flip one bit of the signature — the only change — and it must be rejected.
    // Byte 10 is a high-order byte of the 32-byte big-endian `r` scalar (the sig is r‖s), so
    // the corrupted signature stays a valid in-range scalar pair and is rejected by the
    // precompile's ECDSA verification itself, not by a cheap structural pre-check.
    let mut signature = sign_low_s(MESSAGE);
    signature[10] ^= 0x01;
    assert_rejected_invalid_signature(run_precompile(MESSAGE, &signature, &pubkey));
}

#[test]
fn valid_message_is_accepted_then_a_flipped_message_byte_is_rejected() {
    let pubkey = test_pubkey();
    let signature = sign_low_s(MESSAGE);

    // Twin 1: signature over MESSAGE verifies against MESSAGE.
    let valid = run_precompile(MESSAGE, &signature, &pubkey);
    assert!(valid.is_ok(), "valid twin must be accepted: {valid:?}");

    // Twin 2: present the SAME signature over a one-bit-different message. The signature no
    // longer matches the message bytes the precompile verifies, so it must be rejected.
    let mut tampered = MESSAGE.to_vec();
    tampered[0] ^= 0x01;
    assert_rejected_invalid_signature(run_precompile(&tampered, &signature, &pubkey));
}
