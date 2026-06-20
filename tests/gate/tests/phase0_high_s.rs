//! Phase 0 · P0-T08 — a high-S (malleable) signature must PROVABLY fail.
//!
//! For every ECDSA signature `(r, s)` there is a second, equally-valid signature `(r, n - s)`
//! over the same message — signature malleability. SIMD-0075 closes this by accepting only
//! the canonical low-S form. This test proves the precompile enforces it: the low-S twin is
//! accepted, and the high-S twin (identical key and message, only `s` replaced by `n - s`)
//! is rejected with the SPECIFIC `PrecompileError::InvalidSignature`.
//!
//! Both twins differ ONLY in the S value, so a rejection here is provably the low-S rule
//! firing — not a bad message, key, or harness. And because [`common::sign_high_s`] proves
//! off-chain that the high-S twin is still a *valid* ECDSA signature, the rejection cannot be
//! blamed on a broken signature either: the precompile accepts/rejects identical-but-for-S
//! inputs, so the low-S policy is the sole cause. See plans/PROCESS.md.

use gate_tests::{
    assert_rejected_invalid_signature, run_precompile, sign_high_s, sign_low_s, test_pubkey,
};

const MESSAGE: &[u8] = b"bind: agent action #8, malleability must not pass";

#[test]
fn low_s_is_accepted_then_its_high_s_twin_is_rejected() {
    let pubkey = test_pubkey();

    // Twin 1: the canonical low-S signature verifies.
    let low = run_precompile(MESSAGE, &sign_low_s(MESSAGE), &pubkey);
    assert!(low.is_ok(), "low-S twin must be accepted: {low:?}");

    // Twin 2: the malleable (r, n - s) form of the SAME signature must be rejected.
    assert_rejected_invalid_signature(run_precompile(MESSAGE, &sign_high_s(MESSAGE), &pubkey));
}
