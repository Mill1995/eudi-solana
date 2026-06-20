//! Phase 0 · P0-T03 — Precompile smoke test (the FIRST thing to get green).
//!
//! Proves the SIMD-0075 secp256r1 precompile is reachable and verifies a valid low-S
//! P-256 signature in-process under litesvm. Everything downstream depends on this; if
//! it cannot pass, STOP and report (see plans/ISSUES.md), do not work around it.

use gate_tests::{run_precompile, sign_low_s, test_pubkey};

#[test]
fn precompile_accepts_valid_low_s_signature() {
    let message = b"phase-0 hello: solana verifies the secp256r1 curve";
    let result = run_precompile(message, &sign_low_s(message), &test_pubkey());
    assert!(
        result.is_ok(),
        "valid P-256 signature must verify via the precompile: {result:?}"
    );
}
