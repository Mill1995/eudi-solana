//! Phase 2 · P2-T04 — the KB-JWT `aud` is parsed and compared to the configured verifier
//! `client_id` (gate condition 4), which stops a presentation made for one verifier from being
//! replayed at another.
//!
//! The deployed handler calls `binding::assert_audience(&verified, VERIFIER_CLIENT_ID)`; this
//! exercises that check as a host free function (the **L** crate, no SVM): a KB-JWT addressed to
//! the exact configured `client_id` is accepted, and the match is EXACT — an audience that merely
//! starts with the configured value (a look-alike like `…example.evil.com`) is rejected, so the
//! check cannot be defeated by a prefix. The deployed handler's acceptance with this `aud` is also
//! covered by the bpf happy tests (whose KB-JWTs source their `aud` from the same constant); the
//! cross-verifier mismatch through the deployed gate is P2-T15.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use eudi_gate::binding::{assert_audience, VERIFIER_CLIENT_ID};
use eudi_gate::error::GateError;

/// A compact KB-JWT signing input (`header_b64.payload_b64`) addressed to `aud`.
fn signing_input_with_aud(aud: &str) -> Vec<u8> {
    let header = br#"{"alg":"ES256","typ":"kb+jwt"}"#;
    let payload = [
        r#"{"nonce":"n","aud":""#,
        aud,
        r#"","iat":1700000000,"sd_hash":"s"}"#,
    ]
    .concat();
    let mut out = URL_SAFE_NO_PAD.encode(header).into_bytes();
    out.push(b'.');
    out.extend_from_slice(URL_SAFE_NO_PAD.encode(payload).as_bytes());
    out
}

#[test]
fn accepts_the_configured_verifier_client_id() {
    let msg = signing_input_with_aud(VERIFIER_CLIENT_ID);
    assert!(assert_audience(&msg, VERIFIER_CLIENT_ID).is_ok());
}

#[test]
fn audience_match_is_exact_not_a_prefix() {
    // A look-alike audience that starts with the configured client_id must NOT pass — the claim's
    // closing quote pins the full value, closing a prefix-confusion vector.
    let look_alike = format!("{VERIFIER_CLIENT_ID}.evil.com");
    let msg = signing_input_with_aud(&look_alike);
    assert!(matches!(
        assert_audience(&msg, VERIFIER_CLIENT_ID),
        Err(GateError::AudienceMismatch)
    ));
}
