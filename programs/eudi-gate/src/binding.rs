//! Bind a precompile-verified KB-JWT to a Solana action (gate conditions 2 and 3).
//!
//! See docs/protocol/nonce-commitment.md: the commitment re-derived from the *claimed*
//! `solana_pubkey` + `freshness_random` + `action_tag` + `expiry` must equal the `nonce` the
//! holder signed inside the KB-JWT (condition 2), and that `solana_pubkey` must be the tx's
//! actual Ed25519 signer (condition 3). The message the secp256r1 precompile verified is the JWS
//! signing input `base64url(header).base64url(payload)`; the payload is compact JSON carrying a
//! direct `nonce` claim. The gate re-derives the commitment and confirms that exact nonce claim
//! is present — no on-chain CBOR, just a minimal compact-JSON scan that matches a claim only at a
//! top-level member boundary and rejects duplicates (`object_member`, so the gate reads the same
//! claim the off-chain verifier's JSON parser would — security audit F4, ISSUE-0005). This is why
//! SD-JWT VC was chosen over mdoc, whose nonce hides in a SessionTranscript CBOR.
//!
//! The `iat ≤ now < expiry` validity window (condition 6's time bound) and the `aud` audience
//! (condition 4) are also checked from the verified KB-JWT here ([`assert_within_validity_window`],
//! [`assert_audience`]); the nonce PDA (condition 6's one-time use) lives in `crate::nonce`. Condition
//! 5 (`sd_hash`) is verified off-chain by the verifier, not here (ADR-0006); issuer trust (condition 7)
//! arrives in a later Phase-2 task.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;

use crate::commitment::derive_commitment;
use crate::error::GateError;

/// The DEFAULT verifier OpenID4VP `client_id` the gate's condition 4 accepts: a presentation's KB-JWT
/// `aud` must equal the configured value, so a proof made for one verifier cannot be replayed at
/// another. As of Phase 4 the expected `aud` is admin-configurable on-chain — it lives in the
/// [`crate::config::GateConfig`] PDA (`init_gate_config` seeds it with this constant; `set_expected_aud`
/// updates it) — so a deployment presenting to the EU hosted verifier (an unknowable-at-compile-time
/// `x509_hash:<hash>` client_id) can retarget condition 4 without a redeploy. This constant remains the
/// self-hosted-verifier default and the value the litesvm happy-path KB-JWTs source their `aud` from.
pub const VERIFIER_CLIENT_ID: &str = "https://verifier.eudi.example";

/// Assert the KB-JWT the precompile verified carries, as its `nonce`, the commitment re-derived
/// from the bound inputs.
///
/// `verified_message` is the JWS signing input (`header_b64.payload_b64`) returned by
/// [`crate::introspection::load_verified_message`]. Returns [`GateError::CommitmentMismatch`]
/// when the re-derived commitment is not the signed nonce — including a malformed or
/// undecodable payload, which fails closed (the binding cannot be confirmed).
pub fn assert_commitment_is_signed_nonce(
    verified_message: &[u8],
    solana_pubkey: &[u8; 32],
    action_tag: &[u8; 32],
    freshness_random: &[u8; 32],
    expiry: u64,
) -> core::result::Result<(), GateError> {
    let commitment = derive_commitment(solana_pubkey, action_tag, freshness_random, expiry);
    let payload_json =
        decode_kb_jwt_payload(verified_message).ok_or(GateError::CommitmentMismatch)?;
    if string_claim_equals(&payload_json, "nonce", &commitment) {
        Ok(())
    } else {
        Err(GateError::CommitmentMismatch)
    }
}

/// Assert the KB-JWT the precompile verified is addressed to THIS verifier (gate condition 4): its
/// `aud` claim equals `expected_aud` (the configured [`VERIFIER_CLIENT_ID`]). Returns
/// [`GateError::AudienceMismatch`] otherwise — including a malformed payload, which fails closed.
/// The match is exact (the claim's closing quote is pinned), so an audience that merely starts with
/// `expected_aud` does not pass.
pub fn assert_audience(
    verified_message: &[u8],
    expected_aud: &str,
) -> core::result::Result<(), GateError> {
    let payload_json =
        decode_kb_jwt_payload(verified_message).ok_or(GateError::AudienceMismatch)?;
    if string_claim_equals(&payload_json, "aud", expected_aud) {
        Ok(())
    } else {
        Err(GateError::AudienceMismatch)
    }
}

/// Assert the commitment's bound `solana_pubkey` equals the transaction's actual Ed25519 signer
/// (gate condition 3). Without this, a presentation validly bound to one account could be replayed
/// under a different tx signer — so the gate requires the claimed `solana_pubkey` (which condition
/// 2 folded into the commitment) to be the signer that actually authorizes this transaction.
/// Returns [`GateError::SignerMismatch`] on a mismatch.
pub fn assert_bound_signer(
    solana_pubkey: &[u8; 32],
    tx_signer: &[u8; 32],
) -> core::result::Result<(), GateError> {
    if solana_pubkey == tx_signer {
        Ok(())
    } else {
        Err(GateError::SignerMismatch)
    }
}

/// Assert the presentation is within its validity window (gate condition 6's time bound):
/// `iat ≤ now < expiry`, where `iat` is the holder-signed issued-at claim in the KB-JWT, `expiry`
/// is the (commitment-bound) instruction argument, and `now` is the on-chain clock's unix time.
///
/// `expiry` is trustworthy because condition 2 folded it into the signed commitment; `iat` is
/// trustworthy because the precompile verified the KB-JWT the holder signed. Returns
/// [`GateError::NotYetValid`] when `now < iat` (or `iat` is missing/unparseable — fail closed: a
/// presentation whose issuance time cannot be read is not yet valid) and [`GateError::Expired`]
/// when `now ≥ expiry`.
pub fn assert_within_validity_window(
    verified_message: &[u8],
    expiry: u64,
    now: i64,
) -> core::result::Result<(), GateError> {
    let payload = decode_kb_jwt_payload(verified_message).ok_or(GateError::NotYetValid)?;
    let iat = parse_iat_claim(&payload).ok_or(GateError::NotYetValid)?;
    if now < iat {
        return Err(GateError::NotYetValid);
    }
    // `now ≥ iat ≥ 0` (a unix-seconds issued-at), so the conversion to compare with the u64 expiry
    // is lossless.
    let now_unsigned = u64::try_from(now).map_err(|_| GateError::NotYetValid)?;
    if now_unsigned >= expiry {
        return Err(GateError::Expired);
    }
    Ok(())
}

/// Parse the integer `iat` (RFC 7519 NumericDate) from a compact KB-JWT payload: the SINGLE
/// top-level `iat` member must be a JSON number of contiguous ASCII digits (no sign, fraction, or
/// exponent). Returns `None` if `iat` is absent, duplicated, not a bare-integer number, or overflows
/// — all fail-closed for the validity-window check. Matching only a top-level member (never a
/// substring inside another value) avoids a parser differential with the off-chain verifier.
///
/// The digit-token check is looser than strict JSON number syntax (e.g. it would accept a
/// leading-zero token like `007` that a conformant parser rejects), but that is not a differential:
/// `iat` is read ONLY here on-chain (no off-chain parser to disagree), and it is a holder-self-
/// asserted lower time bound under the precompile-verified signature, so a holder only ever
/// constrains its own validity window.
fn parse_iat_claim(payload_json: &[u8]) -> Option<i64> {
    let token = match object_member(payload_json, b"iat") {
        Ok(Some(MemberValue::Prim(token))) => token,
        _ => return None,
    };
    if token.is_empty() || !token.iter().all(u8::is_ascii_digit) {
        return None;
    }
    core::str::from_utf8(token).ok()?.parse::<i64>().ok()
}

/// Decode the payload of a `header_b64.payload_b64` JWS signing input. The signing input holds
/// exactly one `.` (base64url has no `.`), so the bytes after it are the whole payload. Returns
/// `None` if there is no payload segment or it is not valid base64url-nopad.
fn decode_kb_jwt_payload(signing_input: &[u8]) -> Option<Vec<u8>> {
    let dot = signing_input.iter().position(|&b| b == b'.')?;
    let payload_b64 = signing_input.get(dot.checked_add(1)?..)?;
    if payload_b64.is_empty() {
        return None;
    }
    URL_SAFE_NO_PAD.decode(payload_b64).ok()
}

/// A top-level member's value in a compact JSON object — only the kinds the gate reads. The gate
/// never descends into a nested value, so objects/arrays are opaque.
enum MemberValue<'a> {
    /// A JSON string's raw content between the quotes (escapes are NOT unescaped).
    Str(&'a [u8]),
    /// A primitive token (number / `true` / `false` / `null`) up to the next `,` or `}`.
    Prim(&'a [u8]),
    /// A nested object or array — opaque to the gate.
    Nested,
}

/// Scan a compact JSON string starting at the opening quote (`bytes[start] == b'"'`). Returns the
/// content range `(lo, hi)` between the quotes and the index just past the closing quote, honoring
/// `\`-escapes so a `\"` does not end the string. `None` if unterminated.
fn scan_string(bytes: &[u8], start: usize) -> Option<(usize, usize, usize)> {
    let mut i = start + 1;
    loop {
        match bytes.get(i)? {
            b'\\' => i += 2,
            b'"' => return Some((start + 1, i, i + 1)),
            _ => i += 1,
        }
    }
}

/// Skip a balanced nested object/array starting at `bytes[start]` (`{` or `[`), honoring strings
/// inside it (so a `}`/`]` within a string does not close it). Returns the index just past the
/// matching close, or `None` if unbalanced. `start` is guaranteed to be an opener by the caller, so
/// `depth` reaches 1 before any decrement.
fn skip_nested(bytes: &[u8], start: usize) -> Option<usize> {
    let mut depth: u32 = 0;
    let mut i = start;
    loop {
        match bytes.get(i)? {
            b'"' => i = scan_string(bytes, i)?.2,
            b'{' | b'[' => {
                depth += 1;
                i += 1;
            }
            b'}' | b']' => {
                depth -= 1;
                i += 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => i += 1,
        }
    }
}

/// Parse a compact JSON value starting at `bytes[start]`, returning the value and the index just
/// past it. `None` if `start` is out of range or the value is empty/unterminated.
fn scan_value(bytes: &[u8], start: usize) -> Option<(MemberValue<'_>, usize)> {
    match bytes.get(start)? {
        b'"' => {
            let (lo, hi, after) = scan_string(bytes, start)?;
            Some((MemberValue::Str(bytes.get(lo..hi)?), after))
        }
        b'{' | b'[' => Some((MemberValue::Nested, skip_nested(bytes, start)?)),
        _ => {
            let mut i = start;
            while let Some(&c) = bytes.get(i) {
                if c == b',' || c == b'}' {
                    break;
                }
                i += 1;
            }
            let token = bytes.get(start..i)?;
            if token.is_empty() {
                None
            } else {
                Some((MemberValue::Prim(token), i))
            }
        }
    }
}

/// Look up the SINGLE top-level member named `key` in a compact JSON object (`payload_json` is the
/// decoded KB-JWT payload). This is the gate's defense against a parser differential with the
/// off-chain verifier: it matches a key only at a top-level member boundary — never inside a value
/// or a nested object — reads that member's one value, and FAILS CLOSED on malformed JSON or a
/// DUPLICATE `key`. KB-JWT payloads are compact (no insignificant whitespace), as the JWS/SD-JWT-VC
/// encoding produces.
///
/// `Ok(None)` if `key` is absent, `Ok(Some(value))` if present exactly once, `Err(())` if the object
/// is malformed (not a `{…}`, trailing bytes, bad structure) or `key` appears more than once.
fn object_member<'a>(payload_json: &'a [u8], key: &[u8]) -> Result<Option<MemberValue<'a>>, ()> {
    if payload_json.first() != Some(&b'{') {
        return Err(());
    }
    if payload_json.get(1) == Some(&b'}') {
        return if payload_json.len() == 2 {
            Ok(None)
        } else {
            Err(())
        };
    }
    let mut i = 1usize;
    let mut found: Option<MemberValue<'a>> = None;
    loop {
        if payload_json.get(i) != Some(&b'"') {
            return Err(());
        }
        let (k_lo, k_hi, after_key) = scan_string(payload_json, i).ok_or(())?;
        if payload_json.get(after_key) != Some(&b':') {
            return Err(());
        }
        let (value, after_value) = scan_value(payload_json, after_key + 1).ok_or(())?;
        if payload_json.get(k_lo..k_hi) == Some(key) {
            if found.is_some() {
                return Err(());
            }
            found = Some(value);
        }
        i = after_value;
        match payload_json.get(i) {
            Some(&b',') => i += 1,
            Some(&b'}') if i + 1 == payload_json.len() => return Ok(found),
            _ => return Err(()),
        }
    }
}

/// True iff the compact KB-JWT payload has EXACTLY ONE top-level `key` whose string value equals
/// `value`. Fails closed on malformed JSON, a duplicate key, a non-string value, or a value that is
/// not byte-identical. The matched values (the re-derived nonce, the configured audience) are exact
/// ASCII with no JSON-escapable characters, so a value carrying any `\`-escape can never equal them.
fn string_claim_equals(payload_json: &[u8], key: &str, value: &str) -> bool {
    match object_member(payload_json, key.as_bytes()) {
        Ok(Some(MemberValue::Str(content))) => content == value.as_bytes(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        assert_audience, assert_within_validity_window, parse_iat_claim, string_claim_equals,
        VERIFIER_CLIENT_ID,
    };
    use crate::error::GateError;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;

    const IAT: i64 = 1_700_000_000;
    const EXPIRY: u64 = 1_900_000_000;

    /// A compact KB-JWT signing input (`header_b64.payload_b64`) carrying the given numeric `iat`.
    fn signing_input_with_iat(iat: i64) -> Vec<u8> {
        let header = br#"{"alg":"ES256","typ":"kb+jwt"}"#;
        let payload = format!(r#"{{"nonce":"n","aud":"a","iat":{iat},"sd_hash":"s"}}"#);
        let mut out = URL_SAFE_NO_PAD.encode(header).into_bytes();
        out.push(b'.');
        out.extend_from_slice(URL_SAFE_NO_PAD.encode(payload).as_bytes());
        out
    }

    #[test]
    fn parses_numeric_iat_from_compact_payload() {
        let payload = br#"{"nonce":"x","aud":"y","iat":1700000000,"sd_hash":"z"}"#;
        assert_eq!(parse_iat_claim(payload), Some(1_700_000_000));
    }

    #[test]
    fn iat_absent_or_non_numeric_is_none() {
        assert_eq!(parse_iat_claim(br#"{"nonce":"x"}"#), None);
        assert_eq!(parse_iat_claim(br#"{"iat":"1700000000"}"#), None); // quoted ≠ NumericDate
        assert_eq!(parse_iat_claim(br#"{"iat":}"#), None);
    }

    #[test]
    fn accepts_within_window_including_both_boundaries() {
        let msg = signing_input_with_iat(IAT);
        assert!(assert_within_validity_window(&msg, EXPIRY, IAT).is_ok()); // now == iat (inclusive)
        assert!(assert_within_validity_window(&msg, EXPIRY, IAT + 1).is_ok());
        assert!(assert_within_validity_window(&msg, EXPIRY, (EXPIRY - 1) as i64).is_ok());
    }

    #[test]
    fn rejects_before_iat_as_not_yet_valid() {
        let msg = signing_input_with_iat(IAT);
        assert!(matches!(
            assert_within_validity_window(&msg, EXPIRY, IAT - 1),
            Err(GateError::NotYetValid)
        ));
    }

    #[test]
    fn rejects_at_or_after_expiry_as_expired() {
        let msg = signing_input_with_iat(IAT);
        assert!(matches!(
            assert_within_validity_window(&msg, EXPIRY, EXPIRY as i64),
            Err(GateError::Expired)
        ));
    }

    #[test]
    fn missing_iat_fails_closed_as_not_yet_valid() {
        let header = br#"{"alg":"ES256","typ":"kb+jwt"}"#;
        let mut msg = URL_SAFE_NO_PAD.encode(header).into_bytes();
        msg.push(b'.');
        msg.extend_from_slice(URL_SAFE_NO_PAD.encode(br#"{"nonce":"n"}"#).as_bytes());
        assert!(matches!(
            assert_within_validity_window(&msg, EXPIRY, IAT),
            Err(GateError::NotYetValid)
        ));
    }

    // --- F4 (ISSUE-0005): the compact-JSON member scanner closes the parser differential the old
    // substring scan had. A claim must match a SINGLE top-level member, never a substring inside a
    // value/nested object, and a duplicate key fails closed. ---

    #[test]
    fn string_claim_matches_only_the_exact_top_level_value() {
        let payload = br#"{"nonce":"abc","aud":"https://v","sd_hash":"h"}"#;
        assert!(string_claim_equals(payload, "nonce", "abc"));
        assert!(string_claim_equals(payload, "aud", "https://v"));
        // The closing quote pins the full value: neither a prefix nor a longer value matches.
        assert!(!string_claim_equals(payload, "nonce", "ab"));
        assert!(!string_claim_equals(payload, "nonce", "abcd"));
        // An absent key never matches.
        assert!(!string_claim_equals(payload, "iss", "abc"));
    }

    #[test]
    fn a_claim_nested_inside_another_value_is_not_matched() {
        // The OLD substring scan matched `"nonce":"evil"` anywhere — including inside a nested
        // object — diverging from a real JSON parser that sees the top-level `nonce` = "real".
        let nested_obj = br#"{"x":{"nonce":"evil"},"nonce":"real"}"#;
        assert!(!string_claim_equals(nested_obj, "nonce", "evil"));
        assert!(string_claim_equals(nested_obj, "nonce", "real"));
        // Same for a nested array.
        let nested_arr = br#"{"x":["nonce","evil"],"nonce":"real"}"#;
        assert!(!string_claim_equals(nested_arr, "nonce", "evil"));
        assert!(string_claim_equals(nested_arr, "nonce", "real"));
    }

    #[test]
    fn a_duplicate_key_fails_closed() {
        // RFC 8259 leaves duplicate-name behavior unspecified; the substring scan would match
        // whichever it found, diverging from the verifier. The scanner rejects duplicates outright.
        let dup = br#"{"nonce":"A","nonce":"B"}"#;
        assert!(!string_claim_equals(dup, "nonce", "A"));
        assert!(!string_claim_equals(dup, "nonce", "B"));
        // iat likewise: a duplicated numeric claim is rejected rather than first-match-wins.
        assert_eq!(parse_iat_claim(br#"{"iat":111,"iat":1700000000}"#), None);
    }

    #[test]
    fn a_non_string_value_is_not_a_string_claim() {
        assert!(!string_claim_equals(br#"{"nonce":123}"#, "nonce", "123"));
        assert!(!string_claim_equals(br#"{"nonce":true}"#, "nonce", "true"));
        assert!(!string_claim_equals(
            br#"{"nonce":{"v":"x"}}"#,
            "nonce",
            "x"
        ));
    }

    #[test]
    fn malformed_payloads_fail_closed() {
        assert!(!string_claim_equals(br#"not json"#, "nonce", "x"));
        assert!(!string_claim_equals(br#"["nonce","x"]"#, "nonce", "x")); // array, not an object
        assert!(!string_claim_equals(br#"{"nonce":"x""#, "nonce", "x")); // unterminated object
        assert!(!string_claim_equals(
            br#"{"nonce":"x"}trailing"#,
            "nonce",
            "x"
        )); // trailing bytes
        assert!(!string_claim_equals(br#"{}"#, "nonce", "x"));
    }

    #[test]
    fn an_escaped_value_in_a_matched_claim_fails_closed() {
        // The fail-closed promise behind `string_claim_equals`: a value carrying a JSON `\`-escape can
        // never equal the escape-free expected value. Here `aud` is written with escaped slashes
        // `https:\/\/…` — valid JSON for the same string, but not byte-identical to the expected
        // client_id — so the audience check rejects it rather than treating it as a match.
        let header = br#"{"alg":"ES256","typ":"kb+jwt"}"#;
        let payload = br#"{"aud":"https:\/\/verifier.eudi.example","nonce":"n","iat":1700000000}"#;
        let mut msg = URL_SAFE_NO_PAD.encode(header).into_bytes();
        msg.push(b'.');
        msg.extend_from_slice(URL_SAFE_NO_PAD.encode(payload).as_bytes());
        assert!(matches!(
            assert_audience(&msg, VERIFIER_CLIENT_ID),
            Err(GateError::AudienceMismatch)
        ));
    }

    #[test]
    fn truncated_payloads_fail_closed_without_panicking() {
        // Truncation is the classic hand-written-parser crash site; every prefix must return false,
        // never panic (no out-of-bounds index, no escape running past the end).
        for payload in [
            &b"{"[..],
            &b"{\"nonce\""[..],        // key, no colon/value
            &b"{\"nonce\":\"a"[..],    // unterminated string value
            &b"{\"nonce\":\"a\\"[..],  // trailing backslash mid-escape
            &b"{\"nonce\":\"a\","[..], // value closed, dangling comma
            &b""[..],
        ] {
            assert!(!string_claim_equals(payload, "nonce", "a"));
        }
    }

    #[test]
    fn iat_is_read_only_from_the_top_level_member() {
        // A nested `iat` is skipped; the top-level one is read.
        assert_eq!(
            parse_iat_claim(br#"{"x":{"iat":111},"iat":1700000000}"#),
            Some(1_700_000_000)
        );
        // A numeric token with a sign/fraction/exponent is not a bare NumericDate integer.
        assert_eq!(parse_iat_claim(br#"{"iat":-5}"#), None);
        assert_eq!(parse_iat_claim(br#"{"iat":1.5}"#), None);
        assert_eq!(parse_iat_claim(br#"{"iat":1e3}"#), None);
    }
}
