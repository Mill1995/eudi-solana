//! Bind a precompile-verified KB-JWT to a Solana action (gate conditions 2 and 3).
//!
//! See docs/protocol/nonce-commitment.md: the commitment re-derived from the *claimed*
//! `solana_pubkey` + `freshness_random` + `action_tag` + `expiry` must equal the `nonce` the
//! holder signed inside the KB-JWT (condition 2), and that `solana_pubkey` must be the tx's
//! actual Ed25519 signer (condition 3). The message the secp256r1 precompile verified is the JWS
//! signing input `base64url(header).base64url(payload)`; the payload is compact JSON carrying a
//! direct `nonce` claim. The gate re-derives the commitment and confirms that exact nonce claim
//! is present — no on-chain CBOR and no JSON parser (this is why SD-JWT VC was chosen over mdoc,
//! whose nonce hides in a SessionTranscript CBOR).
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

/// The verifier's OpenID4VP `client_id` this gate accepts presentations for (gate condition 4).
/// A presentation's KB-JWT `aud` must equal this, so a proof made for one verifier cannot be
/// replayed at another. Compile-time config for the PoC's single self-hosted verifier; an admin-set
/// config/registry PDA (cf. P2-T06/T07) would later make it deployment-configurable. The bpf gate
/// tests' KB-JWTs source their `aud` from this constant, so the two cannot drift.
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
    if contains_string_claim(&payload_json, "nonce", &commitment) {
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
    if contains_string_claim(&payload_json, "aud", expected_aud) {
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

/// Parse the integer `iat` (RFC 7519 NumericDate) from a compact KB-JWT payload. Finds the exact
/// key `"iat":` and reads the contiguous ASCII digits that immediately follow (compact JSON has no
/// whitespace), returning `None` if the key is absent, no digits follow, or the value overflows.
fn parse_iat_claim(payload_json: &[u8]) -> Option<i64> {
    let key: &[u8] = b"\"iat\":";
    let start = payload_json.windows(key.len()).position(|w| w == key)? + key.len();
    let rest = payload_json.get(start..)?;
    let digits_len = rest.iter().take_while(|&&b| b.is_ascii_digit()).count();
    let digits = rest.get(..digits_len)?;
    core::str::from_utf8(digits).ok()?.parse::<i64>().ok()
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

/// True iff `payload_json` carries the exact compact string claim `"<key>":"<value>"`. The
/// surrounding quotes pin BOTH the key (a longer key ending in `key` cannot match) and the full
/// value (a longer value starting with `value` cannot match). `payload_json` is the holder-signed
/// KB-JWT payload; the matched values (the re-derived nonce, the configured audience) are exact
/// strings, so a coincidental occurrence elsewhere is not a concern. Compact JSON (no whitespace
/// around `:`) lets this stay a substring check rather than a full JSON parser.
fn contains_string_claim(payload_json: &[u8], key: &str, value: &str) -> bool {
    let mut needle = Vec::with_capacity(key.len() + value.len() + 5);
    needle.push(b'"');
    needle.extend_from_slice(key.as_bytes());
    needle.extend_from_slice(b"\":\"");
    needle.extend_from_slice(value.as_bytes());
    needle.push(b'"');
    payload_json
        .windows(needle.len())
        .any(|w| w == needle.as_slice())
}

#[cfg(test)]
mod tests {
    use super::{assert_within_validity_window, parse_iat_claim};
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
}
