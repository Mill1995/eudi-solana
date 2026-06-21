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
//! The nonce PDA / one-time freshness storage and the `iat ≤ now < expiry` window (condition 6),
//! `aud`, `sd_hash`, and issuer trust are Phase 2 — so the bound inputs arrive as instruction
//! arguments here.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;

use crate::commitment::derive_commitment;
use crate::error::GateError;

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
    if contains_nonce_claim(&payload_json, &commitment) {
        Ok(())
    } else {
        Err(GateError::CommitmentMismatch)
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

/// True iff `payload_json` carries the exact compact claim `"nonce":"<commitment>"`. The leading
/// quote pins the key, so a longer key ending in `nonce` cannot match. `payload_json` is the
/// payload of the KB-JWT the precompile verified (i.e. holder-signed), and the commitment is a
/// 43-char SHA-256 digest the gate re-derives — so the matched value is the holder's own signed
/// nonce, and a coincidental occurrence elsewhere is not a concern. Phase 2 may revisit this with
/// a parser once `aud`/`sd_hash` claim extraction lands.
fn contains_nonce_claim(payload_json: &[u8], commitment: &str) -> bool {
    let mut needle = Vec::with_capacity(commitment.len() + 10);
    needle.extend_from_slice(b"\"nonce\":\"");
    needle.extend_from_slice(commitment.as_bytes());
    needle.push(b'"');
    payload_json
        .windows(needle.len())
        .any(|w| w == needle.as_slice())
}
