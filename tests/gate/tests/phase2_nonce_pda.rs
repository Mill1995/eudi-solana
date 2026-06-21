//! Phase 2 · P2-T01 — the one-time nonce PDA derivation scheme.
//!
//! Anti-replay (gate condition 6) needs a per-nonce on-chain account that is created-and-consumed
//! exactly once (P2-T02). This task fixes — and documents (`docs/protocol/nonce-commitment.md`) —
//! HOW that account's address is derived, so the off-chain caller (which must pass the PDA as an
//! account) and the on-chain `#[account(seeds = …, bump)]` constraint agree byte-for-byte.
//!
//! The seed is the 32-byte commitment DIGEST — the SHA-256 the OpenID4VP `nonce` base64url-encodes
//! — namespaced by a static prefix: `find_program_address([b"nonce", digest], eudi_gate::ID)`. The
//! 43-char nonce string is >32 bytes so cannot itself be a seed; the digest is exactly 32 and is
//! what the on-chain gate already re-derives, so it needs no extra base64 work on-chain.
//!
//! Pure host derivation (no SVM), so it runs in the default `cargo test --workspace`.

use anchor_lang::prelude::Pubkey;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use eudi_gate::commitment::commitment_digest;
use eudi_gate::nonce::{derive_nonce_pda, NONCE_SEED_PREFIX};

/// The cross-language known-answer vector pinned by `eudi_gate::commitment` and TS proof-core.
const SOLANA_PUBKEY: [u8; 32] = [1u8; 32];
const ACTION_TAG: [u8; 32] = [2u8; 32];
const FRESHNESS: [u8; 32] = [3u8; 32];
const EXPIRY: u64 = 1_700_000_000;
const KAT_NONCE: &str = "yQRu1y2-H2rTU6PCvPS0O0NeSiTL5tCWyxtx_1Bwahc";

#[test]
fn nonce_pda_seed_is_the_commitment_digest_the_nonce_encodes() {
    // The PDA is derived from the NONCE: its seed digest base64url-encodes to the signed `nonce`
    // string, so the on-chain account is bound to exactly the commitment the holder signed.
    let digest = commitment_digest(&SOLANA_PUBKEY, &ACTION_TAG, &FRESHNESS, EXPIRY);
    assert_eq!(URL_SAFE_NO_PAD.encode(digest), KAT_NONCE);
}

#[test]
fn nonce_pda_matches_the_documented_seed_scheme_and_program_id() {
    let digest = commitment_digest(&SOLANA_PUBKEY, &ACTION_TAG, &FRESHNESS, EXPIRY);

    // The documented scheme verbatim: `[b"nonce", digest]` over the eudi_gate program id. Asserting
    // equality here proves the helper uses exactly those seeds and is bound to THIS program — not
    // some other prefix or a default program id.
    let expected = Pubkey::find_program_address(&[NONCE_SEED_PREFIX, &digest], &eudi_gate::ID);
    assert_eq!(derive_nonce_pda(&digest), expected);
}

#[test]
fn nonce_pda_is_deterministic() {
    let digest = commitment_digest(&SOLANA_PUBKEY, &ACTION_TAG, &FRESHNESS, EXPIRY);
    assert_eq!(derive_nonce_pda(&digest), derive_nonce_pda(&digest));
}

#[test]
fn distinct_nonces_derive_distinct_pdas() {
    // A different commitment (here: a different bound pubkey) must land on a different PDA, so two
    // distinct presentations never share — and cannot replay through — one nonce account.
    let base = commitment_digest(&SOLANA_PUBKEY, &ACTION_TAG, &FRESHNESS, EXPIRY);
    let other = commitment_digest(&[9u8; 32], &ACTION_TAG, &FRESHNESS, EXPIRY);
    assert_ne!(base, other, "guard: the KAT inputs must differ");
    assert_ne!(derive_nonce_pda(&base).0, derive_nonce_pda(&other).0);
}
