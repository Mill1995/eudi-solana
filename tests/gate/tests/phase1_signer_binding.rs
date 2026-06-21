//! Phase 1 · P1-T06 — bind the bound `solana_pubkey` to the tx's actual Ed25519 signer
//! (gate condition 3).
//!
//! Closes the second half of the P0-T06 introspection-audit carry-over item 1: a presentation
//! validly bound to one Solana account must NOT be replayable under a different transaction
//! signer. One valid presentation (bound to the agent) is accepted under the agent's own signer
//! and rejected under a different signer — the accept/reject decision turns SOLELY on the tx
//! signer, mirroring the harness's accepted-then-rejected must-fail pattern. The signer-binding
//! logic is exercised on host (like the P0-T06 / P1-T05 free-function tests); the deployed
//! instruction (which reads the signer from a `Signer` account) is validated in the Phase-1 e2e
//! (P1-T08).

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use eudi_gate::binding::{assert_bound_signer, assert_commitment_is_signed_nonce};
use eudi_gate::commitment::derive_commitment;
use eudi_gate::error::GateError;
use gate_tests::{run_precompile, sign_low_s, test_pubkey};
use solana_keypair::Keypair;
use solana_signer::Signer as _;

const ACTION_TAG: [u8; 32] = [0xA1u8; 32];
const FRESHNESS: [u8; 32] = [0xF0u8; 32];
const EXPIRY: u64 = 1_900_000_000;

/// Build a compact KB-JWT signing input (`base64url(header).base64url(payload)`) carrying
/// `nonce`, shaped like what Credo emits (header `alg: ES256` / `typ: kb+jwt`, compact JSON).
fn kb_jwt_signing_input(nonce: &str) -> Vec<u8> {
    let header = br#"{"alg":"ES256","typ":"kb+jwt"}"#;
    let payload = [
        r#"{"nonce":""#,
        nonce,
        r#"","aud":"https://verifier.eudi.example","#,
        r#""iat":1700000000,"sd_hash":"sd_hash-checked-in-P2"}"#,
    ]
    .concat();
    let mut signing_input = URL_SAFE_NO_PAD.encode(header).into_bytes();
    signing_input.push(b'.');
    signing_input.extend_from_slice(URL_SAFE_NO_PAD.encode(payload.as_bytes()).as_bytes());
    signing_input
}

#[test]
fn presentation_is_accepted_under_its_bound_signer_then_rejected_under_another() {
    // The verifier folds the agent's Solana (Ed25519) pubkey into the commitment; the holder
    // signs a KB-JWT over it.
    let agent = Keypair::new();
    let attacker = Keypair::new();
    let solana_pubkey = agent.pubkey().to_bytes();

    let commitment = derive_commitment(&solana_pubkey, &ACTION_TAG, &FRESHNESS, EXPIRY);
    let signing_input = kb_jwt_signing_input(&commitment);
    let signature = sign_low_s(&signing_input);
    let holder_pubkey = test_pubkey();

    // Condition 1: the real precompile verifies the holder's P-256 signature over the KB-JWT.
    assert!(
        run_precompile(&signing_input, &signature, &holder_pubkey).is_ok(),
        "the precompile must verify the holder signature over the KB-JWT signing input"
    );
    // Condition 2: the commitment re-derives to the signed nonce.
    assert_commitment_is_signed_nonce(
        &signing_input,
        &solana_pubkey,
        &ACTION_TAG,
        &FRESHNESS,
        EXPIRY,
    )
    .expect("commitment must re-derive to the signed nonce");

    // Condition 3 — the ONLY thing that differs between accept and reject is the tx signer:
    // accepted under the agent that the presentation is bound to ...
    assert_bound_signer(&solana_pubkey, &agent.pubkey().to_bytes())
        .expect("a presentation co-signed by its bound signer must pass");
    // ... and the SAME presentation is rejected under a different signer, with the SPECIFIC
    // variant — closing the replay-under-another-signer vector.
    assert!(
        matches!(
            assert_bound_signer(&solana_pubkey, &attacker.pubkey().to_bytes()),
            Err(GateError::SignerMismatch)
        ),
        "the same presentation carried by a different signer must fail with SignerMismatch"
    );
}
