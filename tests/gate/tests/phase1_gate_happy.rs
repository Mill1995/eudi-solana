//! Phase 1 · P1-T05 — `verify_bound_presentation` (gate condition 2): the re-derived
//! commitment equals the signed nonce.
//!
//! Proves that, given the secp256r1 precompile instruction which verified a holder's KB-JWT,
//! the gate re-derives the binding commitment from the bound inputs and confirms it is the
//! `nonce` the holder signed. The REAL precompile (litesvm) verifies the P-256 signature over
//! the exact KB-JWT signing input; the gate's binding logic is exercised on host over that same
//! instruction — mirroring the P0-T06 introspection test. The deployed two-instruction
//! transaction (`[secp256r1 verify ix, verify_bound_presentation ix]`) is validated against a
//! real validator in the Phase-1 e2e (P1-T08).

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use eudi_gate::binding::assert_commitment_is_signed_nonce;
use eudi_gate::error::GateError;
use eudi_gate::introspection::load_verified_message;
use gate_tests::{run_precompile, sign_low_s, test_pubkey};
use solana_account_info::AccountInfo;
use solana_instruction::BorrowedInstruction;
use solana_instructions_sysvar::{construct_instructions_data, id as instructions_sysvar_id};
use solana_secp256r1_program::new_secp256r1_instruction_with_signature;

/// Cross-language known-answer vector (the same one `eudi_gate::commitment` and the TS
/// proof-core pin). The KB-JWT below carries this LITERAL nonce, so the test proves the gate
/// re-derives this exact string from the bound inputs — not merely that two calls to
/// `derive_commitment` agree with each other.
const SOLANA_PUBKEY: [u8; 32] = [1u8; 32];
const ACTION_TAG: [u8; 32] = [2u8; 32];
const FRESHNESS: [u8; 32] = [3u8; 32];
const EXPIRY: u64 = 1_700_000_000;
const KAT_NONCE: &str = "yQRu1y2-H2rTU6PCvPS0O0NeSiTL5tCWyxtx_1Bwahc";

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

/// Read back the verified message via the gate's introspection path, from a synthetic
/// Instructions sysvar holding `precompile_data` at index 0 (the same path that runs on-chain).
fn verified_message_via_sysvar(precompile_data: &[u8]) -> Vec<u8> {
    let program_id = solana_secp256r1_program::id();
    let borrowed = BorrowedInstruction {
        program_id: &program_id,
        accounts: vec![],
        data: precompile_data,
    };
    let mut sysvar_data = construct_instructions_data(&[borrowed]);
    let key = instructions_sysvar_id();
    let owner = instructions_sysvar_id();
    let mut lamports = 0u64;
    let account = AccountInfo::new(
        &key,
        false,
        false,
        &mut lamports,
        &mut sysvar_data,
        &owner,
        false,
    );
    load_verified_message(&account, 0).expect("load_verified_message")
}

#[test]
fn precompile_verifies_kb_jwt_and_gate_binds_the_commitment() {
    let signing_input = kb_jwt_signing_input(KAT_NONCE);
    let signature = sign_low_s(&signing_input);
    let pubkey = test_pubkey();

    // Condition 1: the REAL secp256r1 precompile verifies the holder's P-256 signature over the
    // exact KB-JWT signing input, in-process under litesvm.
    assert!(
        run_precompile(&signing_input, &signature, &pubkey).is_ok(),
        "the precompile must verify the holder signature over the KB-JWT signing input"
    );

    // The gate introspects THAT precompile instruction and reads back exactly the signed message.
    let precompile_data =
        new_secp256r1_instruction_with_signature(&signing_input, &signature, &pubkey).data;
    let verified = verified_message_via_sysvar(&precompile_data);
    assert_eq!(
        verified, signing_input,
        "the gate must read exactly the signed message"
    );

    // Condition 2: the commitment re-derived from the bound inputs IS the signed nonce.
    assert_commitment_is_signed_nonce(&verified, &SOLANA_PUBKEY, &ACTION_TAG, &FRESHNESS, EXPIRY)
        .expect("re-derived commitment must equal the signed nonce");
}

#[test]
fn gate_rejects_when_rederived_commitment_is_not_the_signed_nonce() {
    // The KB-JWT still carries the KAT nonce, but a DIFFERENT bound solana_pubkey makes the gate
    // re-derive a different commitment — so the binding must fail with the SPECIFIC variant,
    // proving the equality check has teeth (not a vacuous pass).
    let signing_input = kb_jwt_signing_input(KAT_NONCE);
    let wrong_pubkey = [9u8; 32];
    assert!(matches!(
        assert_commitment_is_signed_nonce(
            &signing_input,
            &wrong_pubkey,
            &ACTION_TAG,
            &FRESHNESS,
            EXPIRY
        ),
        Err(GateError::CommitmentMismatch)
    ));
}

#[test]
fn gate_rejects_when_signed_nonce_is_not_the_rederived_commitment() {
    // Bind with the CORRECT KAT inputs (so the gate re-derives KAT_NONCE), but the KB-JWT carries
    // a DIFFERENT nonce — proving the nonce-claim check rejects from the nonce side too, not only
    // when the bound inputs change.
    let signing_input = kb_jwt_signing_input("a-different-nonce-not-the-commitment-value");
    assert!(matches!(
        assert_commitment_is_signed_nonce(
            &signing_input,
            &SOLANA_PUBKEY,
            &ACTION_TAG,
            &FRESHNESS,
            EXPIRY
        ),
        Err(GateError::CommitmentMismatch)
    ));
}

#[test]
fn gate_rejects_a_verified_message_that_is_not_a_jws_signing_input() {
    // A precompile-verified message that is not `header.payload` (no '.') carries no nonce claim;
    // the binding fails closed with the SPECIFIC variant rather than passing or panicking.
    let not_a_jws: &[u8] = b"not-a-jws-signing-input";
    assert!(matches!(
        assert_commitment_is_signed_nonce(
            not_a_jws,
            &SOLANA_PUBKEY,
            &ACTION_TAG,
            &FRESHNESS,
            EXPIRY
        ),
        Err(GateError::CommitmentMismatch)
    ));
}
