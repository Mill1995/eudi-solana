//! Phase 0 · P0-T06 — precompile introspection.
//!
//! Verifies the gate can read EXACTLY the message the secp256r1 precompile verified, and
//! rejects malformed or non-self-contained precompile instructions. The pure parser is
//! exercised against real precompile instruction data; the full sysvar path
//! (`load_verified_message`) is exercised on host via a synthetic Instructions sysvar built
//! with `construct_instructions_data` — the same path runs on-chain (validated end-to-end in
//! the Phase-1 e2e).

use eudi_gate::error::GateError;
use eudi_gate::introspection::{
    load_verified_message, parse_verified_message, SECP256R1_PROGRAM_ID,
};
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{Signature, SigningKey};
use solana_account_info::AccountInfo;
use solana_instruction::BorrowedInstruction;
use solana_instructions_sysvar::{construct_instructions_data, id as instructions_sysvar_id};
use solana_secp256r1_program::new_secp256r1_instruction_with_signature;

const TEST_SK: [u8; 32] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01,
    0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x20,
];

/// Build a real secp256r1 precompile instruction over `message`, returning its instruction data.
fn precompile_data(message: &[u8]) -> Vec<u8> {
    let sk = SigningKey::from_slice(&TEST_SK).expect("valid P-256 scalar");
    let signature: Signature = sk.sign(message);
    let signature = signature.normalize_s().unwrap_or(signature);
    let pubkey: [u8; 33] = sk
        .verifying_key()
        .to_encoded_point(true)
        .as_bytes()
        .try_into()
        .expect("33-byte compressed pubkey");
    let signature: [u8; 64] = signature
        .to_bytes()
        .as_slice()
        .try_into()
        .expect("64-byte signature");
    new_secp256r1_instruction_with_signature(message, &signature, &pubkey).data
}

#[test]
fn secp256r1_id_const_matches_the_crate() {
    assert_eq!(
        SECP256R1_PROGRAM_ID.to_bytes(),
        solana_secp256r1_program::id().to_bytes(),
        "hardcoded gate program id must equal the canonical secp256r1 precompile id"
    );
}

#[test]
fn parse_extracts_the_verified_message() {
    let message = b"bind: agent action #1";
    let data = precompile_data(message);
    let parsed = parse_verified_message(&data).expect("parse");
    assert_eq!(parsed, message);
}

#[test]
fn parse_rejects_truncated_data() {
    let data = precompile_data(b"x");
    assert!(matches!(
        parse_verified_message(&data[..10]),
        Err(GateError::PrecompileIntrospectionFailed)
    ));
}

#[test]
fn parse_rejects_multiple_signatures() {
    let mut data = precompile_data(b"x");
    data[0] = 2; // num_signatures != 1
    assert!(matches!(
        parse_verified_message(&data),
        Err(GateError::PrecompileIntrospectionFailed)
    ));
}

#[test]
fn parse_rejects_message_pointing_to_another_instruction() {
    let mut data = precompile_data(b"x");
    // message_instruction_index lives at bytes [14..16]; flip it off the 0xFFFF sentinel so
    // the verified message would come from a DIFFERENT instruction than the gate parses.
    data[14] = 0x00;
    data[15] = 0x00;
    assert!(matches!(
        parse_verified_message(&data),
        Err(GateError::PrecompileIntrospectionFailed)
    ));
}

#[test]
fn parse_rejects_out_of_bounds_message_offset() {
    let mut data = precompile_data(b"x");
    // message_data_offset lives at bytes [10..12]; push it past the end of the data.
    data[10] = 0xff;
    data[11] = 0xff;
    assert!(matches!(
        parse_verified_message(&data),
        Err(GateError::PrecompileIntrospectionFailed)
    ));
}

#[test]
fn load_verified_message_reads_the_secp256r1_message() {
    let message = b"bind: agent action #42";
    let ix_data = precompile_data(message);
    let program_id = solana_secp256r1_program::id();
    let borrowed = BorrowedInstruction {
        program_id: &program_id,
        accounts: vec![],
        data: &ix_data,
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
    let verified = load_verified_message(&account, 0).expect("load_verified_message");
    assert_eq!(verified.as_slice(), message);
}
