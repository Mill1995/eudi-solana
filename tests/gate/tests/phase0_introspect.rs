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
use gate_tests::{sign_low_s, test_pubkey};
use solana_account_info::AccountInfo;
use solana_instruction::BorrowedInstruction;
use solana_instructions_sysvar::{construct_instructions_data, id as instructions_sysvar_id};
use solana_pubkey::Pubkey;
use solana_secp256r1_program::new_secp256r1_instruction_with_signature;

/// Build a real secp256r1 precompile instruction over `message`, returning its instruction data.
fn precompile_data(message: &[u8]) -> Vec<u8> {
    new_secp256r1_instruction_with_signature(message, &sign_low_s(message), &test_pubkey()).data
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

#[test]
fn load_verified_rejects_a_non_secp256r1_program_at_index_0() {
    // Root-of-trust guard (security audit F6, ISSUE-0005): the gate must NOT treat the appended bytes
    // of a NON-secp256r1 instruction as "precompile-verified". An attacker could otherwise place any
    // sibling instruction (carrying a well-formed offsets layout over forged bytes) at index 0 and
    // have the gate parse a message it believes the precompile checked — a forgery oracle. The
    // program_id guard lives in `load_verified`, NOT in the pure `parse_verified_message`, so this
    // drives the full sysvar path with the SAME valid offsets layout but a different program id.
    let ix_data = precompile_data(b"forged: never verified by the precompile");
    let not_secp256r1 = Pubkey::new_from_array([0x11u8; 32]);
    assert_ne!(
        not_secp256r1.to_bytes(),
        SECP256R1_PROGRAM_ID.to_bytes(),
        "guard: the substituted program id must differ from the precompile id"
    );
    let borrowed = BorrowedInstruction {
        program_id: &not_secp256r1,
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
    // `load_verified` returns Anchor's `Error` (it uses `error!()`), which wraps GateError as a
    // custom code: PrecompileIntrospectionFailed is the 8th `#[error_code]` variant (index 7) → 6007.
    match load_verified_message(&account, 0)
        .expect_err("must reject a non-secp256r1 program at index 0")
    {
        anchor_lang::error::Error::AnchorError(ae) => {
            assert_eq!(
                ae.error_code_number, 6007,
                "PrecompileIntrospectionFailed custom code"
            );
        }
        other => panic!("expected AnchorError(PrecompileIntrospectionFailed), got {other:?}"),
    }
}
