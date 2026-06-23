//! SIMD-0075 precompile introspection.
//!
//! Precompiles are NOT CPI-callable and return no value to the program: verification is
//! enforced at the transaction level. So the gate must INTROSPECT the secp256r1 precompile
//! instruction (via the Instructions sysvar), confirm it really is the secp256r1 program,
//! and extract the exact message bytes the precompile verified — which the gate then binds
//! to its own checks.
//!
//! Instruction-data layout produced by `new_secp256r1_instruction_with_signature`:
//! ```text
//!   [0]      num_signatures (u8)
//!   [1]      padding
//!   [2..16]  Secp256r1SignatureOffsets (7 x u16 LE):
//!            signature_offset, signature_instruction_index,
//!            public_key_offset, public_key_instruction_index,
//!            message_data_offset, message_data_size, message_instruction_index
//!   [16..]   appended: pubkey[16..49], signature[49..113], message[113..]
//! ```

use anchor_lang::prelude::*;
use solana_instructions_sysvar::load_instruction_at_checked;

use crate::error::GateError;

/// Byte offsets of the fields the gate reads from the precompile instruction data.
const NUM_SIGNATURES: usize = 0;
const SIGNATURE_INSTRUCTION_INDEX: usize = 4;
const PUBLIC_KEY_OFFSET: usize = 6;
const PUBLIC_KEY_INSTRUCTION_INDEX: usize = 8;
const MESSAGE_DATA_OFFSET: usize = 10;
const MESSAGE_DATA_SIZE: usize = 12;
const MESSAGE_INSTRUCTION_INDEX: usize = 14;

/// Length of the SEC1-compressed P-256 public key the precompile carries.
const COMPRESSED_PUBKEY_LEN: usize = 33;

/// "This instruction" sentinel for the precompile's instruction-index fields. When all
/// indices equal this, the verified pubkey/signature/message all live in the precompile
/// instruction's OWN appended data — so the bytes the gate parses are exactly the bytes the
/// precompile verified. Any other value would let the precompile verify data from a
/// different instruction than the gate inspects (a forgery vector), so the gate rejects it.
const THIS_INSTRUCTION: u16 = u16::MAX;

/// The SIMD-0075 secp256r1 precompile program id (`Secp256r1SigVerify1111111111111111111111111`).
/// Verified against `solana_secp256r1_program::id()` in the gate tests.
pub const SECP256R1_PROGRAM_ID: Pubkey = Pubkey::new_from_array([
    6, 146, 13, 236, 47, 234, 113, 181, 183, 35, 129, 77, 116, 45, 169, 3, 28, 131, 231, 95, 219,
    121, 93, 86, 142, 117, 71, 128, 32, 0, 0, 0,
]);

fn read_u16_le(data: &[u8], at: usize) -> core::result::Result<u16, GateError> {
    let hi = at
        .checked_add(1)
        .ok_or(GateError::PrecompileIntrospectionFailed)?;
    let lo_byte = *data
        .get(at)
        .ok_or(GateError::PrecompileIntrospectionFailed)?;
    let hi_byte = *data
        .get(hi)
        .ok_or(GateError::PrecompileIntrospectionFailed)?;
    Ok(u16::from_le_bytes([lo_byte, hi_byte]))
}

/// Extract the message bytes the secp256r1 precompile verified, from its instruction data.
///
/// Enforces that the instruction carries exactly one signature and that the signature,
/// public key, and message all reside in this same instruction (all indices == `0xFFFF`),
/// so the returned slice is provably the bytes that were verified. Returns
/// [`GateError::PrecompileIntrospectionFailed`] on any malformed or non-self-contained input.
pub fn parse_verified_message(data: &[u8]) -> core::result::Result<&[u8], GateError> {
    let num_signatures = *data
        .get(NUM_SIGNATURES)
        .ok_or(GateError::PrecompileIntrospectionFailed)?;
    if num_signatures != 1 {
        return Err(GateError::PrecompileIntrospectionFailed);
    }

    let self_contained = read_u16_le(data, SIGNATURE_INSTRUCTION_INDEX)? == THIS_INSTRUCTION
        && read_u16_le(data, PUBLIC_KEY_INSTRUCTION_INDEX)? == THIS_INSTRUCTION
        && read_u16_le(data, MESSAGE_INSTRUCTION_INDEX)? == THIS_INSTRUCTION;
    if !self_contained {
        return Err(GateError::PrecompileIntrospectionFailed);
    }

    let message_offset = read_u16_le(data, MESSAGE_DATA_OFFSET)? as usize;
    let message_size = read_u16_le(data, MESSAGE_DATA_SIZE)? as usize;
    let message_end = message_offset
        .checked_add(message_size)
        .ok_or(GateError::PrecompileIntrospectionFailed)?;
    data.get(message_offset..message_end)
        .ok_or(GateError::PrecompileIntrospectionFailed)
}

/// Extract the 33-byte SEC1-compressed public key the secp256r1 precompile verified against.
///
/// Reads the `public_key_offset` field and returns the 33 bytes there. Pair with
/// [`parse_verified_message`], which validates `num_signatures == 1` and that the pubkey,
/// signature, and message are all self-contained in this instruction; this extractor assumes that
/// shape (the gate calls both via [`load_verified`]). Returns
/// [`GateError::PrecompileIntrospectionFailed`] if the bytes are out of range.
pub fn parse_verified_pubkey(data: &[u8]) -> core::result::Result<[u8; 33], GateError> {
    let pubkey_offset = read_u16_le(data, PUBLIC_KEY_OFFSET)? as usize;
    let pubkey_end = pubkey_offset
        .checked_add(COMPRESSED_PUBKEY_LEN)
        .ok_or(GateError::PrecompileIntrospectionFailed)?;
    data.get(pubkey_offset..pubkey_end)
        .ok_or(GateError::PrecompileIntrospectionFailed)?
        .try_into()
        .map_err(|_| GateError::PrecompileIntrospectionFailed)
}

/// Load the precompile instruction at `index` from the Instructions sysvar, confirm it is the
/// secp256r1 program, and return the verified message bytes (owned) AND the verified public key.
///
/// `load_instruction_at_checked` validates that `ix_sysvar` is the genuine Instructions sysvar
/// account, so a forged account cannot be substituted. The message parse enforces single-signature
/// + self-containment, so the returned message and pubkey are exactly what the precompile verified.
pub fn load_verified(ix_sysvar: &AccountInfo, index: usize) -> Result<(Vec<u8>, [u8; 33])> {
    let precompile_ix = load_instruction_at_checked(index, ix_sysvar)
        .map_err(|_| error!(GateError::PrecompileIntrospectionFailed))?;
    if precompile_ix.program_id.to_bytes() != SECP256R1_PROGRAM_ID.to_bytes() {
        return Err(error!(GateError::PrecompileIntrospectionFailed));
    }
    let message = parse_verified_message(&precompile_ix.data)?.to_vec();
    let pubkey = parse_verified_pubkey(&precompile_ix.data)?;
    Ok((message, pubkey))
}

/// Load only the verified message — a thin wrapper over [`load_verified`] retained for callers that
/// do not need the public key.
pub fn load_verified_message(ix_sysvar: &AccountInfo, index: usize) -> Result<Vec<u8>> {
    Ok(load_verified(ix_sysvar, index)?.0)
}
