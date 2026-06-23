//! Shared helpers for the `bpf-program` litesvm tests — those that load `eudi_gate.so` and submit
//! the real two-instruction transaction `[secp256r1 verify, verify_bound_presentation]`.
//!
//! One canonical builder for that transaction means the growing set of Phase-2 program tests
//! (P2-T00 invocation, P2-T02 nonce, and the later condition/​must-fail twins) cannot drift apart in
//! how they shape accounts or encode the instruction. Each test uses a subset of these items, so a
//! crate-level dead-code allow is applied (the standard `tests/common` idiom).
#![allow(dead_code)]

use anchor_lang::InstructionData as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use eudi_gate::commitment::commitment_digest;
use gate_tests::{sign_low_s, svm_with_precompiles, test_pubkey};
use litesvm::LiteSVM;
use solana_clock::Clock;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_pubkey::Pubkey;
use solana_secp256r1_program::new_secp256r1_instruction_with_signature;
use solana_signer::Signer as _;
use solana_transaction::Transaction;
use solana_transaction_error::TransactionError;

pub const ACTION_TAG: [u8; 32] = [0xA1u8; 32];
pub const FRESHNESS: [u8; 32] = [0xF0u8; 32];
pub const EXPIRY: u64 = 1_900_000_000;
/// The `iat` the test KB-JWT carries (held in `kb_jwt_signing_input`); the lower bound of the
/// validity window the gate enforces against the on-chain clock.
pub const KB_JWT_IAT: i64 = 1_700_000_000;
/// A unix timestamp strictly inside `[KB_JWT_IAT, EXPIRY)`, so the gate's window check passes.
pub const TEST_NOW: i64 = 1_800_000_000;

/// `GateError::SignerMismatch` is the FIRST `#[error_code]` variant, so Anchor offsets its custom
/// code to 6000 (`ERROR_CODE_OFFSET`); the gate ix is index 1 (the precompile is index 0).
pub const SIGNER_MISMATCH_CODE: u32 = 6000;
pub const GATE_IX_INDEX: u8 = 1;

/// `anchor build` writes the BPF artifact to the workspace `target/deploy/`.
pub const GATE_SO_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../target/deploy/eudi_gate.so"
);

/// The System Program id (32 zero bytes), as the `solana_pubkey::Pubkey` the tx path uses.
pub const SYSTEM_PROGRAM_ID: Pubkey = Pubkey::new_from_array([0u8; 32]);

/// The gate program id from the program's own `declare_id!`, rebuilt as the unified
/// `solana_pubkey::Pubkey` the litesvm tx path (and `add_program`) use.
pub fn gate_program_id() -> Pubkey {
    Pubkey::new_from_array(eudi_gate::ID.to_bytes())
}

/// The Instructions sysvar address as the same `solana_pubkey::Pubkey`.
pub fn instructions_sysvar() -> Pubkey {
    Pubkey::new_from_array(solana_instructions_sysvar::id().to_bytes())
}

/// The commitment digest for a presentation bound to `bound_pubkey` under the shared test
/// action/freshness/expiry — the value the nonce PDA seeds on and the nonce string encodes.
pub fn bound_commitment_digest(bound_pubkey: &Pubkey) -> [u8; 32] {
    commitment_digest(&bound_pubkey.to_bytes(), &ACTION_TAG, &FRESHNESS, EXPIRY)
}

/// The one-time nonce PDA for a commitment digest, rebuilt as the tx-path `solana_pubkey::Pubkey`.
pub fn nonce_pda(commitment_digest: &[u8; 32]) -> Pubkey {
    Pubkey::new_from_array(
        eudi_gate::nonce::derive_nonce_pda(commitment_digest)
            .0
            .to_bytes(),
    )
}

/// Build a compact KB-JWT signing input (`base64url(header).base64url(payload)`) carrying `nonce`,
/// shaped like what Credo emits (header `alg: ES256` / `typ: kb+jwt`) — identical to the phase-1
/// litesvm tests, so the deployed handler sees exactly the message those host tests pinned.
pub fn kb_jwt_signing_input(nonce: &str) -> Vec<u8> {
    let header = br#"{"alg":"ES256","typ":"kb+jwt"}"#;
    let iat = KB_JWT_IAT.to_string();
    let payload = [
        r#"{"nonce":""#,
        nonce,
        r#"","aud":""#,
        eudi_gate::binding::VERIFIER_CLIENT_ID,
        r#"","iat":"#,
        &iat,
        r#","sd_hash":"sd_hash-checked-in-P2"}"#,
    ]
    .concat();
    let mut signing_input = URL_SAFE_NO_PAD.encode(header).into_bytes();
    signing_input.push(b'.');
    signing_input.extend_from_slice(URL_SAFE_NO_PAD.encode(payload.as_bytes()).as_bytes());
    signing_input
}

/// The real deployed transaction shape: the secp256r1 verify instruction (index 0, which the gate
/// introspects) then `verify_bound_presentation` (index 1). The KB-JWT carries the commitment folded
/// over `bound_pubkey`; the gate ix passes `bound_pubkey` as its `solana_pubkey` arg, names `signer`
/// as the co-signer + rent payer, and carries the nonce PDA (derived from the bound commitment) and
/// the System Program.
///
/// The gate ix DATA is built from the program's own `instruction::VerifyBoundPresentation` via
/// `InstructionData::data()`, so the discriminator and arg order cannot drift from the handler.
pub fn gate_instructions(
    bound_pubkey: &Pubkey,
    signer: &Pubkey,
    program_id: &Pubkey,
) -> [Instruction; 2] {
    let solana_pubkey = bound_pubkey.to_bytes();
    let digest = commitment_digest(&solana_pubkey, &ACTION_TAG, &FRESHNESS, EXPIRY);
    let signing_input = kb_jwt_signing_input(&URL_SAFE_NO_PAD.encode(digest));
    let signature = sign_low_s(&signing_input);
    let holder_pubkey = test_pubkey();

    let precompile_ix =
        new_secp256r1_instruction_with_signature(&signing_input, &signature, &holder_pubkey);

    let data = eudi_gate::instruction::VerifyBoundPresentation {
        solana_pubkey,
        action_tag: ACTION_TAG,
        freshness_random: FRESHNESS,
        expiry: EXPIRY,
    }
    .data();
    let gate_ix = Instruction::new_with_bytes(
        *program_id,
        &data,
        vec![
            AccountMeta::new(*signer, true),
            AccountMeta::new_readonly(instructions_sysvar(), false),
            AccountMeta::new(nonce_pda(&digest), false),
            AccountMeta::new_readonly(holder_binding_pda(&test_holder_key_hash()), false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
        ],
    );
    [precompile_ix, gate_ix]
}

/// Overwrite litesvm's `Clock.unix_timestamp` (it seeds `Clock::default()`, i.e. 0). Used to place
/// `now` inside or outside the presentation's validity window for the gate's condition-6 time check.
pub fn set_unix_timestamp(svm: &mut LiteSVM, unix_timestamp: i64) {
    let mut clock = svm.get_sysvar::<Clock>();
    clock.unix_timestamp = unix_timestamp;
    svm.set_sysvar::<Clock>(&clock);
}

/// A precompile-enabled litesvm with `eudi_gate.so` loaded and the clock at [`TEST_NOW`] (inside the
/// validity window), ready to dispatch `verify_bound_presentation`. Tests needing a specific time
/// (e.g. expired / not-yet-valid) call [`set_unix_timestamp`] afterwards.
pub fn gate_loaded_svm() -> LiteSVM {
    let mut svm = svm_with_precompiles();
    svm.add_program_from_file(gate_program_id(), GATE_SO_PATH)
        .expect("load target/deploy/eudi_gate.so — run `anchor build` first");
    set_unix_timestamp(&mut svm, TEST_NOW);
    svm
}

/// `GateError::UnauthorizedRegistryAdmin` is the 10th `#[error_code]` variant (index 9), so Anchor
/// offsets its custom code to 6009.
pub const UNAUTHORIZED_ADMIN_CODE: u32 = 6009;

/// The trusted-issuer registry singleton PDA, rebuilt as the tx-path `solana_pubkey::Pubkey`.
pub fn registry_pda() -> Pubkey {
    Pubkey::new_from_array(eudi_gate::issuer::derive_registry_pda().0.to_bytes())
}

/// The attestation PDA for a 32-byte issuer identifier, rebuilt as the tx-path `solana_pubkey::Pubkey`.
pub fn attestation_pda(issuer: &[u8; 32]) -> Pubkey {
    let anchor_issuer = anchor_lang::prelude::Pubkey::new_from_array(*issuer);
    Pubkey::new_from_array(
        eudi_gate::issuer::derive_attestation_pda(&anchor_issuer)
            .0
            .to_bytes(),
    )
}

/// `init_issuer_registry` ix: the admin (signer + payer) creates the registry singleton. Account
/// order mirrors the `InitIssuerRegistry` context (admin, registry, system_program).
pub fn init_registry_ix(admin: &Pubkey) -> Instruction {
    let data = eudi_gate::instruction::InitIssuerRegistry {}.data();
    Instruction::new_with_bytes(
        gate_program_id(),
        &data,
        vec![
            AccountMeta::new(*admin, true),
            AccountMeta::new(registry_pda(), false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
        ],
    )
}

/// `add_trusted_issuer(issuer)` ix. Account order mirrors the `AddTrustedIssuer` context (admin,
/// registry, attestation, system_program); the ix data carries the issuer identifier.
pub fn add_issuer_ix(admin: &Pubkey, issuer: &[u8; 32]) -> Instruction {
    let data = eudi_gate::instruction::AddTrustedIssuer {
        issuer: anchor_lang::prelude::Pubkey::new_from_array(*issuer),
    }
    .data();
    Instruction::new_with_bytes(
        gate_program_id(),
        &data,
        vec![
            AccountMeta::new(*admin, true),
            AccountMeta::new_readonly(registry_pda(), false),
            AccountMeta::new(attestation_pda(issuer), false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
        ],
    )
}

/// `remove_trusted_issuer` ix. Account order mirrors the `RemoveTrustedIssuer` context (admin,
/// registry, attestation); the attestation is closed back to the admin.
pub fn remove_issuer_ix(admin: &Pubkey, issuer: &[u8; 32]) -> Instruction {
    let data = eudi_gate::instruction::RemoveTrustedIssuer {}.data();
    Instruction::new_with_bytes(
        gate_program_id(),
        &data,
        vec![
            AccountMeta::new(*admin, true),
            AccountMeta::new_readonly(registry_pda(), false),
            AccountMeta::new(attestation_pda(issuer), false),
        ],
    )
}

/// Sign + send a transaction whose fee payer is the first signer; return the raw `TransactionError`
/// on failure so a must-fail test can assert a SPECIFIC custom code (e.g. `UNAUTHORIZED_ADMIN_CODE`).
pub fn send_signed(
    svm: &mut LiteSVM,
    ixs: &[Instruction],
    signers: &[&Keypair],
) -> Result<(), TransactionError> {
    let payer = signers[0].pubkey();
    let tx = Transaction::new_signed_with_payer(ixs, Some(&payer), signers, svm.latest_blockhash());
    svm.send_transaction(tx)
        .map(|_| ())
        .map_err(|failure| failure.err)
}

/// The trusted-issuer identifier the shared test holder is attested under.
pub const TEST_ISSUER: [u8; 32] = [0xE1u8; 32];

/// `GateError::HolderBindingPdaMismatch` is the 11th `#[error_code]` variant (index 10) → 6010.
pub const HOLDER_BINDING_PDA_MISMATCH_CODE: u32 = 6010;

/// SHA-256 of the shared test holder's compressed P-256 pubkey — the holder-binding PDA seed.
pub fn test_holder_key_hash() -> [u8; 32] {
    eudi_gate::issuer::holder_key_hash(&test_pubkey())
}

/// The holder-binding PDA for a holder-key hash, rebuilt as the tx-path `solana_pubkey::Pubkey`.
pub fn holder_binding_pda(holder_key_hash: &[u8; 32]) -> Pubkey {
    Pubkey::new_from_array(
        eudi_gate::issuer::derive_holder_binding_pda(holder_key_hash)
            .0
            .to_bytes(),
    )
}

/// `attest_holder(holder_key_hash, issuer)` ix. Account order mirrors the `AttestHolder` context
/// (admin, registry, issuer_attestation, holder_binding, system_program).
pub fn attest_holder_ix(
    admin: &Pubkey,
    holder_key_hash: &[u8; 32],
    issuer: &[u8; 32],
) -> Instruction {
    let data = eudi_gate::instruction::AttestHolder {
        holder_key_hash: *holder_key_hash,
        issuer: anchor_lang::prelude::Pubkey::new_from_array(*issuer),
    }
    .data();
    Instruction::new_with_bytes(
        gate_program_id(),
        &data,
        vec![
            AccountMeta::new(*admin, true),
            AccountMeta::new_readonly(registry_pda(), false),
            AccountMeta::new_readonly(attestation_pda(issuer), false),
            AccountMeta::new(holder_binding_pda(holder_key_hash), false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
        ],
    )
}

/// Load the gate `.so`, set the clock in-window, AND register + attest the SHARED test holder so a
/// validly-bound presentation satisfies condition 7. Happy-path program tests use this; a test that
/// fails BEFORE condition 7 (e.g. wrong signer) can use the plain [`gate_loaded_svm`].
pub fn gate_loaded_svm_with_trusted_holder() -> LiteSVM {
    let mut svm = gate_loaded_svm();
    let admin = Keypair::new();
    svm.airdrop(&admin.pubkey(), 1_000_000_000)
        .expect("airdrop to registry admin");
    send_signed(&mut svm, &[init_registry_ix(&admin.pubkey())], &[&admin])
        .expect("init issuer registry");
    send_signed(
        &mut svm,
        &[add_issuer_ix(&admin.pubkey(), &TEST_ISSUER)],
        &[&admin],
    )
    .expect("add the test issuer");
    send_signed(
        &mut svm,
        &[attest_holder_ix(
            &admin.pubkey(),
            &test_holder_key_hash(),
            &TEST_ISSUER,
        )],
        &[&admin],
    )
    .expect("attest the test holder");
    svm
}
