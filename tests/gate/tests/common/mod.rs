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
use gate_tests::{sign_high_s, sign_low_s, svm_with_precompiles, test_pubkey};
use litesvm::LiteSVM;
use solana_clock::Clock;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_loader_v3_interface::state::UpgradeableLoaderState;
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

/// Custom error codes for the gate's `#[error_code]` variants. Anchor offsets each variant's code by
/// 6000 (`ERROR_CODE_OFFSET`) in declaration order (`programs/eudi-gate/src/error.rs`); the gate ix
/// is index 1 (the precompile is index 0). Each must-fail test asserts its SPECIFIC code at
/// [`GATE_IX_INDEX`], never "any failure".
pub const SIGNER_MISMATCH_CODE: u32 = 6000;
pub const COMMITMENT_MISMATCH_CODE: u32 = 6001;
pub const AUDIENCE_MISMATCH_CODE: u32 = 6002;
pub const NONCE_CONSUMED_CODE: u32 = 6003;
pub const EXPIRED_CODE: u32 = 6004;
pub const NOT_YET_VALID_CODE: u32 = 6005;
pub const UNTRUSTED_ISSUER_CODE: u32 = 6006;
pub const PRECOMPILE_INTROSPECTION_FAILED_CODE: u32 = 6007;
pub const NONCE_PDA_MISMATCH_CODE: u32 = 6008;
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

/// Build a compact KB-JWT signing input (`base64url(header).base64url(payload)`) carrying `nonce` and
/// `aud`, shaped like what Credo emits (header `alg: ES256` / `typ: kb+jwt`) — identical to the
/// phase-1 litesvm tests, so the deployed handler sees exactly the message those host tests pinned.
/// The happy path passes `eudi_gate::binding::VERIFIER_CLIENT_ID` as `aud`; the wrong-audience
/// must-fail (P2-T15) passes a different verifier.
pub fn kb_jwt_signing_input_with_aud(nonce: &str, aud: &str) -> Vec<u8> {
    let header = br#"{"alg":"ES256","typ":"kb+jwt"}"#;
    let iat = KB_JWT_IAT.to_string();
    let payload = [
        r#"{"nonce":""#,
        nonce,
        r#"","aud":""#,
        aud,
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

/// How the KB-JWT signing input is signed. Lets P2-T18 re-run the Phase-0 malleability/tamper
/// rejections through the COMPLETE two-instruction gate transaction: the precompile (index 0) must
/// still reject a high-S or bit-flipped signature before the gate handler at index 1 ever runs.
#[derive(Clone, Copy)]
pub enum SignatureMode {
    /// Canonical low-S — the only form SIMD-0075 accepts.
    LowS,
    /// Malleable high-S `(r, n - s)`: a valid ECDSA signature the precompile must reject (P0-T08).
    HighS,
    /// A low-S signature with one `r`-scalar byte flipped: broken ECDSA the precompile must reject
    /// (P0-T07). Byte 10 is a high-order byte of the 32-byte big-endian `r`, so the result stays an
    /// in-range scalar and is rejected by the ECDSA math itself, not a cheap structural pre-check.
    Tampered,
}

/// A recipe for [`build_gate_instructions`]. [`GateTxSpec::valid`] is the fully-valid presentation
/// (all six on-chain conditions hold); each `with_*` override flips EXACTLY ONE input, so a must-fail
/// test attributes the rejection to a single broken condition.
#[derive(Clone)]
pub struct GateTxSpec {
    /// Freshness folded into the SIGNED KB-JWT nonce commitment.
    signed_freshness: [u8; 32],
    /// Freshness placed in the gate ARGS (and used to derive the nonce PDA the gate ix carries).
    arg_freshness: [u8; 32],
    /// The `aud` claim written into the signed KB-JWT.
    signed_aud: String,
    /// How the KB-JWT signing input is signed.
    signature: SignatureMode,
    /// Override for the nonce account the gate ix carries (default: the canonical PDA for the ARG
    /// commitment). A wrong PDA exercises the `NoncePdaMismatch` guard (account substitution).
    nonce_account: Option<Pubkey>,
    /// Override for the holder-binding account the gate ix carries (default: the shared test holder's
    /// PDA). A wrong PDA exercises the `HolderBindingPdaMismatch` guard (account substitution).
    holder_binding_account: Option<Pubkey>,
    /// Override for the issuer-attestation account the gate ix carries (default: the attestation PDA
    /// for `TEST_ISSUER`, the issuer the shared test holder is bound to). A wrong PDA exercises the
    /// `IssuerAttestationPdaMismatch` guard (revocation-cascade account substitution).
    issuer_attestation_account: Option<Pubkey>,
}

impl GateTxSpec {
    /// The fully-valid presentation — byte-for-byte the transaction [`gate_instructions`] builds.
    pub fn valid() -> Self {
        Self {
            signed_freshness: FRESHNESS,
            arg_freshness: FRESHNESS,
            signed_aud: eudi_gate::binding::VERIFIER_CLIENT_ID.to_string(),
            signature: SignatureMode::LowS,
            nonce_account: None,
            holder_binding_account: None,
            issuer_attestation_account: None,
        }
    }

    /// Place a different freshness in the gate ARGS than the SIGNED nonce commits to, so the gate
    /// re-derives a commitment that is not the signed nonce → `CommitmentMismatch` (P2-T13).
    pub fn with_arg_freshness(mut self, arg_freshness: [u8; 32]) -> Self {
        self.arg_freshness = arg_freshness;
        self
    }

    /// Address the signed KB-JWT to a verifier other than the configured one → `AudienceMismatch`
    /// (P2-T15).
    pub fn with_signed_aud(mut self, signed_aud: &str) -> Self {
        self.signed_aud = signed_aud.to_string();
        self
    }

    /// Sign the KB-JWT with a non-canonical (high-S) or tampered signature → precompile rejection at
    /// index 0 (P2-T18).
    pub fn with_signature(mut self, signature: SignatureMode) -> Self {
        self.signature = signature;
        self
    }

    /// Carry a DIFFERENT nonce account than the canonical PDA for this commitment → the gate's
    /// re-derivation does not match it → `NoncePdaMismatch` (account-substitution guard).
    pub fn with_nonce_account(mut self, nonce_account: Pubkey) -> Self {
        self.nonce_account = Some(nonce_account);
        self
    }

    /// Carry a DIFFERENT holder-binding account than the PDA for the verified holder key → the gate's
    /// re-derivation does not match it → `HolderBindingPdaMismatch` (account-substitution guard).
    pub fn with_holder_binding_account(mut self, holder_binding_account: Pubkey) -> Self {
        self.holder_binding_account = Some(holder_binding_account);
        self
    }

    /// Carry a DIFFERENT issuer-attestation account than the PDA for the holder binding's stored
    /// issuer → the gate's re-derivation does not match it → `IssuerAttestationPdaMismatch` (the
    /// revocation-cascade account-substitution guard).
    pub fn with_issuer_attestation_account(mut self, issuer_attestation_account: Pubkey) -> Self {
        self.issuer_attestation_account = Some(issuer_attestation_account);
        self
    }
}

/// The real deployed transaction shape, built from a [`GateTxSpec`]: the secp256r1 verify
/// instruction (index 0, which the gate introspects) then `verify_bound_presentation` (index 1).
///
/// The KB-JWT signs the commitment folded over `bound_pubkey` + the spec's `signed_freshness`, under
/// the spec's `signed_aud` and signature mode; the gate ix passes `bound_pubkey` and the spec's
/// `arg_freshness` as args, names `signer` as the co-signer + rent payer, and carries the nonce PDA
/// (derived from the ARG commitment), the holder binding for the shared test holder, the attestation
/// PDA for the issuer that holder is bound to (`TEST_ISSUER`), and the System Program. The gate ix
/// DATA is built from the program's own `instruction::VerifyBoundPresentation`
/// via `InstructionData::data()`, so the discriminator and arg order cannot drift from the handler.
///
/// This is the ONE canonical builder for every gate program test — the happy path and each
/// single-condition must-fail twin — so they cannot drift in how they shape accounts, encode the
/// instruction, or sign the KB-JWT.
pub fn build_gate_instructions(
    spec: &GateTxSpec,
    bound_pubkey: &Pubkey,
    signer: &Pubkey,
    program_id: &Pubkey,
) -> [Instruction; 2] {
    let solana_pubkey = bound_pubkey.to_bytes();
    let signed_digest =
        commitment_digest(&solana_pubkey, &ACTION_TAG, &spec.signed_freshness, EXPIRY);
    let arg_digest = commitment_digest(&solana_pubkey, &ACTION_TAG, &spec.arg_freshness, EXPIRY);
    let signing_input =
        kb_jwt_signing_input_with_aud(&URL_SAFE_NO_PAD.encode(signed_digest), &spec.signed_aud);
    let signature = match spec.signature {
        SignatureMode::LowS => sign_low_s(&signing_input),
        SignatureMode::HighS => sign_high_s(&signing_input),
        SignatureMode::Tampered => {
            let mut signature = sign_low_s(&signing_input);
            signature[10] ^= 0x01;
            signature
        }
    };
    let holder_pubkey = test_pubkey();

    let precompile_ix =
        new_secp256r1_instruction_with_signature(&signing_input, &signature, &holder_pubkey);

    let data = eudi_gate::instruction::VerifyBoundPresentation {
        solana_pubkey,
        action_tag: ACTION_TAG,
        freshness_random: spec.arg_freshness,
        expiry: EXPIRY,
    }
    .data();
    let nonce_account = spec.nonce_account.unwrap_or_else(|| nonce_pda(&arg_digest));
    let holder_binding_account = spec
        .holder_binding_account
        .unwrap_or_else(|| holder_binding_pda(&test_holder_key_hash()));
    let issuer_attestation_account = spec
        .issuer_attestation_account
        .unwrap_or_else(|| attestation_pda(&TEST_ISSUER));
    let gate_ix = Instruction::new_with_bytes(
        *program_id,
        &data,
        vec![
            AccountMeta::new(*signer, true),
            AccountMeta::new_readonly(instructions_sysvar(), false),
            AccountMeta::new_readonly(gate_config_pda(), false),
            AccountMeta::new(nonce_account, false),
            AccountMeta::new_readonly(holder_binding_account, false),
            AccountMeta::new_readonly(issuer_attestation_account, false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
        ],
    );
    [precompile_ix, gate_ix]
}

/// The fully-valid two-instruction gate transaction — [`build_gate_instructions`] with
/// [`GateTxSpec::valid`]. Used by the happy-path program tests and by the must-fail twins that break
/// a condition via the SVM/clock/accounts/signer rather than the built instructions (wrong signer,
/// replay, expiry, unknown issuer).
pub fn gate_instructions(
    bound_pubkey: &Pubkey,
    signer: &Pubkey,
    program_id: &Pubkey,
) -> [Instruction; 2] {
    build_gate_instructions(&GateTxSpec::valid(), bound_pubkey, signer, program_id)
}

/// Overwrite litesvm's `Clock.unix_timestamp` (it seeds `Clock::default()`, i.e. 0). Used to place
/// `now` inside or outside the presentation's validity window for the gate's condition-6 time check.
pub fn set_unix_timestamp(svm: &mut LiteSVM, unix_timestamp: i64) {
    let mut clock = svm.get_sysvar::<Clock>();
    clock.unix_timestamp = unix_timestamp;
    svm.set_sysvar::<Clock>(&clock);
}

/// A precompile-enabled litesvm with `eudi_gate.so` loaded, the clock at [`TEST_NOW`] (inside the
/// validity window), AND the gate config initialized with the default `VERIFIER_CLIENT_ID` audience.
/// `verify_bound_presentation` now requires the gate-config account, so EVERY gate-tx test needs it
/// present — this is the base setup even for tests that fail before condition 4. Tests needing a
/// specific time (e.g. expired / not-yet-valid) call [`set_unix_timestamp`] afterwards.
pub fn gate_loaded_svm() -> LiteSVM {
    gate_loaded_svm_with_admin().0
}

/// As [`gate_loaded_svm`], but also returns the config/registry **admin** keypair — the program's
/// upgrade authority, so the same key may go on to initialize the issuer registry. The gate config is
/// initialized with [`eudi_gate::binding::VERIFIER_CLIENT_ID`], so the happy-path KB-JWTs (whose `aud`
/// sources from that constant) still match condition 4.
pub fn gate_loaded_svm_with_admin() -> (LiteSVM, Keypair) {
    let mut svm = svm_with_precompiles();
    svm.add_program_from_file(gate_program_id(), GATE_SO_PATH)
        .expect("load target/deploy/eudi_gate.so — run `anchor build` first");
    set_unix_timestamp(&mut svm, TEST_NOW);
    let admin = Keypair::new();
    svm.airdrop(&admin.pubkey(), 1_000_000_000)
        .expect("airdrop to gate admin");
    // The admin must be the program's upgrade authority (F1); bind it before init.
    set_program_upgrade_authority(&mut svm, &admin.pubkey());
    send_signed(
        &mut svm,
        &[init_gate_config_ix(
            &admin.pubkey(),
            eudi_gate::binding::VERIFIER_CLIENT_ID,
        )],
        &[&admin],
    )
    .expect("init gate config");
    (svm, admin)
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
/// order mirrors the `InitIssuerRegistry` context (admin, registry, program, program_data,
/// system_program). The program + ProgramData accounts let the gate bind the admin to the program's
/// upgrade authority (F1); the admin's init only succeeds when the SVM's upgrade authority is set to
/// it (see [`set_program_upgrade_authority`]).
pub fn init_registry_ix(admin: &Pubkey) -> Instruction {
    let data = eudi_gate::instruction::InitIssuerRegistry {}.data();
    Instruction::new_with_bytes(
        gate_program_id(),
        &data,
        vec![
            AccountMeta::new(*admin, true),
            AccountMeta::new(registry_pda(), false),
            AccountMeta::new_readonly(gate_program_id(), false),
            AccountMeta::new_readonly(gate_programdata_address(), false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
        ],
    )
}

/// The gate program's ProgramData account address (the upgradeable BPF loader's PDA for the
/// program), rebuilt as the tx-path `solana_pubkey::Pubkey`. The registry-admin authority check
/// (F1) reads this account's `upgrade_authority`.
pub fn gate_programdata_address() -> Pubkey {
    let loader = Pubkey::new_from_array(solana_sdk_ids::bpf_loader_upgradeable::id().to_bytes());
    Pubkey::find_program_address(&[gate_program_id().as_ref()], &loader).0
}

/// Bind the loaded program's upgrade authority to `authority`.
///
/// litesvm loads every program with `upgrade_authority_address == None` (lib.rs hardcodes it), so
/// the F1 upgrade-authority constraint can never be satisfied as-loaded. This rewrites only the
/// program's ProgramData metadata header — preserving the deployment slot and the trailing ELF
/// bytes — so a chosen deployer key becomes the upgrade authority the gate binds the registry admin
/// to. Mirrors litesvm's own ProgramData serialization (same `UpgradeableLoaderState` + `bincode`).
pub fn set_program_upgrade_authority(svm: &mut LiteSVM, authority: &Pubkey) {
    let programdata = gate_programdata_address();
    let mut account = svm
        .get_account(&programdata)
        .expect("the loaded upgradeable program has a ProgramData account");
    let metadata_len = UpgradeableLoaderState::size_of_programdata_metadata();
    let UpgradeableLoaderState::ProgramData { slot, .. } =
        bincode::deserialize(&account.data[..metadata_len])
            .expect("ProgramData metadata deserializes")
    else {
        panic!("the program's ProgramData account is not in the ProgramData state");
    };
    bincode::serialize_into(
        &mut account.data[..metadata_len],
        &UpgradeableLoaderState::ProgramData {
            slot,
            upgrade_authority_address: Some(*authority),
        },
    )
    .expect("re-serialize the ProgramData metadata with the chosen upgrade authority");
    svm.set_account(programdata, account)
        .expect("overwrite the program's ProgramData account");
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

/// `GateError::IssuerAttestationPdaMismatch` is the 12th `#[error_code]` variant (index 11) → 6011.
pub const ISSUER_ATTESTATION_PDA_MISMATCH_CODE: u32 = 6011;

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

/// Load the gate `.so`, set the clock in-window, init the gate config (default audience), AND
/// register + attest the SHARED test holder so a validly-bound presentation satisfies condition 7.
/// Happy-path program tests use this; a test that fails BEFORE condition 7 (e.g. wrong signer) can use
/// the plain [`gate_loaded_svm`].
pub fn gate_loaded_svm_with_trusted_holder() -> LiteSVM {
    let (mut svm, admin) = gate_loaded_svm_with_admin();
    setup_trusted_holder(&mut svm, &admin);
    svm
}

/// As [`gate_loaded_svm_with_trusted_holder`], but the gate config's expected audience is set to
/// `expected_aud` (the admin updates it via `set_expected_aud`). Proves condition 4 reads the
/// configurable value, not the compile-time constant — a presentation addressed to a deployment-chosen
/// verifier (e.g. the EU hosted verifier's `x509_hash:<hash>` client_id) is accepted (P4-T01).
pub fn gate_loaded_svm_with_trusted_holder_aud(expected_aud: &str) -> LiteSVM {
    let (mut svm, admin) = gate_loaded_svm_with_admin();
    send_signed(
        &mut svm,
        &[set_expected_aud_ix(&admin.pubkey(), expected_aud)],
        &[&admin],
    )
    .expect("set expected aud");
    setup_trusted_holder(&mut svm, &admin);
    svm
}

/// Register + attest the SHARED test holder under [`TEST_ISSUER`] with `admin` (the upgrade authority,
/// already bound by [`gate_loaded_svm_with_admin`]).
fn setup_trusted_holder(svm: &mut LiteSVM, admin: &Keypair) {
    send_signed(svm, &[init_registry_ix(&admin.pubkey())], &[admin]).expect("init issuer registry");
    send_signed(
        svm,
        &[add_issuer_ix(&admin.pubkey(), &TEST_ISSUER)],
        &[admin],
    )
    .expect("add the test issuer");
    send_signed(
        svm,
        &[attest_holder_ix(
            &admin.pubkey(),
            &test_holder_key_hash(),
            &TEST_ISSUER,
        )],
        &[admin],
    )
    .expect("attest the test holder");
}

/// The singleton gate-config PDA, rebuilt as the tx-path `solana_pubkey::Pubkey`.
pub fn gate_config_pda() -> Pubkey {
    Pubkey::new_from_array(eudi_gate::config::derive_gate_config_pda().0.to_bytes())
}

/// `GateError::UnauthorizedGateAdmin` is the 13th `#[error_code]` variant (index 12) → 6012.
pub const UNAUTHORIZED_GATE_ADMIN_CODE: u32 = 6012;

/// `GateError::AudienceTooLong` is the 14th `#[error_code]` variant (index 13) → 6013.
pub const AUDIENCE_TOO_LONG_CODE: u32 = 6013;

/// `init_gate_config(expected_aud)` ix: the admin (signer + payer) creates the gate-config singleton.
/// Account order mirrors the `InitGateConfig` context (admin, gate_config, program, program_data,
/// system_program); the program + ProgramData accounts bind the admin to the upgrade authority (F1),
/// so init only succeeds when the SVM's upgrade authority is set to it.
pub fn init_gate_config_ix(admin: &Pubkey, expected_aud: &str) -> Instruction {
    let data = eudi_gate::instruction::InitGateConfig {
        expected_aud: expected_aud.to_string(),
    }
    .data();
    Instruction::new_with_bytes(
        gate_program_id(),
        &data,
        vec![
            AccountMeta::new(*admin, true),
            AccountMeta::new(gate_config_pda(), false),
            AccountMeta::new_readonly(gate_program_id(), false),
            AccountMeta::new_readonly(gate_programdata_address(), false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
        ],
    )
}

/// `set_expected_aud(expected_aud)` ix. Account order mirrors the `SetExpectedAud` context (admin,
/// gate_config); admin-only via the config's `has_one = admin`.
pub fn set_expected_aud_ix(admin: &Pubkey, expected_aud: &str) -> Instruction {
    let data = eudi_gate::instruction::SetExpectedAud {
        expected_aud: expected_aud.to_string(),
    }
    .data();
    Instruction::new_with_bytes(
        gate_program_id(),
        &data,
        vec![
            AccountMeta::new(*admin, true),
            AccountMeta::new(gate_config_pda(), false),
        ],
    )
}
