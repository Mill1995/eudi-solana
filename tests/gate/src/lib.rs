//! Shared harness for the litesvm gate tests.
//!
//! The gate's correctness is proven primarily here, in fast in-process Rust tests that run
//! the real secp256r1 precompile (litesvm `precompiles` feature + its mainnet feature set — see
//! [`svm_with_precompiles`] for why the mainnet set, not `FeatureSet::all_enabled()`).
//! A single TS-vs-`solana-test-validator` e2e per phase checks real-runtime parity. See
//! plans/PROCESS.md.
//!
//! This crate is the ONE canonical definition of the test key, the precompile-enabled SVM,
//! low-S/high-S signing, transaction submission, and what a precompile rejection looks like —
//! so the smoke, introspection, and must-fail tests cannot drift apart (e.g. one quietly
//! asserting a weaker rejection than another). Crucially, the valid path (the smoke test) and
//! the must-fail paths (tampered / high-S) submit through the SAME [`run_precompile`] harness,
//! so the ONLY difference between "accepted" and "rejected" is the signature bytes.
//!
//! litesvm and the curve/runtime crates are declared as normal dependencies (not dev-deps):
//! this crate exists solely to host the harness, genuinely uses them, and is `publish = false`,
//! so nothing ships — and declaring them as normal deps keeps the whole test toolchain inside
//! `cargo deny`'s audit scope (it does not traverse a workspace crate's dev-dependencies).

use litesvm::LiteSVM;
use p256::ecdsa::signature::{Signer as _, Verifier as _};
use p256::ecdsa::{Signature, SigningKey};
use solana_instruction_error::InstructionError;
use solana_keypair::Keypair;
use solana_precompile_error::PrecompileError;
use solana_secp256r1_program::new_secp256r1_instruction_with_signature;
use solana_signer::Signer as _;
use solana_transaction::Transaction;
use solana_transaction_error::TransactionError;

/// Deterministic 32-byte P-256 private scalar (test-only; never a real key).
const TEST_SK: [u8; 32] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01,
    0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x20,
];

/// Build a litesvm instance with precompiles + the Solana mainnet-beta feature set.
///
/// The ONE canonical precompile-enabled SVM: [`run_precompile`] submits through it, and the
/// program-invocation test (phase2_program_invocation.rs) starts from it before loading the
/// compiled `eudi_gate.so` — so no test forks the `with_precompiles` + feature-set setup.
///
/// We use litesvm's mainnet feature set, NOT `FeatureSet::all_enabled()`. `all_enabled()` activates
/// `disable_sbpf_v0_execution`, which breaks loading the `anchor build`-produced `.so` (an sBPF-v0
/// program, `e_flags == 0`): litesvm 0.13's in-process solana-sbpf 0.14.4 then fails to build the
/// VM ("Invalid memory region at index 5" → `ProgramEnvironmentSetupFailure`) before the handler
/// even runs. The mainnet set runs v0 programs and is what the real validator the e2e targets is
/// closest to; it already has `enable_secp256r1_precompile` + `move_precompile_verification_to_svm`
/// active, so the precompile still verifies in-SVM. We re-assert secp256r1 explicitly so the bare
/// precompile tests stay green even if a future litesvm bump drops it from its mainnet snapshot.
/// (See the toolchain-matrix note in CLAUDE.md.)
pub fn svm_with_precompiles() -> LiteSVM {
    let mut feature_set = LiteSVM::mainnet_feature_set();
    feature_set.activate(&agave_feature_set::enable_secp256r1_precompile::id(), 0);
    LiteSVM::new()
        .with_precompiles()
        .with_feature_set(feature_set)
}

/// The 33-byte compressed P-256 public key for [`TEST_SK`].
pub fn test_pubkey() -> [u8; 33] {
    SigningKey::from_slice(&TEST_SK)
        .expect("valid P-256 scalar")
        .verifying_key()
        .to_encoded_point(true)
        .as_bytes()
        .try_into()
        .expect("compressed P-256 pubkey is 33 bytes")
}

/// Sign `message` with [`TEST_SK`], normalized to low-S — the form SIMD-0075 accepts.
pub fn sign_low_s(message: &[u8]) -> [u8; 64] {
    let sk = SigningKey::from_slice(&TEST_SK).expect("valid P-256 scalar");
    let signature: Signature = sk.sign(message);
    let signature = signature.normalize_s().unwrap_or(signature);
    signature
        .to_bytes()
        .as_slice()
        .try_into()
        .expect("P-256 signature is 64 bytes")
}

/// Sign `message` with [`TEST_SK`], forced to the HIGH-S (malleable) form `(r, n - s)`.
///
/// This is a mathematically valid ECDSA signature for the same message, but SIMD-0075 must
/// reject it: the secp256r1 precompile only accepts the canonical low-S form, closing the
/// signature-malleability vector.
///
/// The helper PROVES, off-chain, that the returned signature is high-S *and still
/// cryptographically valid* (default p256 verification does not enforce low-S). That makes
/// the P0-T08 must-fail test airtight: a high-S sig is rejected by the precompile at its
/// in-range pre-check, while a merely-corrupt sig is rejected later by the ECDSA math — both
/// surface the same `InvalidSignature` code. Guaranteeing the twin is otherwise valid here is
/// what lets P0-T08 attribute the rejection specifically to the low-S policy rather than to a
/// broken signature.
pub fn sign_high_s(message: &[u8]) -> [u8; 64] {
    let sk = SigningKey::from_slice(&TEST_SK).expect("valid P-256 scalar");
    let low: Signature = sk.sign(message);
    let low = low.normalize_s().unwrap_or(low);
    let high = Signature::from_scalars(low.r(), -low.s()).expect("(r, n - s) is a valid signature");
    assert!(
        high.normalize_s().is_some(),
        "constructed signature must be high-S (normalize_s would change it)"
    );
    sk.verifying_key()
        .verify(message, &high)
        .expect("the (r, n - s) twin must remain a valid ECDSA signature off-chain");
    high.to_bytes()
        .as_slice()
        .try_into()
        .expect("P-256 signature is 64 bytes")
}

/// Submit a single secp256r1 precompile instruction over `message` (verifying `signature`
/// against `pubkey`) to a fresh precompile-enabled SVM. Returns `Ok(())` if the precompile
/// accepted, or the [`TransactionError`] it failed with.
///
/// This is the one submission path shared by the valid (smoke) and must-fail tests, so the
/// accept/reject outcome turns solely on the signature bytes, never on harness differences.
/// The transaction metadata on success is intentionally discarded so the returned error type
/// stays small (no `clippy::result_large_err`); no test needs the logs.
pub fn run_precompile(
    message: &[u8],
    signature: &[u8; 64],
    pubkey: &[u8; 33],
) -> Result<(), TransactionError> {
    let mut svm = svm_with_precompiles();
    let payer = Keypair::new();
    svm.airdrop(&payer.pubkey(), 1_000_000_000)
        .expect("airdrop to payer");
    let ix = new_secp256r1_instruction_with_signature(message, signature, pubkey);
    let tx = Transaction::new_signed_with_payer(
        &[ix],
        Some(&payer.pubkey()),
        &[&payer],
        svm.latest_blockhash(),
    );
    svm.send_transaction(tx)
        .map(|_metadata| ())
        .map_err(|failure| failure.err)
}

/// Assert a transaction was rejected SPECIFICALLY by the secp256r1 precompile's signature
/// check — `InstructionError::Custom(PrecompileError::InvalidSignature)` at the precompile
/// instruction (index 0).
///
/// Must-fail tests assert this exact variant rather than "any error" so a rejection can never
/// be silently downgraded to a different cause that would not prove the signature was checked.
/// `InvalidSignature` (code 2) is deliberately distinct from the precompile's structural errors
/// `InvalidDataOffsets` (3) and `InvalidInstructionDataSize` (4): a future test that mangles the
/// instruction layout must assert one of THOSE, never reuse this. Within the signature path the
/// precompile returns `InvalidSignature` for both a non-low-S (malleable) signature — rejected
/// at its in-range pre-check — and an in-range-but-wrong signature — rejected by the ECDSA math;
/// `sign_high_s` and phase0_tamper.rs each isolate which case they exercise.
///
/// The expected code is tied to the named [`PrecompileError`] variant, not a magic number, so it
/// tracks the crate if the discriminant changes. Index 0 is asserted because [`run_precompile`]
/// submits the precompile as the SOLE instruction; revisit when a test first submits it
/// alongside the gate instruction (Phase 1).
pub fn assert_rejected_invalid_signature(result: Result<(), TransactionError>) {
    let expected = PrecompileError::InvalidSignature as u32;
    let err = result.expect_err("the precompile must reject this transaction");
    match err {
        TransactionError::InstructionError(0, InstructionError::Custom(code))
            if code == expected => {}
        other => panic!(
            "expected precompile rejection InstructionError(0, Custom({expected})) \
             = PrecompileError::InvalidSignature, got {other:?}"
        ),
    }
}
