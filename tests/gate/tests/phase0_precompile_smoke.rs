//! Phase 0 · P0-T03 — Precompile smoke test (the FIRST thing to get green).
//!
//! Proves the SIMD-0075 secp256r1 precompile is reachable and verifies a valid low-S
//! P-256 signature in-process under litesvm. Everything downstream depends on this; if
//! it cannot pass, STOP and report (see plans/ISSUES.md), do not work around it.
//!
//! NOTE: the exact litesvm 0.13 / solana-secp256r1-program 3.0 builder API is confirmed
//! when this test is first compiled against the installed toolchain (the opening Phase 0
//! action). Adjust the marked calls if the API differs — but never weaken the assertions.

use litesvm::LiteSVM;
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{Signature, SigningKey};
use solana_keypair::Keypair;
use solana_secp256r1_program::new_secp256r1_instruction_with_signature;
use solana_signer::Signer as _;
use solana_transaction::Transaction;

/// Deterministic 32-byte P-256 private scalar (test-only; never a real key).
const TEST_SK: [u8; 32] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01,
    0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x20,
];

/// Build a litesvm instance with precompiles + all features enabled.
fn svm_with_precompiles() -> LiteSVM {
    LiteSVM::new()
        .with_precompiles()
        .with_feature_set(agave_feature_set::FeatureSet::all_enabled())
}

/// Sign `message` with the fixed test key and return (compressed_pubkey, low_s_sig).
fn sign_low_s(message: &[u8]) -> ([u8; 33], [u8; 64]) {
    let sk = SigningKey::from_slice(&TEST_SK).expect("valid P-256 scalar");
    let signature: Signature = sk.sign(message);
    let signature = signature.normalize_s().unwrap_or(signature);
    let pubkey: [u8; 33] = sk
        .verifying_key()
        .to_encoded_point(true)
        .as_bytes()
        .try_into()
        .expect("compressed P-256 pubkey is 33 bytes");
    let signature: [u8; 64] = signature
        .to_bytes()
        .as_slice()
        .try_into()
        .expect("P-256 signature is 64 bytes");
    (pubkey, signature)
}

#[test]
fn precompile_accepts_valid_low_s_signature() {
    let mut svm = svm_with_precompiles();
    let payer = Keypair::new();
    svm.airdrop(&payer.pubkey(), 1_000_000_000)
        .expect("airdrop");

    let message = b"phase-0 hello: solana verifies the secp256r1 curve";
    let (pubkey, signature) = sign_low_s(message);

    let ix = new_secp256r1_instruction_with_signature(message, &signature, &pubkey);
    let tx = Transaction::new_signed_with_payer(
        &[ix],
        Some(&payer.pubkey()),
        &[&payer],
        svm.latest_blockhash(),
    );

    let result = svm.send_transaction(tx);
    assert!(
        result.is_ok(),
        "valid P-256 signature must verify via the precompile: {result:?}"
    );
}
