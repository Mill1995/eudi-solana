//! Phase 2 · P2-T00 — load the BPF-compiled `eudi_gate` into litesvm and prove the *dispatched*
//! instruction, not just its parts.
//!
//! The phase-1 litesvm tests (phase1_gate_happy.rs, phase1_signer_binding.rs) exercise the gate's
//! binding logic as host free functions over a synthetic Instructions sysvar. They pin conditions
//! 2 and 3, but they bypass the actual deployed instruction — Anchor's account validation, the
//! Borsh deserialization of the args, and reading the precompile at the program-controlled index 0
//! of the *real* Instructions sysvar. Until now that handler path was covered only by the slower
//! validator e2e (P1-T08).
//!
//! This test closes that gap in-process: it loads `target/deploy/eudi_gate.so` at the program's own
//! `declare_id!` address and submits the real two-instruction transaction
//! `[secp256r1 verify ix (index 0), verify_bound_presentation ix (index 1)]`. The dispatched
//! handler must ACCEPT a validly-bound presentation under its bound signer, and REJECT the
//! wrong-signer twin with the SPECIFIC `GateError::SignerMismatch` (Anchor custom code 6000). Every
//! later on-chain condition (P2-T02–T07, P2-T10 and their must-fail twins) is added to this same
//! handler, so routing the happy path through here makes the litesvm layer the true primary gate.
//!
//! Behind the `bpf-program` cargo feature: it needs the `.so`, which `anchor build` produces with
//! the Solana/Anchor toolchain (outside the CC sandbox). The default `cargo test --workspace`
//! leaves the feature off and stays toolchain-free; CI runs this target after the build with
//! `cargo test -p gate-tests --features bpf-program` (mirroring the e2e being its own vitest
//! project). The SVM is the canonical precompile-enabled one from `gate_tests`, so this test does
//! not fork the `with_precompiles` + mainnet-feature-set setup the phase-0/1 tests run the real
//! secp256r1 precompile under.
#![cfg(feature = "bpf-program")]

use anchor_lang::InstructionData as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use eudi_gate::commitment::derive_commitment;
use gate_tests::{sign_low_s, svm_with_precompiles, test_pubkey};
use solana_instruction::{AccountMeta, Instruction};
use solana_instruction_error::InstructionError;
use solana_keypair::Keypair;
use solana_pubkey::Pubkey;
use solana_secp256r1_program::new_secp256r1_instruction_with_signature;
use solana_signer::Signer as _;
use solana_transaction::Transaction;
use solana_transaction_error::TransactionError;

const ACTION_TAG: [u8; 32] = [0xA1u8; 32];
const FRESHNESS: [u8; 32] = [0xF0u8; 32];
const EXPIRY: u64 = 1_900_000_000;

/// `GateError::SignerMismatch` is the FIRST `#[error_code]` variant, so Anchor offsets its custom
/// code to 6000 (`ERROR_CODE_OFFSET`). Asserting this exact code — at the gate instruction's index
/// (1) — proves the rejection is the signer-binding guard, never some other failure. Matches the
/// Phase-1 e2e's `SIGNER_MISMATCH_CODE`.
const SIGNER_MISMATCH_CODE: u32 = 6000;
/// The gate is the SECOND instruction; the precompile is index 0 (which the gate introspects).
const GATE_IX_INDEX: u8 = 1;

/// `anchor build` writes the BPF artifact to the workspace `target/deploy/`.
const GATE_SO_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../target/deploy/eudi_gate.so"
);

/// The gate program id, taken from the program's own `declare_id!` so the loaded address can never
/// drift from what the dispatched handler asserts. `eudi_gate::ID` rides Anchor's solana-program
/// line; rebuild it through its raw bytes as the unified `solana_pubkey::Pubkey` the litesvm tx
/// path (and `add_program`) use.
fn gate_program_id() -> Pubkey {
    Pubkey::new_from_array(eudi_gate::ID.to_bytes())
}

/// The Instructions sysvar address as the same `solana_pubkey::Pubkey` (the canonical
/// `solana_instructions_sysvar::id()` rides a different pubkey line; rebuild via its bytes).
fn instructions_sysvar() -> Pubkey {
    Pubkey::new_from_array(solana_instructions_sysvar::id().to_bytes())
}

/// Build a compact KB-JWT signing input (`base64url(header).base64url(payload)`) carrying `nonce`,
/// shaped like what Credo emits (header `alg: ES256` / `typ: kb+jwt`) — identical to the phase-1
/// litesvm tests, so the deployed handler sees exactly the message those host tests pinned.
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

/// The real deployed transaction shape: the secp256r1 verify instruction (index 0, which the gate
/// introspects) followed by `verify_bound_presentation` (index 1). The KB-JWT carries the
/// commitment folded over `bound_pubkey`; the gate ix passes `bound_pubkey` as its `solana_pubkey`
/// argument and names `signer` as the account that must co-sign the transaction.
///
/// The gate ix DATA is built from the program's own `eudi_gate::instruction::VerifyBoundPresentation`
/// via `InstructionData::data()`, so the discriminator and arg order can never drift from the
/// handler the test dispatches into.
fn gate_instructions(
    bound_pubkey: &Pubkey,
    signer: &Pubkey,
    program_id: &Pubkey,
) -> [Instruction; 2] {
    let solana_pubkey = bound_pubkey.to_bytes();
    let commitment = derive_commitment(&solana_pubkey, &ACTION_TAG, &FRESHNESS, EXPIRY);
    let signing_input = kb_jwt_signing_input(&commitment);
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
            AccountMeta::new_readonly(*signer, true),
            AccountMeta::new_readonly(instructions_sysvar(), false),
        ],
    );
    [precompile_ix, gate_ix]
}

#[test]
fn deployed_gate_accepts_a_validly_bound_presentation() {
    let program_id = gate_program_id();
    let agent = Keypair::new();

    let mut svm = svm_with_precompiles();
    svm.add_program_from_file(program_id, GATE_SO_PATH)
        .expect("load target/deploy/eudi_gate.so — run `anchor build` first");
    svm.airdrop(&agent.pubkey(), 1_000_000_000)
        .expect("airdrop to agent");

    // The presentation is bound to the agent AND the agent co-signs — the IFF-positive through the
    // actual dispatched handler (account validation, Borsh arg decode, index-0 sysvar introspection).
    let ixs = gate_instructions(&agent.pubkey(), &agent.pubkey(), &program_id);
    let tx = Transaction::new_signed_with_payer(
        &ixs,
        Some(&agent.pubkey()),
        &[&agent],
        svm.latest_blockhash(),
    );

    svm.send_transaction(tx).map(|_| ()).expect(
        "the dispatched verify_bound_presentation must accept a validly-bound, co-signed presentation",
    );
}

#[test]
fn deployed_gate_rejects_the_wrong_signer_twin_with_signer_mismatch() {
    let program_id = gate_program_id();
    let agent = Keypair::new(); // the presentation is bound to this account ...
    let attacker = Keypair::new(); // ... but the attacker tries to carry it.

    let mut svm = svm_with_precompiles();
    svm.add_program_from_file(program_id, GATE_SO_PATH)
        .expect("load target/deploy/eudi_gate.so — run `anchor build` first");
    svm.airdrop(&attacker.pubkey(), 1_000_000_000)
        .expect("airdrop to attacker");

    // Bound to the agent (commitment + the gate's `solana_pubkey` arg), but the gate's `signer`
    // account and the tx signer are the attacker: condition 1 (precompile) and condition 2
    // (commitment == signed nonce) still hold, so the ONLY thing that fails is condition 3.
    let ixs = gate_instructions(&agent.pubkey(), &attacker.pubkey(), &program_id);
    let tx = Transaction::new_signed_with_payer(
        &ixs,
        Some(&attacker.pubkey()),
        &[&attacker],
        svm.latest_blockhash(),
    );

    let failure = svm
        .send_transaction(tx)
        .map(|_| ())
        .expect_err("a presentation carried by a different signer must be rejected");
    match failure.err {
        TransactionError::InstructionError(GATE_IX_INDEX, InstructionError::Custom(code))
            if code == SIGNER_MISMATCH_CODE => {}
        other => panic!(
            "expected gate rejection InstructionError({GATE_IX_INDEX}, \
             Custom({SIGNER_MISMATCH_CODE})) = GateError::SignerMismatch, got {other:?}"
        ),
    }
}
