//! Phase 2 · P2-T07 — the off-chain-verified issuer attestation, bridged on-chain and asserted by
//! the gate (condition 7, Option A).
//!
//! The verifier checks the issuer signature + revocation OFF-chain, then the admin records "this
//! holder key is rooted in a trusted issuer" as a `HolderBinding` PDA keyed by SHA-256(holder
//! pubkey) — creatable only for an issuer that has a P2-T06 `IssuerAttestation`. The deployed
//! `verify_bound_presentation` extracts the precompile-verified holder key, derives that PDA, and
//! requires it to exist; an un-attested holder is the P2-T16 must-fail (`UntrustedIssuer`).
//!
//! Derivation (the PDA scheme + the holder-key hashing) is pure host (default `cargo test
//! --workspace`); the admin-gated attestation and the gate's condition-7 acceptance run the deployed
//! program, so they sit behind `bpf-program` (run after `anchor build` with `cargo test -p
//! gate-tests --features bpf-program`).

#[cfg(feature = "bpf-program")]
mod common;

use anchor_lang::prelude::Pubkey;
use eudi_gate::issuer::{derive_holder_binding_pda, holder_key_hash, HOLDER_BINDING_SEED};

/// A fixed compressed-point-shaped pubkey (`0x02` prefix + 32 bytes) and its SHA-256, computed
/// independently (python3 hashlib) — pins the exact holder-key hashing the gate + orchestrator share.
const KAT_PUBKEY: [u8; 33] = [
    0x02, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
    0x11,
];
const KAT_HASH: [u8; 32] = [
    0xe1, 0x57, 0x77, 0x00, 0xe1, 0x27, 0xf1, 0xce, 0x6e, 0x20, 0xa4, 0xef, 0xc2, 0xd9, 0x6a, 0x98,
    0x69, 0x79, 0xc7, 0x55, 0xd9, 0xab, 0x55, 0x9a, 0xf6, 0xb1, 0x75, 0x5e, 0xb3, 0xf3, 0x22, 0x0e,
];

#[test]
fn holder_key_hash_is_sha256_of_the_compressed_pubkey() {
    // The 33-byte key exceeds the 32-byte PDA-seed limit, so it is SHA-256'd. Pinning the digest
    // locks the hashing the on-chain gate and the off-chain orchestrator must share byte-for-byte.
    assert_eq!(holder_key_hash(&KAT_PUBKEY), KAT_HASH);
}

#[test]
fn holder_binding_pda_matches_the_documented_seed_scheme_and_program_id() {
    let hash = holder_key_hash(&KAT_PUBKEY);
    let expected = Pubkey::find_program_address(&[HOLDER_BINDING_SEED, &hash], &eudi_gate::ID);
    assert_eq!(derive_holder_binding_pda(&hash), expected);
}

#[test]
fn holder_binding_pda_is_deterministic() {
    let hash = holder_key_hash(&KAT_PUBKEY);
    assert_eq!(
        derive_holder_binding_pda(&hash),
        derive_holder_binding_pda(&hash)
    );
}

#[test]
fn distinct_holders_derive_distinct_binding_pdas() {
    let a = holder_key_hash(&KAT_PUBKEY);
    let mut other = KAT_PUBKEY;
    other[1] = 0x22;
    let b = holder_key_hash(&other);
    assert_ne!(a, b, "guard: distinct pubkeys hash differently");
    assert_ne!(
        derive_holder_binding_pda(&a).0,
        derive_holder_binding_pda(&b).0
    );
}

// The admin-gated attestation + the gate's condition-7 acceptance run the deployed program.
#[cfg(feature = "bpf-program")]
mod bpf {
    use crate::common::{
        add_issuer_ix, attest_holder_ix, gate_instructions, gate_loaded_svm,
        gate_loaded_svm_with_trusted_holder, gate_program_id, holder_binding_pda, init_registry_ix,
        send_signed, set_program_upgrade_authority, test_holder_key_hash, TEST_ISSUER,
    };
    use anchor_lang::error::ErrorCode;
    use anchor_lang::AccountDeserialize as _;
    use eudi_gate::issuer::HolderBinding;
    use solana_instruction_error::InstructionError;
    use solana_keypair::Keypair;
    use solana_signer::Signer as _;
    use solana_transaction::Transaction;
    use solana_transaction_error::TransactionError;

    #[test]
    fn admin_attests_a_holder_rooted_in_a_registered_issuer() {
        let program_id = gate_program_id();
        let admin = Keypair::new();
        let holder_hash = test_holder_key_hash();
        let mut svm = gate_loaded_svm();
        svm.airdrop(&admin.pubkey(), 1_000_000_000)
            .expect("airdrop to admin");
        // The admin must be the program's upgrade authority to initialize the registry (F1).
        set_program_upgrade_authority(&mut svm, &admin.pubkey());

        send_signed(&mut svm, &[init_registry_ix(&admin.pubkey())], &[&admin])
            .expect("init registry");
        send_signed(
            &mut svm,
            &[add_issuer_ix(&admin.pubkey(), &TEST_ISSUER)],
            &[&admin],
        )
        .expect("register the issuer first");
        send_signed(
            &mut svm,
            &[attest_holder_ix(
                &admin.pubkey(),
                &holder_hash,
                &TEST_ISSUER,
            )],
            &[&admin],
        )
        .expect("attest the holder under the registered issuer");

        let binding = holder_binding_pda(&holder_hash);
        let account = svm
            .get_account(&binding)
            .expect("the holder binding must exist after attestation");
        assert_eq!(account.owner, program_id, "binding is program-owned");
        let stored = HolderBinding::try_deserialize(&mut account.data.as_slice())
            .expect("binding deserializes");
        assert_eq!(
            stored.holder_key_hash, holder_hash,
            "records the holder key"
        );
        assert_eq!(stored.issuer.to_bytes(), TEST_ISSUER, "records the issuer");
    }

    #[test]
    fn attesting_a_holder_for_an_unregistered_issuer_is_rejected() {
        let admin = Keypair::new();
        let mut svm = gate_loaded_svm();
        svm.airdrop(&admin.pubkey(), 1_000_000_000)
            .expect("airdrop to admin");
        // The admin must be the program's upgrade authority to initialize the registry (F1).
        set_program_upgrade_authority(&mut svm, &admin.pubkey());

        // Registry exists, but TEST_ISSUER is NOT added — its IssuerAttestation account is absent,
        // so AttestHolder cannot load it and reverts with Anchor's AccountNotInitialized at ix 0.
        send_signed(&mut svm, &[init_registry_ix(&admin.pubkey())], &[&admin])
            .expect("init registry");
        let err = send_signed(
            &mut svm,
            &[attest_holder_ix(
                &admin.pubkey(),
                &test_holder_key_hash(),
                &TEST_ISSUER,
            )],
            &[&admin],
        )
        .expect_err("a holder cannot be attested under an unregistered issuer");
        let expected = ErrorCode::AccountNotInitialized as u32;
        match err {
            TransactionError::InstructionError(0, InstructionError::Custom(code))
                if code == expected => {}
            other => panic!(
                "expected AccountNotInitialized (InstructionError(0, Custom({expected}))), got {other:?}"
            ),
        }
    }

    #[test]
    fn the_gate_accepts_a_presentation_from_an_attested_holder() {
        // The shared test holder is registered + attested by the setup helper; the deployed gate
        // therefore passes condition 7 for it (the IFF-positive for the issuer-trust check).
        let program_id = gate_program_id();
        let agent = Keypair::new();
        let mut svm = gate_loaded_svm_with_trusted_holder();
        svm.airdrop(&agent.pubkey(), 1_000_000_000)
            .expect("airdrop to agent");

        let ixs = gate_instructions(&agent.pubkey(), &agent.pubkey(), &program_id);
        let tx = Transaction::new_signed_with_payer(
            &ixs,
            Some(&agent.pubkey()),
            &[&agent],
            svm.latest_blockhash(),
        );
        svm.send_transaction(tx).map(|_| ()).expect(
            "a presentation from an attested holder must satisfy condition 7 and be accepted",
        );
    }
}
