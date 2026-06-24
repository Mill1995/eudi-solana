//! Phase 2 · P2-T06 — the trusted-issuer registry: add / look up / remove under admin authority.
//!
//! Issuer trust (gate condition 7) is bridged on-chain under Option A: an admin, having verified an
//! issuer's signature + revocation OFF-chain, records that trust on-chain as a per-issuer
//! attestation PDA. This task fixes the registry's address scheme and the admin-gated CRUD; the gate
//! that ASSERTS the attestation exists is P2-T07, and the unknown-issuer must-fail is P2-T16.
//!
//!   - registry singleton PDA: `find_program_address([b"issuer_registry"], eudi_gate::ID)` — stores
//!     the admin authority.
//!   - per-issuer attestation PDA: `find_program_address([b"issuer_attestation", issuer], ID)` — its
//!     existence (program-owned) means the issuer is trusted.
//!
//! Derivation is pure host (default `cargo test --workspace`); the admin-gated CRUD that actually
//! stores + looks up + removes a trusted issuer runs the deployed program, so it sits behind the
//! `bpf-program` feature (run after `anchor build` with `cargo test -p gate-tests --features
//! bpf-program`).
//!
//! The `bpf-program` module also covers the registry-init authority guard (security audit F1,
//! ISSUE-0005): `init_issuer_registry` binds the admin to the program's upgrade authority, so a
//! fresh deploy's init cannot be front-run into seizing the permanent registry admin.

#[cfg(feature = "bpf-program")]
mod common;

use anchor_lang::prelude::Pubkey;
use eudi_gate::issuer::{
    derive_attestation_pda, derive_registry_pda, ISSUER_ATTESTATION_SEED, ISSUER_REGISTRY_SEED,
};

const ISSUER_A: [u8; 32] = [0xA1u8; 32];
const ISSUER_B: [u8; 32] = [0xB2u8; 32];

#[test]
fn registry_pda_matches_the_documented_seed_scheme_and_program_id() {
    // The documented scheme verbatim: `[b"issuer_registry"]` over the eudi_gate program id — a
    // singleton, so it takes no per-issuer seed. Asserting equality proves the helper uses exactly
    // that seed and is bound to THIS program.
    let expected = Pubkey::find_program_address(&[ISSUER_REGISTRY_SEED], &eudi_gate::ID);
    assert_eq!(derive_registry_pda(), expected);
}

#[test]
fn attestation_pda_matches_the_documented_seed_scheme_and_program_id() {
    let issuer = Pubkey::new_from_array(ISSUER_A);
    let expected =
        Pubkey::find_program_address(&[ISSUER_ATTESTATION_SEED, issuer.as_ref()], &eudi_gate::ID);
    assert_eq!(derive_attestation_pda(&issuer), expected);
}

#[test]
fn attestation_pda_is_deterministic() {
    let issuer = Pubkey::new_from_array(ISSUER_A);
    assert_eq!(
        derive_attestation_pda(&issuer),
        derive_attestation_pda(&issuer)
    );
}

#[test]
fn distinct_issuers_derive_distinct_attestation_pdas() {
    // Each trusted issuer gets its own attestation account, so adding/removing one never touches
    // another and a lookup is an O(1) address derivation.
    let a = Pubkey::new_from_array(ISSUER_A);
    let b = Pubkey::new_from_array(ISSUER_B);
    assert_ne!(derive_attestation_pda(&a).0, derive_attestation_pda(&b).0);
}

#[test]
fn registry_and_attestation_pdas_are_disjoint() {
    // The admin-config singleton and any per-issuer attestation live in different seed namespaces,
    // so the registry account can never collide with a trusted-issuer marker.
    let issuer = Pubkey::new_from_array(ISSUER_A);
    assert_ne!(derive_registry_pda().0, derive_attestation_pda(&issuer).0);
}

// The admin-gated CRUD acceptance: it runs the deployed program, so it loads `eudi_gate.so` and is
// gated behind `bpf-program` (run after `anchor build`).
#[cfg(feature = "bpf-program")]
mod crud {
    use crate::common::{
        add_issuer_ix, attestation_pda, gate_loaded_svm, gate_program_id, init_registry_ix,
        registry_pda, remove_issuer_ix, send_signed, set_program_upgrade_authority,
        UNAUTHORIZED_ADMIN_CODE,
    };
    use anchor_lang::AccountDeserialize as _;
    use eudi_gate::issuer::{IssuerAttestation, IssuerRegistry};
    use solana_instruction_error::InstructionError;
    use solana_keypair::Keypair;
    use solana_signer::Signer as _;
    use solana_transaction_error::TransactionError;

    use super::ISSUER_A;

    #[test]
    fn admin_adds_looks_up_and_removes_a_trusted_issuer() {
        let program_id = gate_program_id();
        let admin = Keypair::new();
        let mut svm = gate_loaded_svm();
        svm.airdrop(&admin.pubkey(), 1_000_000_000)
            .expect("airdrop to admin");
        // The admin must be the program's upgrade authority to initialize the registry (F1).
        set_program_upgrade_authority(&mut svm, &admin.pubkey());

        send_signed(&mut svm, &[init_registry_ix(&admin.pubkey())], &[&admin])
            .expect("admin initializes the issuer registry");

        let attestation = attestation_pda(&ISSUER_A);
        assert!(
            svm.get_account(&attestation).is_none(),
            "the attestation must not exist before the issuer is added"
        );

        send_signed(
            &mut svm,
            &[add_issuer_ix(&admin.pubkey(), &ISSUER_A)],
            &[&admin],
        )
        .expect("admin adds a trusted issuer");

        // Look up: the attestation PDA now exists, is program-owned, and stores the issuer key.
        let account = svm
            .get_account(&attestation)
            .expect("the attestation must exist after the issuer is added");
        assert_eq!(account.owner, program_id, "attestation is program-owned");
        let stored = IssuerAttestation::try_deserialize(&mut account.data.as_slice())
            .expect("attestation account deserializes");
        assert_eq!(stored.issuer.to_bytes(), ISSUER_A, "stores the issuer key");

        send_signed(
            &mut svm,
            &[remove_issuer_ix(&admin.pubkey(), &ISSUER_A)],
            &[&admin],
        )
        .expect("admin removes the trusted issuer");
        assert!(
            svm.get_account(&attestation).is_none(),
            "the attestation is closed after the issuer is removed"
        );
    }

    #[test]
    fn non_admin_cannot_add_a_trusted_issuer() {
        let admin = Keypair::new();
        let attacker = Keypair::new();
        let mut svm = gate_loaded_svm();
        // Fund BOTH: the attacker must be a valid rent-payer so `add_trusted_issuer` reaches the
        // registry's `has_one = admin` check — isolating the rejection to AUTHORITY, not an
        // incidental funding failure. (Anchor 1.0.2 runs the attestation `init` before the non-init
        // `has_one`, so the init is attempted with a funded payer, then rolled back when has_one
        // rejects; an unfunded attacker would instead fail at init with insufficient funds.)
        for who in [&admin, &attacker] {
            svm.airdrop(&who.pubkey(), 1_000_000_000).expect("airdrop");
        }
        // The admin must be the program's upgrade authority to initialize the registry (F1).
        set_program_upgrade_authority(&mut svm, &admin.pubkey());

        send_signed(&mut svm, &[init_registry_ix(&admin.pubkey())], &[&admin])
            .expect("admin initializes the registry");

        // The attacker passes itself as the `admin` account and signs, but it is not the registry
        // admin; `has_one = admin` reverts the whole instruction with the SPECIFIC
        // UnauthorizedRegistryAdmin (Custom 6009) at ix 0.
        let err = send_signed(
            &mut svm,
            &[add_issuer_ix(&attacker.pubkey(), &ISSUER_A)],
            &[&attacker],
        )
        .expect_err("a non-admin must not add a trusted issuer");
        match err {
            TransactionError::InstructionError(0, InstructionError::Custom(code))
                if code == UNAUTHORIZED_ADMIN_CODE => {}
            other => panic!(
                "expected UnauthorizedRegistryAdmin (InstructionError(0, Custom({UNAUTHORIZED_ADMIN_CODE}))), got {other:?}"
            ),
        }
    }

    #[test]
    fn upgrade_authority_initializes_the_registry_as_admin() {
        // F1 (ISSUE-0005), positive case: the program's upgrade authority (the deployer) CAN
        // initialize the registry and is recorded as its admin — so the front-run guard does not
        // lock out the legitimate operator.
        let deployer = Keypair::new();
        let mut svm = gate_loaded_svm();
        svm.airdrop(&deployer.pubkey(), 1_000_000_000)
            .expect("airdrop to deployer");
        set_program_upgrade_authority(&mut svm, &deployer.pubkey());

        send_signed(
            &mut svm,
            &[init_registry_ix(&deployer.pubkey())],
            &[&deployer],
        )
        .expect("the upgrade authority initializes the registry");

        let account = svm
            .get_account(&registry_pda())
            .expect("the registry exists after the upgrade authority initializes it");
        assert_eq!(
            account.owner,
            gate_program_id(),
            "registry is program-owned"
        );
        let registry = IssuerRegistry::try_deserialize(&mut account.data.as_slice())
            .expect("registry account deserializes");
        assert_eq!(
            registry.admin.to_bytes(),
            deployer.pubkey().to_bytes(),
            "the upgrade authority is recorded as the registry admin"
        );
    }

    #[test]
    fn non_upgrade_authority_cannot_initialize_the_registry() {
        // F1 (ISSUE-0005), the guard: init_issuer_registry binds the admin to the program's upgrade
        // authority, so a fresh deploy's init cannot be front-run into seizing the permanent
        // registry admin (the condition-7 trust anchor; there is no `set_admin`). The legit deployer
        // is the upgrade authority; an attacker that is not it must be rejected with the SPECIFIC
        // UnauthorizedRegistryAdmin (Custom 6009), never "any failure".
        let deployer = Keypair::new();
        let attacker = Keypair::new();
        let mut svm = gate_loaded_svm();
        // Fund BOTH: the attacker must be a valid rent-payer so the init reaches the
        // upgrade-authority constraint, isolating the rejection to AUTHORITY (Anchor runs the
        // registry `init` with the funded attacker as payer, then rolls it back when the constraint
        // rejects).
        for who in [&deployer, &attacker] {
            svm.airdrop(&who.pubkey(), 1_000_000_000).expect("airdrop");
        }
        // The program's upgrade authority is the legit deployer, NOT the attacker.
        set_program_upgrade_authority(&mut svm, &deployer.pubkey());

        // The attacker funds + signs its own init, passing itself as `admin`; the constraint
        // `program_data.upgrade_authority == Some(admin)` fails because it is not the deployer.
        let err = send_signed(
            &mut svm,
            &[init_registry_ix(&attacker.pubkey())],
            &[&attacker],
        )
        .expect_err("a non-upgrade-authority must not initialize the registry");
        match err {
            TransactionError::InstructionError(0, InstructionError::Custom(code))
                if code == UNAUTHORIZED_ADMIN_CODE => {}
            other => panic!(
                "expected UnauthorizedRegistryAdmin (InstructionError(0, Custom({UNAUTHORIZED_ADMIN_CODE}))), got {other:?}"
            ),
        }
        // The front-run failed: the singleton registry was not created, so the legit deployer can
        // still claim it.
        assert!(
            svm.get_account(&registry_pda()).is_none(),
            "the registry must not exist after a rejected non-authority init"
        );
    }
}
