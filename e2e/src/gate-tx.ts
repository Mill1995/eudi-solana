import {
  buildAddTrustedIssuerData,
  buildAttestHolderData,
  buildInitGateConfigData,
  buildInitIssuerRegistryData,
  buildSecp256r1InstructionData,
  buildSetExpectedAudData,
  buildVerifyBoundPresentationData,
  holderKeyHash,
  SECP256R1_PROGRAM_ID,
} from "@eudi/adapter-solana";
import { deriveCommitment } from "@eudi/proof-core";
import type { ProofEnvelope } from "@eudi/proof-core";
import {
  PublicKey,
  SystemProgram,
  SYSVAR_INSTRUCTIONS_PUBKEY,
  TransactionInstruction,
} from "@solana/web3.js";

// The condition-7 gate transaction + its trusted-issuer bootstrap, assembled from the
// `@eudi/adapter-solana` instruction-data encoders. The on-chain account layout is the source of
// truth (`programs/eudi-gate/src/lib.rs` + the generated IDL); building it here once — instead of
// inline in each spec — keeps the e2e from drifting out of sync with the gate, which is exactly the
// regression ISSUE-0004 tracked (the gate became 6 accounts when condition 7 + the F3 revocation
// cascade landed). PDA seeds mirror `eudi_gate::{nonce,issuer}` byte-for-byte.

/** Seed prefix for the one-time nonce PDA (`eudi_gate::nonce::NONCE_SEED_PREFIX`). */
const NONCE_SEED = "nonce";
/** Seed prefix for a per-holder binding PDA (`eudi_gate::issuer::HOLDER_BINDING_SEED`). */
const HOLDER_BINDING_SEED = "holder_binding";
/** Seed prefix for a per-issuer attestation PDA (`eudi_gate::issuer::ISSUER_ATTESTATION_SEED`). */
const ISSUER_ATTESTATION_SEED = "issuer_attestation";
/** Seed for the singleton registry PDA (`eudi_gate::issuer::ISSUER_REGISTRY_SEED`). */
const ISSUER_REGISTRY_SEED = "issuer_registry";
/** Seed for the singleton gate-config PDA (`eudi_gate::config::GATE_CONFIG_SEED`). */
const GATE_CONFIG_SEED = "gate_config";

/**
 * The BPF upgradeable loader. The program's ProgramData account (which carries its upgrade
 * authority) is `find_program_address([program_id], loader)` — the canonical address Anchor's
 * `ProgramData` constraint validates in `init_issuer_registry` (security audit F1).
 * `@solana/web3.js` 1.x does not export this id, so it is pinned here.
 */
const BPF_LOADER_UPGRADEABLE_ID = new PublicKey("BPFLoaderUpgradeab1e11111111111111111111111");

function programAddress(seeds: Array<Uint8Array | Buffer>, programId: PublicKey): PublicKey {
  return PublicKey.findProgramAddressSync(seeds, programId)[0];
}

/** The one-time nonce PDA for a 32-byte binding-commitment digest (gate condition 6). */
export function deriveNoncePda(commitmentDigest: Uint8Array, programId: PublicKey): PublicKey {
  return programAddress([Buffer.from(NONCE_SEED), commitmentDigest], programId);
}

/** The per-holder binding PDA for a 32-byte holder-key hash (gate condition 7). */
export function deriveHolderBindingPda(
  holderKeyHashBytes: Uint8Array,
  programId: PublicKey,
): PublicKey {
  return programAddress([Buffer.from(HOLDER_BINDING_SEED), holderKeyHashBytes], programId);
}

/** The per-issuer attestation PDA for a 32-byte issuer id (gate condition 7). */
export function deriveIssuerAttestationPda(issuerId: Uint8Array, programId: PublicKey): PublicKey {
  return programAddress([Buffer.from(ISSUER_ATTESTATION_SEED), issuerId], programId);
}

/** The singleton trusted-issuer registry PDA. */
export function deriveIssuerRegistryPda(programId: PublicKey): PublicKey {
  return programAddress([Buffer.from(ISSUER_REGISTRY_SEED)], programId);
}

/** The singleton gate-config PDA (holds condition 4's expected audience). */
export function deriveGateConfigPda(programId: PublicKey): PublicKey {
  return programAddress([Buffer.from(GATE_CONFIG_SEED)], programId);
}

/** The program's ProgramData account (holds its upgrade authority). */
export function deriveProgramDataPda(programId: PublicKey): PublicKey {
  return programAddress([programId.toBytes()], BPF_LOADER_UPGRADEABLE_ID);
}

/** The secp256r1 precompile instruction (gate ix index 0 — the gate introspects this exact index). */
export function precompileInstruction(envelope: ProofEnvelope): TransactionInstruction {
  return new TransactionInstruction({
    programId: new PublicKey(SECP256R1_PROGRAM_ID),
    keys: [],
    data: Buffer.from(buildSecp256r1InstructionData(envelope)),
  });
}

/** Inputs for the full condition-7 gate transaction. */
export interface GateTxParams {
  /** The deployed `eudi_gate` program id. */
  readonly programId: PublicKey;
  /** The account the presentation is bound to — feeds `solana_pubkey` + the commitment. */
  readonly boundPubkey: PublicKey;
  /** The gate's signer account (== `boundPubkey` on the happy path; differs for the wrong-signer twin). */
  readonly signer: PublicKey;
  /** The P-256 proof carried by the precompile (its compressed key derives the holder-binding PDA). */
  readonly envelope: ProofEnvelope;
  /** Identifies the gated on-chain action (32 bytes). */
  readonly actionTag: Uint8Array;
  /** Per-request freshness folded into the commitment (32 bytes). */
  readonly freshnessRandom: Uint8Array;
  /** Unix-seconds validity bound. */
  readonly expiry: number;
  /** The 32-byte issuer id the holder was attested under (the issuer-attestation PDA seed). */
  readonly issuerId: Uint8Array;
}

/**
 * Build the two-instruction condition-7 gate transaction: `[secp256r1 verify, verify_bound_presentation]`.
 *
 * The commitment digest (the nonce-PDA seed) is re-derived here from the same bound inputs the gate
 * instruction data carries, so the nonce PDA always matches the commitment the gate re-derives and
 * checks against the signed nonce. The 7 accounts mirror `VerifyBoundPresentation` exactly:
 * `[signer (Signer, mut), instructions, gate_config, nonce (mut), holder_binding, issuer_attestation,
 * system_program]`.
 *
 * @returns the precompile instruction (index 0) and the gate instruction (index 1).
 */
export function buildGateInstructions(
  params: GateTxParams,
): [TransactionInstruction, TransactionInstruction] {
  const { programId, boundPubkey, signer, envelope, actionTag, freshnessRandom, expiry, issuerId } =
    params;
  const solanaPubkey = boundPubkey.toBytes();
  const commitment = deriveCommitment({ solanaPubkey, actionTag, freshnessRandom, expiry });
  const commitmentDigest = Buffer.from(commitment, "base64url");

  const noncePda = deriveNoncePda(commitmentDigest, programId);
  const holderBinding = deriveHolderBindingPda(holderKeyHash(envelope.pubkeyCompressed), programId);
  const issuerAttestation = deriveIssuerAttestationPda(issuerId, programId);

  const gateIx = new TransactionInstruction({
    programId,
    keys: [
      { pubkey: signer, isSigner: true, isWritable: true },
      { pubkey: SYSVAR_INSTRUCTIONS_PUBKEY, isSigner: false, isWritable: false },
      { pubkey: deriveGateConfigPda(programId), isSigner: false, isWritable: false },
      { pubkey: noncePda, isSigner: false, isWritable: true },
      { pubkey: holderBinding, isSigner: false, isWritable: false },
      { pubkey: issuerAttestation, isSigner: false, isWritable: false },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
    ],
    data: Buffer.from(
      buildVerifyBoundPresentationData({ solanaPubkey, actionTag, freshnessRandom, expiry }),
    ),
  });
  return [precompileInstruction(envelope), gateIx];
}

/**
 * Build `init_issuer_registry` — the one-time registry bootstrap. The admin MUST be the program's
 * upgrade authority (the deployer), enforced on-chain by the `program` + `program_data` constraints
 * (security audit F1); a non-authority reverts with `UnauthorizedRegistryAdmin`.
 *
 * Accounts: `[admin (Signer, mut), registry (mut), program, program_data, system_program]`.
 */
export function buildInitIssuerRegistryInstruction(
  programId: PublicKey,
  admin: PublicKey,
): TransactionInstruction {
  return new TransactionInstruction({
    programId,
    keys: [
      { pubkey: admin, isSigner: true, isWritable: true },
      { pubkey: deriveIssuerRegistryPda(programId), isSigner: false, isWritable: true },
      { pubkey: programId, isSigner: false, isWritable: false },
      { pubkey: deriveProgramDataPda(programId), isSigner: false, isWritable: false },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
    ],
    data: Buffer.from(buildInitIssuerRegistryData()),
  });
}

/**
 * Build `add_trusted_issuer` — record an off-chain-verified issuer by creating its attestation PDA.
 * Admin-only (the registry's `has_one = admin`).
 *
 * Accounts: `[admin (Signer, mut), registry, attestation (mut), system_program]`.
 */
export function buildAddTrustedIssuerInstruction(
  programId: PublicKey,
  admin: PublicKey,
  issuerId: Uint8Array,
): TransactionInstruction {
  return new TransactionInstruction({
    programId,
    keys: [
      { pubkey: admin, isSigner: true, isWritable: true },
      { pubkey: deriveIssuerRegistryPda(programId), isSigner: false, isWritable: false },
      {
        pubkey: deriveIssuerAttestationPda(issuerId, programId),
        isSigner: false,
        isWritable: true,
      },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
    ],
    data: Buffer.from(buildAddTrustedIssuerData(issuerId)),
  });
}

/**
 * Build `attest_holder` — the Option-A bridge: create the holder-binding PDA that ties a holder key
 * to an already-trusted issuer. Admin-only; the issuer's attestation must already exist.
 *
 * Accounts: `[admin (Signer, mut), registry, issuer_attestation, holder_binding (mut), system_program]`.
 */
export function buildAttestHolderInstruction(
  programId: PublicKey,
  admin: PublicKey,
  holderKeyHashBytes: Uint8Array,
  issuerId: Uint8Array,
): TransactionInstruction {
  return new TransactionInstruction({
    programId,
    keys: [
      { pubkey: admin, isSigner: true, isWritable: true },
      { pubkey: deriveIssuerRegistryPda(programId), isSigner: false, isWritable: false },
      {
        pubkey: deriveIssuerAttestationPda(issuerId, programId),
        isSigner: false,
        isWritable: false,
      },
      {
        pubkey: deriveHolderBindingPda(holderKeyHashBytes, programId),
        isSigner: false,
        isWritable: true,
      },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
    ],
    data: Buffer.from(buildAttestHolderData(holderKeyHashBytes, issuerId)),
  });
}

/**
 * Build `init_gate_config(expected_aud)` — the one-time gate-config bootstrap (condition 4's expected
 * audience). Like the registry, the admin MUST be the program's upgrade authority (security audit F1);
 * a non-authority reverts with `UnauthorizedGateAdmin`.
 *
 * Accounts: `[admin (Signer, mut), gate_config (mut), program, program_data, system_program]`.
 */
export function buildInitGateConfigInstruction(
  programId: PublicKey,
  admin: PublicKey,
  expectedAud: string,
): TransactionInstruction {
  return new TransactionInstruction({
    programId,
    keys: [
      { pubkey: admin, isSigner: true, isWritable: true },
      { pubkey: deriveGateConfigPda(programId), isSigner: false, isWritable: true },
      { pubkey: programId, isSigner: false, isWritable: false },
      { pubkey: deriveProgramDataPda(programId), isSigner: false, isWritable: false },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
    ],
    data: Buffer.from(buildInitGateConfigData(expectedAud)),
  });
}

/**
 * Build `set_expected_aud(expected_aud)` — retarget condition 4 at a deployment-chosen verifier
 * `client_id`. Admin-only (the config's `has_one = admin`).
 *
 * Accounts: `[admin (Signer, mut), gate_config (mut)]`.
 */
export function buildSetExpectedAudInstruction(
  programId: PublicKey,
  admin: PublicKey,
  expectedAud: string,
): TransactionInstruction {
  return new TransactionInstruction({
    programId,
    keys: [
      { pubkey: admin, isSigner: true, isWritable: true },
      { pubkey: deriveGateConfigPda(programId), isSigner: false, isWritable: true },
    ],
    data: Buffer.from(buildSetExpectedAudData(expectedAud)),
  });
}
