import { holderKeyHash } from "@eudi/adapter-solana";
import type { ProofEnvelope } from "@eudi/proof-core";
import { PublicKey, SystemProgram, SYSVAR_INSTRUCTIONS_PUBKEY } from "@solana/web3.js";
import { describe, expect, it } from "vitest";

import {
  buildAddTrustedIssuerInstruction,
  buildAttestHolderInstruction,
  buildGateInstructions,
  buildInitGateConfigInstruction,
  buildInitIssuerRegistryInstruction,
  buildSetExpectedAudInstruction,
  deriveGateConfigPda,
  deriveHolderBindingPda,
  deriveIssuerAttestationPda,
  deriveIssuerRegistryPda,
  deriveNoncePda,
  deriveProgramDataPda,
} from "../src/gate-tx";

// Validator-free unit coverage for the condition-7 gate-tx builders. The on-chain account layout
// (programs/eudi-gate/src/lib.rs / the IDL) is the source of truth; these assertions pin the 6-account
// gate layout (the ISSUE-0004 regression: it must include holder_binding + issuer_attestation) and the
// registry-bootstrap account shapes so a future drift fails here, not only in the user-run live e2e.

/** The deployed `eudi_gate` program id (declare_id! in lib.rs); the KAT PDAs below are bound to it. */
const PROGRAM_ID = new PublicKey("2JSsvSRzKJG2t6aW5rjd2fjYZfkiCRtrYKiYsi98CsKS");
const ADMIN = new PublicKey(new Uint8Array(32).fill(7));
const SIGNER = new PublicKey(new Uint8Array(32).fill(9));
const ISSUER_ID = new Uint8Array(32).fill(0x44);
const HOLDER_KEY_HASH = new Uint8Array(32).fill(0x55);

const ENVELOPE: ProofEnvelope = {
  rawMessage: new Uint8Array([0x68, 0x69]),
  digest: new Uint8Array(32).fill(0xab),
  pubkeyCompressed: new Uint8Array(33).fill(0x02),
  pubkeyUncompressed: new Uint8Array(64).fill(0x04),
  signature: new Uint8Array(64).fill(0x07),
  expiry: 1_900_000_000,
};

/** sha256("global:verify_bound_presentation")[0..8]. */
const VERIFY_DISCRIMINATOR = new Uint8Array([30, 251, 191, 189, 235, 199, 187, 68]);

describe("PDA derivations mirror eudi_gate seeds (known-answer)", () => {
  it("derives the registry, program_data, and attestation PDAs deterministically", () => {
    // KATs computed independently of these builders; binding seed prefixes + program id to fixed
    // addresses guards against a seed-string or ordering typo.
    expect(deriveIssuerRegistryPda(PROGRAM_ID).toBase58()).toBe(
      "CA4bmZTBxFc9odZZ5fUD6yG38KPisi1dYC3ppkdgxgCx",
    );
    expect(deriveProgramDataPda(PROGRAM_ID).toBase58()).toBe(
      "ARe8motr6NZAsVpKUwDou9zcB5k9WUj3xaoUiTQ54VgE",
    );
    expect(deriveIssuerAttestationPda(ISSUER_ID, PROGRAM_ID).toBase58()).toBe(
      "CEXxaFjuLQCp73vxr6gA1K8G2xEzFTVFvSeBwiHzaRB9",
    );
  });

  it("derives distinct holder-binding / nonce PDAs per seed and is stable", () => {
    const binding = deriveHolderBindingPda(HOLDER_KEY_HASH, PROGRAM_ID);
    expect(binding.equals(deriveHolderBindingPda(HOLDER_KEY_HASH, PROGRAM_ID))).toBe(true);
    expect(binding.equals(deriveHolderBindingPda(new Uint8Array(32).fill(0x56), PROGRAM_ID))).toBe(
      false,
    );
    const nonce = deriveNoncePda(new Uint8Array(32).fill(1), PROGRAM_ID);
    expect(nonce.equals(deriveNoncePda(new Uint8Array(32).fill(2), PROGRAM_ID))).toBe(false);
  });

  it("derives the gate-config PDA deterministically and distinctly from the registry", () => {
    const config = deriveGateConfigPda(PROGRAM_ID);
    expect(config.equals(deriveGateConfigPda(PROGRAM_ID))).toBe(true);
    expect(config.equals(deriveIssuerRegistryPda(PROGRAM_ID))).toBe(false);
  });
});

describe("buildGateInstructions assembles the 7-account condition-7 gate tx (ISSUE-0004)", () => {
  const [precompileIx, gateIx] = buildGateInstructions({
    programId: PROGRAM_ID,
    boundPubkey: SIGNER,
    signer: SIGNER,
    envelope: ENVELOPE,
    actionTag: new Uint8Array(32).fill(0xa1),
    freshnessRandom: new Uint8Array(32).fill(0xf0),
    expiry: 1_900_000_000,
    issuerId: ISSUER_ID,
  });

  it("places the secp256r1 precompile at index 0 with no accounts", () => {
    expect(precompileIx.programId.toBase58()).toBe("Secp256r1SigVerify1111111111111111111111111");
    expect(precompileIx.keys).toHaveLength(0);
  });

  it("passes exactly [signer, instructions, gate_config, nonce, holder_binding, issuer_attestation, system_program]", () => {
    const keys = gateIx.keys;
    expect(keys).toHaveLength(7);

    expect(keys[0]).toMatchObject({ isSigner: true, isWritable: true });
    expect(keys[0]?.pubkey.equals(SIGNER)).toBe(true);

    expect(keys[1]).toMatchObject({ isSigner: false, isWritable: false });
    expect(keys[1]?.pubkey.equals(SYSVAR_INSTRUCTIONS_PUBKEY)).toBe(true);

    // gate_config (ro): the singleton config PDA the gate reads condition 4's expected audience from.
    expect(keys[2]).toMatchObject({ isSigner: false, isWritable: false });
    expect(keys[2]?.pubkey.equals(deriveGateConfigPda(PROGRAM_ID))).toBe(true);

    // nonce (mut): seeded by the commitment digest the gate re-derives from the args it carries.
    expect(keys[3]).toMatchObject({ isSigner: false, isWritable: true });

    // holder_binding (ro): seeded by SHA-256(precompile-verified compressed key).
    expect(keys[4]).toMatchObject({ isSigner: false, isWritable: false });
    expect(
      keys[4]?.pubkey.equals(
        deriveHolderBindingPda(holderKeyHash(ENVELOPE.pubkeyCompressed), PROGRAM_ID),
      ),
    ).toBe(true);

    // issuer_attestation (ro): seeded by the issuer id the holder was attested under.
    expect(keys[5]).toMatchObject({ isSigner: false, isWritable: false });
    expect(keys[5]?.pubkey.equals(deriveIssuerAttestationPda(ISSUER_ID, PROGRAM_ID))).toBe(true);

    expect(keys[6]).toMatchObject({ isSigner: false, isWritable: false });
    expect(keys[6]?.pubkey.equals(SystemProgram.programId)).toBe(true);
  });

  it("carries the verify_bound_presentation data (discriminator + 112-byte args)", () => {
    expect(gateIx.data).toHaveLength(112);
    expect(Uint8Array.from(gateIx.data.subarray(0, 8))).toEqual(VERIFY_DISCRIMINATOR);
  });
});

describe("registry bootstrap instruction account shapes", () => {
  it("init_issuer_registry → [admin(s,w), registry(w), program, program_data, system_program]", () => {
    const ix = buildInitIssuerRegistryInstruction(PROGRAM_ID, ADMIN);
    expect(ix.keys).toHaveLength(5);
    expect(ix.keys[0]).toMatchObject({ isSigner: true, isWritable: true });
    expect(ix.keys[0]?.pubkey.equals(ADMIN)).toBe(true);
    expect(ix.keys[1]).toMatchObject({ isSigner: false, isWritable: true });
    expect(ix.keys[1]?.pubkey.equals(deriveIssuerRegistryPda(PROGRAM_ID))).toBe(true);
    expect(ix.keys[2]?.pubkey.equals(PROGRAM_ID)).toBe(true);
    expect(ix.keys[3]?.pubkey.equals(deriveProgramDataPda(PROGRAM_ID))).toBe(true);
    expect(ix.keys[4]?.pubkey.equals(SystemProgram.programId)).toBe(true);
    expect(ix.data).toHaveLength(8);
  });

  it("add_trusted_issuer → [admin(s,w), registry(ro), attestation(w), system_program]", () => {
    const ix = buildAddTrustedIssuerInstruction(PROGRAM_ID, ADMIN, ISSUER_ID);
    expect(ix.keys).toHaveLength(4);
    expect(ix.keys[0]).toMatchObject({ isSigner: true, isWritable: true });
    expect(ix.keys[1]).toMatchObject({ isSigner: false, isWritable: false });
    expect(ix.keys[2]).toMatchObject({ isSigner: false, isWritable: true });
    expect(ix.keys[2]?.pubkey.equals(deriveIssuerAttestationPda(ISSUER_ID, PROGRAM_ID))).toBe(true);
    expect(ix.data).toHaveLength(40);
  });

  it("attest_holder → [admin(s,w), registry(ro), issuer_attestation(ro), holder_binding(w), system_program]", () => {
    const ix = buildAttestHolderInstruction(PROGRAM_ID, ADMIN, HOLDER_KEY_HASH, ISSUER_ID);
    expect(ix.keys).toHaveLength(5);
    expect(ix.keys[0]).toMatchObject({ isSigner: true, isWritable: true });
    expect(ix.keys[1]).toMatchObject({ isSigner: false, isWritable: false });
    expect(ix.keys[2]).toMatchObject({ isSigner: false, isWritable: false });
    expect(ix.keys[2]?.pubkey.equals(deriveIssuerAttestationPda(ISSUER_ID, PROGRAM_ID))).toBe(true);
    expect(ix.keys[3]).toMatchObject({ isSigner: false, isWritable: true });
    expect(ix.keys[3]?.pubkey.equals(deriveHolderBindingPda(HOLDER_KEY_HASH, PROGRAM_ID))).toBe(
      true,
    );
    expect(ix.data).toHaveLength(72);
  });
});

describe("gate-config instruction account shapes (condition 4 configurable audience)", () => {
  const EXPECTED_AUD = "x509_hash:LTHlBmrN6Wc9oE3TxFZp47fET6iFBQIiwMJiu3BLcqw";

  it("init_gate_config → [admin(s,w), gate_config(w), program, program_data, system_program]", () => {
    const ix = buildInitGateConfigInstruction(PROGRAM_ID, ADMIN, EXPECTED_AUD);
    expect(ix.keys).toHaveLength(5);
    expect(ix.keys[0]).toMatchObject({ isSigner: true, isWritable: true });
    expect(ix.keys[0]?.pubkey.equals(ADMIN)).toBe(true);
    expect(ix.keys[1]).toMatchObject({ isSigner: false, isWritable: true });
    expect(ix.keys[1]?.pubkey.equals(deriveGateConfigPda(PROGRAM_ID))).toBe(true);
    expect(ix.keys[2]?.pubkey.equals(PROGRAM_ID)).toBe(true);
    expect(ix.keys[3]?.pubkey.equals(deriveProgramDataPda(PROGRAM_ID))).toBe(true);
    expect(ix.keys[4]?.pubkey.equals(SystemProgram.programId)).toBe(true);
    // 8 discriminator + 4-byte Borsh length + the UTF-8 aud bytes.
    expect(ix.data).toHaveLength(8 + 4 + EXPECTED_AUD.length);
  });

  it("set_expected_aud → [admin(s,w), gate_config(w)]", () => {
    const ix = buildSetExpectedAudInstruction(PROGRAM_ID, ADMIN, EXPECTED_AUD);
    expect(ix.keys).toHaveLength(2);
    expect(ix.keys[0]).toMatchObject({ isSigner: true, isWritable: true });
    expect(ix.keys[0]?.pubkey.equals(ADMIN)).toBe(true);
    expect(ix.keys[1]).toMatchObject({ isSigner: false, isWritable: true });
    expect(ix.keys[1]?.pubkey.equals(deriveGateConfigPda(PROGRAM_ID))).toBe(true);
    expect(ix.data).toHaveLength(8 + 4 + EXPECTED_AUD.length);
  });
});
