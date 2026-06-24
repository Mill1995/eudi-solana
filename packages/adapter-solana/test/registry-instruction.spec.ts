import { describe, expect, it } from "vitest";

import {
  buildAddTrustedIssuerData,
  buildAttestHolderData,
  buildInitIssuerRegistryData,
} from "../src/index";

/**
 * Known-answer coverage for the trusted-issuer registry instruction encoders (P2-T06/T07). An
 * off-chain orchestrator submits these as the bootstrap transactions that establish gate condition
 * 7 (`init_issuer_registry` → `add_trusted_issuer` → `attest_holder`), so each layout must match what
 * Anchor deserializes: an 8-byte discriminator then the Borsh-encoded args (a `pubkey`/`[u8; 32]` is
 * 32 raw bytes either way). The discriminators are pinned independently as
 * `sha256("global:<name>")[0..8]` (verified against the anchor-generated `target/idl/eudi_gate.json`,
 * which is a build artifact and not committed, so it cannot be read here).
 */
const ISSUER = new Uint8Array(32).fill(0x44);
const HOLDER_KEY_HASH = new Uint8Array(32).fill(0x55);

/** sha256("global:init_issuer_registry")[0..8]. */
const INIT_DISCRIMINATOR = new Uint8Array([1, 203, 209, 33, 8, 5, 72, 76]);
/** sha256("global:add_trusted_issuer")[0..8]. */
const ADD_DISCRIMINATOR = new Uint8Array([172, 111, 139, 169, 229, 89, 73, 214]);
/** sha256("global:attest_holder")[0..8]. */
const ATTEST_DISCRIMINATOR = new Uint8Array([65, 7, 27, 226, 186, 245, 225, 218]);

describe("registry instruction encoders (P2-T06/T07 condition-7 bootstrap)", () => {
  it("buildInitIssuerRegistryData is the bare 8-byte discriminator (no args)", () => {
    const data = buildInitIssuerRegistryData();
    expect(data).toHaveLength(8);
    expect(data).toEqual(INIT_DISCRIMINATOR);
  });

  it("buildAddTrustedIssuerData lays out discriminator ‖ issuer(32)", () => {
    const data = buildAddTrustedIssuerData(ISSUER);
    expect(data).toHaveLength(40);
    expect(data.subarray(0, 8)).toEqual(ADD_DISCRIMINATOR);
    expect(data.subarray(8, 40)).toEqual(ISSUER);
  });

  it("buildAttestHolderData lays out discriminator ‖ holder_key_hash(32) ‖ issuer(32)", () => {
    const data = buildAttestHolderData(HOLDER_KEY_HASH, ISSUER);
    expect(data).toHaveLength(72);
    expect(data.subarray(0, 8)).toEqual(ATTEST_DISCRIMINATOR);
    expect(data.subarray(8, 40)).toEqual(HOLDER_KEY_HASH);
    expect(data.subarray(40, 72)).toEqual(ISSUER);
  });

  it("rejects an issuer / holder_key_hash that is not exactly 32 bytes", () => {
    expect(() => buildAddTrustedIssuerData(new Uint8Array(31))).toThrow(/issuer must be 32 bytes/u);
    expect(() => buildAttestHolderData(new Uint8Array(33), ISSUER)).toThrow(
      /holderKeyHash must be 32 bytes/u,
    );
    expect(() => buildAttestHolderData(HOLDER_KEY_HASH, new Uint8Array(0))).toThrow(
      /issuer must be 32 bytes/u,
    );
  });
});
