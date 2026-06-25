import { describe, expect, it } from "vitest";

import {
  buildInitGateConfigData,
  buildSetExpectedAudData,
  buildVerifyBoundPresentationData,
} from "../src/index";

/**
 * Known-answer coverage for the gate instruction encoder. The e2e (P1-T08) submits this data as
 * the second instruction of the gate transaction, so its layout must match what Anchor's
 * `verify_bound_presentation` deserializes: an 8-byte discriminator then Borsh args (three fixed
 * 32-byte arrays, then a little-endian u64 expiry).
 */
const SOLANA_PUBKEY = new Uint8Array(32).fill(0x11);
const ACTION_TAG = new Uint8Array(32).fill(0x22);
const FRESHNESS = new Uint8Array(32).fill(0x33);
const EXPIRY = 1_900_000_000;

/** sha256("global:verify_bound_presentation")[0..8], computed independently of the encoder. */
const DISCRIMINATOR = new Uint8Array([30, 251, 191, 189, 235, 199, 187, 68]);

describe("buildVerifyBoundPresentationData (P1-T08 gate instruction encoder)", () => {
  it("lays out discriminator ‖ solana_pubkey ‖ action_tag ‖ freshness ‖ expiry(LE u64)", () => {
    const data = buildVerifyBoundPresentationData({
      solanaPubkey: SOLANA_PUBKEY,
      actionTag: ACTION_TAG,
      freshnessRandom: FRESHNESS,
      expiry: EXPIRY,
    });
    expect(data).toHaveLength(112);
    expect(data.subarray(0, 8)).toEqual(DISCRIMINATOR);
    expect(data.subarray(8, 40)).toEqual(SOLANA_PUBKEY);
    expect(data.subarray(40, 72)).toEqual(ACTION_TAG);
    expect(data.subarray(72, 104)).toEqual(FRESHNESS);
    expect(new DataView(data.buffer).getBigUint64(104, true)).toBe(BigInt(EXPIRY));
  });

  it("rejects a field that is not exactly 32 bytes", () => {
    const args = {
      solanaPubkey: SOLANA_PUBKEY,
      actionTag: ACTION_TAG,
      freshnessRandom: FRESHNESS,
      expiry: EXPIRY,
    };
    expect(() =>
      buildVerifyBoundPresentationData({ ...args, solanaPubkey: new Uint8Array(31) }),
    ).toThrow(/solanaPubkey must be 32 bytes/u);
    expect(() =>
      buildVerifyBoundPresentationData({ ...args, actionTag: new Uint8Array(33) }),
    ).toThrow(/actionTag must be 32 bytes/u);
  });

  it("rejects a non-integer or negative expiry", () => {
    const args = {
      solanaPubkey: SOLANA_PUBKEY,
      actionTag: ACTION_TAG,
      freshnessRandom: FRESHNESS,
      expiry: EXPIRY,
    };
    expect(() => buildVerifyBoundPresentationData({ ...args, expiry: -1 })).toThrow(
      /non-negative/u,
    );
    expect(() => buildVerifyBoundPresentationData({ ...args, expiry: 1.5 })).toThrow(
      /non-negative/u,
    );
  });
});

/** sha256("global:<name>")[0..8], computed independently of the encoders. */
const INIT_GATE_CONFIG_DISCRIMINATOR = new Uint8Array([140, 212, 49, 247, 167, 234, 94, 36]);
const SET_EXPECTED_AUD_DISCRIMINATOR = new Uint8Array([139, 252, 247, 208, 228, 14, 112, 151]);

describe("gate-config instruction encoders (condition 4 configurable audience)", () => {
  const AUD = "x509_hash:LTHlBmrN6Wc9oE3TxFZp47fET6iFBQIiwMJiu3BLcqw";
  const AUD_BYTES = new TextEncoder().encode(AUD);

  it("init_gate_config lays out discriminator ‖ borsh-string(expected_aud)", () => {
    const data = buildInitGateConfigData(AUD);
    expect(data.subarray(0, 8)).toEqual(INIT_GATE_CONFIG_DISCRIMINATOR);
    expect(new DataView(data.buffer, data.byteOffset).getUint32(8, true)).toBe(AUD_BYTES.length);
    expect(data.subarray(12)).toEqual(AUD_BYTES);
    expect(data).toHaveLength(8 + 4 + AUD_BYTES.length);
  });

  it("set_expected_aud lays out discriminator ‖ borsh-string(expected_aud)", () => {
    const data = buildSetExpectedAudData(AUD);
    expect(data.subarray(0, 8)).toEqual(SET_EXPECTED_AUD_DISCRIMINATOR);
    expect(new DataView(data.buffer, data.byteOffset).getUint32(8, true)).toBe(AUD_BYTES.length);
    expect(data.subarray(12)).toEqual(AUD_BYTES);
  });
});
