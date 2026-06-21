import { describe, expect, it } from "vitest";

import { buildVerifyBoundPresentationData } from "../src/index";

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
