import { describe, expect, it } from "vitest";

import { deriveCommitment } from "../src/domain/commitment";

// Fixed inputs for the cross-language known-answer vector.
const KAT_INPUT = {
  solanaPubkey: new Uint8Array(32).fill(1),
  actionTag: new Uint8Array(32).fill(2),
  freshnessRandom: new Uint8Array(32).fill(3),
  expiry: 1_700_000_000,
};

// Computed INDEPENDENTLY (python3 hashlib + base64url) over the pre-image
//   "SOLANA-EUDI-BIND-v1" || pubkey(32) || action(32) || freshness(32) || u64_be(expiry)
// The Rust gate (sha256 syscall + base64url) must reproduce the same string.
const KAT_NONCE = "yQRu1y2-H2rTU6PCvPS0O0NeSiTL5tCWyxtx_1Bwahc";

describe("binding commitment derivation", () => {
  it("matches the cross-language known-answer vector", () => {
    expect(deriveCommitment(KAT_INPUT)).toBe(KAT_NONCE);
  });

  it("is a 43-char, OID4VP-charset-legal nonce", () => {
    const nonce = deriveCommitment(KAT_INPUT);
    expect(nonce).toHaveLength(43);
    expect(nonce).toMatch(/^[A-Za-z0-9_-]{43}$/u);
  });

  it("changes when any bound field changes", () => {
    const base = deriveCommitment(KAT_INPUT);
    expect(deriveCommitment({ ...KAT_INPUT, expiry: KAT_INPUT.expiry + 1 })).not.toBe(base);
    expect(deriveCommitment({ ...KAT_INPUT, solanaPubkey: new Uint8Array(32).fill(9) })).not.toBe(
      base,
    );
    expect(deriveCommitment({ ...KAT_INPUT, actionTag: new Uint8Array(32).fill(9) })).not.toBe(
      base,
    );
    expect(
      deriveCommitment({ ...KAT_INPUT, freshnessRandom: new Uint8Array(32).fill(9) }),
    ).not.toBe(base);
  });

  it("rejects wrong-length byte fields and bad expiry", () => {
    expect(() => deriveCommitment({ ...KAT_INPUT, solanaPubkey: new Uint8Array(31) })).toThrow();
    expect(() => deriveCommitment({ ...KAT_INPUT, actionTag: new Uint8Array(16) })).toThrow();
    expect(() => deriveCommitment({ ...KAT_INPUT, freshnessRandom: new Uint8Array(0) })).toThrow();
    expect(() => deriveCommitment({ ...KAT_INPUT, expiry: -1 })).toThrow();
  });
});
