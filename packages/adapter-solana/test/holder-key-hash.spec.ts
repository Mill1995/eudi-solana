import { describe, expect, it } from "vitest";

import { holderKeyHash } from "../src/index";

// Cross-language known-answer vector for the condition-7 holder-binding PDA seed. MUST match the Rust
// gate test (tests/gate/tests/phase2_issuer_attestation.rs KAT_PUBKEY / KAT_HASH): SHA-256 of the
// 33-byte SEC1-compressed P-256 key (0x02 prefix + 32×0x11). The on-chain
// eudi_gate::issuer::holder_key_hash computes the same over the precompile-verified key, so the
// off-chain orchestrator and the gate derive the same HolderBinding PDA (Option A bridge).
const KAT_PUBKEY = ((): Uint8Array => {
  const key = new Uint8Array(33).fill(0x11);
  key[0] = 0x02;
  return key;
})();
const KAT_HASH_HEX = "e1577700e127f1ce6e20a4efc2d96a986979c755d9ab559af6b1755eb3f3220e";

describe("holderKeyHash — condition-7 holder-binding PDA seed (Rust↔TS parity)", () => {
  it("matches the cross-language known-answer vector", () => {
    expect(Buffer.from(holderKeyHash(KAT_PUBKEY)).toString("hex")).toBe(KAT_HASH_HEX);
    expect(holderKeyHash(KAT_PUBKEY)).toHaveLength(32);
  });

  it("rejects a key that is not 33 bytes (compressed P-256)", () => {
    expect(() => holderKeyHash(new Uint8Array(32))).toThrow(RangeError);
  });

  it("changes when the key changes", () => {
    const other = new Uint8Array(KAT_PUBKEY);
    other[1] = 0x22;
    expect(Buffer.from(holderKeyHash(other)).toString("hex")).not.toBe(KAT_HASH_HEX);
  });
});
