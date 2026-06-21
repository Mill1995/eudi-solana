import { p256 } from "@noble/curves/nist.js";
import { describe, expect, it } from "vitest";

import { normalizeLowS } from "../src/credo-signer";

/**
 * Deterministic coverage of the low-S normalization CredoSigner applies before packing the
 * signature. Askar/RustCrypto p256 emits high-S only ~half the time and over a per-run-varying
 * KB-JWT (the `iat` changes), so the shared signer contract exercises this path only incidentally.
 * These tests force both branches so a normalization regression fails deterministically. SIMD-0075
 * rejects high-S, so getting this wrong silently breaks the on-chain path.
 */
describe("normalizeLowS (P1-T07: SIMD-0075 requires low-S)", () => {
  const MESSAGE = new TextEncoder().encode("low-s normalization known-answer message");
  // Deterministic test scalar; never a real key.
  const SECRET_KEY = new Uint8Array(32).fill(7);
  const PUBKEY = p256.getPublicKey(SECRET_KEY, true);

  /** The canonical low-S signature over MESSAGE, and its high-S twin (r, n - s). */
  const lowS = p256.Signature.fromBytes(
    p256.sign(MESSAGE, SECRET_KEY, { prehash: true, lowS: true, format: "compact" }),
    "compact",
  );
  const highSBytes = new p256.Signature(lowS.r, p256.Point.Fn.ORDER - lowS.s).toBytes("compact");

  it("constructs a genuinely high-S twin to normalize (precondition)", () => {
    expect(p256.Signature.fromBytes(highSBytes, "compact").hasHighS()).toBe(true);
  });

  it("converts a high-S signature to its valid low-S twin", () => {
    const normalized = normalizeLowS(highSBytes);
    expect(p256.Signature.fromBytes(normalized, "compact").hasHighS()).toBe(false);
    // Validity-preserving: the normalized signature still verifies over the same message/key...
    expect(
      p256.verify(normalized, MESSAGE, PUBKEY, { prehash: true, lowS: true, format: "compact" }),
    ).toBe(true);
    // ...and it is exactly the canonical low-S signature (r unchanged, s := n - s_high = s_low).
    expect(normalized).toEqual(lowS.toBytes("compact"));
  });

  it("returns an already low-S signature unchanged", () => {
    const lowSBytes = lowS.toBytes("compact");
    expect(p256.Signature.fromBytes(lowSBytes, "compact").hasHighS()).toBe(false);
    expect(normalizeLowS(lowSBytes)).toBe(lowSBytes);
  });
});
