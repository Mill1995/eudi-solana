import { p256 } from "@noble/curves/nist.js";
import { describe, expect, it } from "vitest";

import {
  deriveEs256KeyPair,
  generateEs256KeyPair,
  isLowS,
  signEs256,
  verifyEs256,
} from "../src/es256";

// Fixed 32-byte test scalar — same bytes as the Rust smoke test key, so the TS and Rust
// sides can later be cross-checked (commitment parity, P0-T05). Test-only; never a real key.
const TEST_SK = new Uint8Array([
  0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01,
  0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x20,
]);

const message = new TextEncoder().encode("phase-0 hello: solana verifies the secp256r1 curve");

describe("es256 mock signer helper", () => {
  it("derives a 33-byte SEC1-compressed public key", () => {
    const { publicKeyCompressed } = deriveEs256KeyPair(TEST_SK);
    expect(publicKeyCompressed).toHaveLength(33);
    expect([0x02, 0x03]).toContain(publicKeyCompressed[0]);
  });

  it("produces a 64-byte low-S signature that self-verifies", () => {
    const { publicKeyCompressed } = deriveEs256KeyPair(TEST_SK);
    const sig = signEs256(message, TEST_SK);
    expect(sig).toHaveLength(64);
    expect(isLowS(sig)).toBe(true);
    expect(verifyEs256(sig, message, publicKeyCompressed)).toBe(true);
  });

  it("rejects a signature over a tampered message", () => {
    const { publicKeyCompressed } = deriveEs256KeyPair(TEST_SK);
    const sig = signEs256(message, TEST_SK);
    const tampered = new TextEncoder().encode("phase-0 hello: TAMPERED");
    expect(verifyEs256(sig, tampered, publicKeyCompressed)).toBe(false);
  });

  it("signs deterministically (RFC 6979)", () => {
    expect(signEs256(message, TEST_SK)).toEqual(signEs256(message, TEST_SK));
  });

  it("isLowS distinguishes low-S from a constructed high-S signature", () => {
    const low = signEs256(message, TEST_SK);
    const parsed = p256.Signature.fromBytes(low, "compact");
    const high = new p256.Signature(parsed.r, p256.Point.Fn.ORDER - parsed.s).toBytes("compact");
    expect(isLowS(low)).toBe(true);
    expect(isLowS(high)).toBe(false);
  });

  it("generates a fresh keypair that signs and verifies", () => {
    const { secretKey, publicKeyCompressed } = generateEs256KeyPair();
    expect(secretKey).toHaveLength(32);
    expect(publicKeyCompressed).toHaveLength(33);
    const sig = signEs256(message, secretKey);
    expect(isLowS(sig)).toBe(true);
    expect(verifyEs256(sig, message, publicKeyCompressed)).toBe(true);
  });
});
