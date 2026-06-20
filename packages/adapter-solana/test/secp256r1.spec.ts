import { MockSigner } from "@eudi/signer-mock";
import { describe, expect, it } from "vitest";

import { buildSecp256r1InstructionData, SolanaAdapter } from "../src/index";

// Known-answer vector emitted by the canonical Rust builder
// `solana_secp256r1_program::new_secp256r1_instruction_with_signature` over the fixed test key
// and message below (see tests/gate). The adapter MUST reproduce these bytes exactly, or a real
// validator would reject what it builds. This is the in-sandbox stand-in for the P0-T10 e2e,
// which needs a live solana-test-validator.
const KAT_MESSAGE = "sU_KScuserCj-7bHIZ3HkP6isRTlGid56Q__veqWP7A";
const KAT_PUBKEY = "02230e7d1566951fdee549db90d361085b188aff86816d8335366a586881991d95";
const KAT_SIGNATURE =
  "56b246bdb383a31f679271e5a1abc2711445e93e5d89a292fb0b7cdcce1b907f" +
  "39101d4b4afc50e3a6f3f804caff37d567dc776c83a3996b1bdfff953d69356c";
const KAT_IXDATA =
  "01003100ffff1000ffff71002b00ffff" +
  "02230e7d1566951fdee549db90d361085b188aff86816d8335366a586881991d95" +
  "56b246bdb383a31f679271e5a1abc2711445e93e5d89a292fb0b7cdcce1b907f" +
  "39101d4b4afc50e3a6f3f804caff37d567dc776c83a3996b1bdfff953d69356c" +
  "73555f4b536375736572436a2d376248495a33486b5036697352546c4769643536515f5f76657157503741";

// The same 32-byte test scalar the Rust KAT and the other suites use.
const TEST_SK = new Uint8Array([
  0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01,
  0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x20,
]);

function fromHex(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function toHex(bytes: Uint8Array): string {
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

describe("Solana secp256r1 adapter", () => {
  it("builds instruction data byte-for-byte identical to the canonical Rust builder", () => {
    const envelope = {
      rawMessage: new TextEncoder().encode(KAT_MESSAGE),
      digest: new Uint8Array(32),
      pubkeyCompressed: fromHex(KAT_PUBKEY),
      pubkeyUncompressed: new Uint8Array(64),
      signature: fromHex(KAT_SIGNATURE),
      expiry: 0,
    };
    expect(toHex(buildSecp256r1InstructionData(envelope))).toBe(KAT_IXDATA);
  });

  it("produces the canonical instruction for a real MockSigner envelope", async () => {
    // Exercises the full mock -> adapter chain and proves @noble's RFC-6979 signature matches
    // the Rust p256 signature (identical key + message -> identical instruction bytes).
    const envelope = await new MockSigner(TEST_SK).produceProof(KAT_MESSAGE);
    const { chain, payload } = await new SolanaAdapter().bind(envelope);
    expect(chain).toBe("solana");
    expect(toHex(payload)).toBe(KAT_IXDATA);
  });

  it("rejects a wrong-sized public key", () => {
    const envelope = {
      rawMessage: new TextEncoder().encode(KAT_MESSAGE),
      digest: new Uint8Array(32),
      pubkeyCompressed: new Uint8Array(32),
      pubkeyUncompressed: new Uint8Array(64),
      signature: fromHex(KAT_SIGNATURE),
      expiry: 0,
    };
    expect(() => buildSecp256r1InstructionData(envelope)).toThrow(/pubkeyCompressed/u);
  });
});
