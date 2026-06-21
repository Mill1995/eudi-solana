import { p256 } from "@noble/curves/nist.js";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { type CredoHolder, createCredoHolder } from "../src/credo-holder";

/** Re-tag a 64-byte uncompressed pubkey body with the SEC1 `0x04` prefix so it parses as a point. */
function asSec1Uncompressed(pubkeyUncompressed: Uint8Array): Uint8Array {
  const tagged = new Uint8Array(1 + pubkeyUncompressed.length);
  tagged[0] = 0x04;
  tagged.set(pubkeyUncompressed, 1);
  return tagged;
}

describe("Credo holder initialization (P1-T01)", () => {
  let holder: CredoHolder;

  beforeEach(async () => {
    holder = await createCredoHolder();
  });

  afterEach(async () => {
    await holder.shutdown();
  });

  it("creates a P-256 device key exposing a 33-byte compressed SEC1 pubkey", () => {
    expect(holder.publicKeyCompressed).toHaveLength(33);
    expect([0x02, 0x03]).toContain(holder.publicKeyCompressed[0]);
  });

  it("exposes a 64-byte uncompressed pubkey for the SAME point", () => {
    expect(holder.publicKeyUncompressed).toHaveLength(64);
    const fromCompressed = p256.Point.fromBytes(holder.publicKeyCompressed);
    const fromUncompressed = p256.Point.fromBytes(asSec1Uncompressed(holder.publicKeyUncompressed));
    expect(fromUncompressed.equals(fromCompressed)).toBe(true);
  });

  it("has a key handle usable for ES256 signing", async () => {
    const message = new TextEncoder().encode("eudi-solana key-handle smoke test");
    const signature = await holder.sign(message);
    expect(signature).toHaveLength(64);
    // Askar/RustCrypto p256 may emit high-S; low-S normalization is the CredoSigner's job
    // (asserted from P1-T04 on), so verify the raw handle output without the low-S constraint here.
    const verified = p256.verify(signature, message, holder.publicKeyCompressed, {
      prehash: true,
      lowS: false,
      format: "compact",
    });
    expect(verified).toBe(true);
  });
});
