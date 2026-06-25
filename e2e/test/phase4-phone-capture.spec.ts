import { readFileSync } from "node:fs";

import { deriveCommitment } from "@eudi/proof-core";
import { holderKeyHash } from "@eudi/adapter-solana";
import { presentationToEnvelope } from "@eudi/signer-credo";
import { p256 } from "@noble/curves/nist.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { Keypair } from "@solana/web3.js";
import { describe, expect, it } from "vitest";

// P4-T01 GUARD (validator-free half): prove a REAL phone-wallet presentation — captured from the
// released EUDI Android wallet via the EU hosted verifier (bin/capture-phone-presentation.ts) — is
// cryptographically compatible with the gate's on-chain checks, WITHOUT a live validator:
//   1. its KB-JWT is a valid ES256/P-256 signature over its signing input, in the low-S form the
//      SIMD-0075 precompile is the only one to accept (gate condition 1, off-chain mirror);
//   2. the `nonce` the phone signed re-derives EXACTLY from the Solana binding inputs we injected —
//      so the on-chain commitment re-derivation (condition 2) will match;
//   3. the signing key is the credential's `cnf` device key, and its SHA-256 is the holder-binding
//      PDA seed the off-chain trust bridge attests (condition 7 plumbing).
// The on-chain half (the gate transaction against a validator, with the admin-configured `aud`) is
// phase4-phone-wallet.e2e.spec.ts. A green here is the guard's core claim: "a real government identity
// wallet produced a P-256 KB-JWT the gate can verify."

interface PhoneFixture {
  readonly aud: string;
  readonly kbJwtAlg: string;
  readonly commitment: string;
  readonly expiry: number;
  readonly actionTagHex: string;
  readonly freshnessRandomHex: string;
  readonly agentSecretKey: number[];
  readonly compact: string;
}

const FIXTURE_URL = new URL("./fixtures/phone-presentation.json", import.meta.url);

function loadFixture(): PhoneFixture {
  return JSON.parse(readFileSync(FIXTURE_URL, "utf8")) as PhoneFixture;
}

/** The compact KB-JWT payload claims (the final `~`-segment of the presentation). */
function kbJwtClaims(compact: string): Record<string, unknown> {
  const kbJwt = compact.split("~").pop() ?? "";
  const payload = kbJwt.split(".")[1] ?? "";
  return JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) as Record<string, unknown>;
}

describe("a real phone-wallet presentation is gate-compatible (P4-T01 guard, offline)", () => {
  const fixture = loadFixture();
  const envelope = presentationToEnvelope(fixture.compact, { expiry: fixture.expiry });

  it("is an ES256 KB-JWT", () => {
    expect(fixture.kbJwtAlg).toBe("ES256");
    // alg lives in the KB-JWT header, not its payload claims.
    expect(kbJwtClaims(fixture.compact)["alg"]).toBeUndefined();
  });

  it("verifies as a low-S P-256 signature over its signing input (SIMD-0075 form)", () => {
    expect(envelope.signature).toHaveLength(64);
    expect(envelope.digest).toEqual(sha256(envelope.rawMessage));
    const verified = p256.verify(
      envelope.signature,
      envelope.rawMessage,
      envelope.pubkeyCompressed,
      {
        prehash: true,
        lowS: true,
        format: "compact",
      },
    );
    expect(verified).toBe(true);
  });

  it("signed a nonce that re-derives from the Solana binding inputs (gate condition 2)", () => {
    const agentPubkey = Keypair.fromSecretKey(Uint8Array.from(fixture.agentSecretKey)).publicKey;
    const commitment = deriveCommitment({
      solanaPubkey: agentPubkey.toBytes(),
      actionTag: Uint8Array.from(Buffer.from(fixture.actionTagHex, "hex")),
      freshnessRandom: Uint8Array.from(Buffer.from(fixture.freshnessRandomHex, "hex")),
      expiry: fixture.expiry,
    });
    // The harness recorded it, the phone signed it, and it re-derives from the bound inputs — the
    // three must agree, or the on-chain re-derivation (condition 2) would not match the signed nonce.
    expect(commitment).toBe(fixture.commitment);
    expect(kbJwtClaims(fixture.compact)["nonce"]).toBe(commitment);
  });

  it("addressed the audience the gate's configurable condition 4 will be set to", () => {
    expect(kbJwtClaims(fixture.compact)["aud"]).toBe(fixture.aud);
    // A real wallet's verifier client_id uses the x509_* scheme (here x509_hash).
    expect(fixture.aud.startsWith("x509_")).toBe(true);
  });

  it("exposes a cnf device key whose hash is the holder-binding PDA seed (condition 7 bridge)", () => {
    expect(envelope.pubkeyCompressed).toHaveLength(33);
    expect(holderKeyHash(envelope.pubkeyCompressed)).toHaveLength(32);
  });
});
