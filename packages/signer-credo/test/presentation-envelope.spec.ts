// Register the native Askar backend before @credo-ts/askar is evaluated below (see
// register-askar.ts) — this import MUST stay first, ahead of any @credo-ts/* import.
import "../src/register-askar";

import { readFileSync } from "node:fs";

import { deriveCommitment } from "@eudi/proof-core";
import { p256 } from "@noble/curves/nist.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { type CredoHolder, createCredoHolder } from "../src/credo-holder";
import { extractKbJwt } from "../src/kb-jwt";
import { presentOverChallenge } from "../src/present";
import { presentationToEnvelope } from "../src/presentation-envelope";

// presentationToEnvelope must turn an ALREADY-CAPTURED compact presentation (what a real phone
// wallet yields — we never hold its key) into the SAME precompile-valid ProofEnvelope that
// CredoSigner builds by signing in-process. A Credo presentation stands in for the phone here: it is
// the same SD-JWT VC + ES256 KB-JWT structure, so a green here proves the Phase-4 capture→envelope
// path before any real phone is involved.

interface EudiFixture {
  readonly holderSeed: string;
  readonly compact: string;
}

const FIXTURE_URL = new URL("./fixtures/eudi-sdjwt-vc.json", import.meta.url);
const AUDIENCE = "x509_hash:HUC7P9psdb1x6kruoNAWH-gXY1hxq1kVjmDKxVPeV5U";
const SOLANA_PUBKEY = new Uint8Array(32).fill(0x11);
const ACTION_TAG = new Uint8Array(32).fill(0x22);
const FRESHNESS_RANDOM = new Uint8Array(32).fill(0x33);
const EXPIRY = 1_900_000_000;

function loadFixture(): EudiFixture {
  return JSON.parse(readFileSync(FIXTURE_URL, "utf8")) as EudiFixture;
}

describe("presentationToEnvelope packs a captured presentation into a precompile-valid envelope (P4-T01)", () => {
  const fixture = loadFixture();
  const commitment = deriveCommitment({
    solanaPubkey: SOLANA_PUBKEY,
    actionTag: ACTION_TAG,
    freshnessRandom: FRESHNESS_RANDOM,
    expiry: EXPIRY,
  });
  let holder: CredoHolder;
  let presentation: string;

  beforeEach(async () => {
    holder = await createCredoHolder({
      deviceKeySeed: new TextEncoder().encode(fixture.holderSeed),
    });
    presentation = await presentOverChallenge({
      holder,
      compactSdJwtVc: fixture.compact,
      challenge: commitment,
      audience: AUDIENCE,
      issuedAt: Math.floor(Date.now() / 1000),
    });
  });

  afterEach(async () => {
    await holder.shutdown();
  });

  it("carries the signed bytes, both pubkey encodings, expiry, and digest", () => {
    const envelope = presentationToEnvelope(presentation, { expiry: EXPIRY });
    expect(envelope.rawMessage).toEqual(extractKbJwt(presentation).signingInput);
    expect(envelope.digest).toEqual(sha256(envelope.rawMessage));
    expect(envelope.pubkeyCompressed).toEqual(holder.publicKeyCompressed);
    expect(envelope.pubkeyUncompressed).toEqual(holder.publicKeyUncompressed);
    expect(envelope.expiry).toBe(EXPIRY);
  });

  it("normalizes the signature to low-S and it verifies against the cnf device key", () => {
    const envelope = presentationToEnvelope(presentation, { expiry: EXPIRY });
    expect(envelope.signature).toHaveLength(64);
    // lowS:true — the SIMD-0075 precompile accepts only low-S; this is the on-chain-valid form.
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
});
