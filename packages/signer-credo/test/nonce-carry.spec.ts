// Register the native Askar backend before @credo-ts/askar is evaluated below (see
// register-askar.ts) — this import MUST stay first, ahead of any @credo-ts/* import.
import "../src/register-askar";

import { readFileSync } from "node:fs";

import { deriveCommitment } from "@eudi/proof-core";
import { p256 } from "@noble/curves/nist.js";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { type CredoHolder, createCredoHolder } from "../src/credo-holder";
import { extractKbJwt, type KbJwt } from "../src/kb-jwt";
import { presentOverChallenge } from "../src/present";

/**
 * Real EUDI PID fixture captured from issuer.eudiw.dev (see scripts/capture-eudi-fixture.ts and
 * P1-T03). `holderSeed` re-creates the deterministic P-256 device key the credential's `cnf` is
 * bound to, so the fixture stays presentable offline.
 */
interface EudiFixture {
  readonly holderSeed: string;
  readonly compact: string;
}

const FIXTURE_URL = new URL("./fixtures/eudi-sdjwt-vc.json", import.meta.url);
const AUDIENCE = "https://verifier.eudi.example";

/**
 * Pinned binding inputs. A live flow draws `freshnessRandom` from a CSPRNG and learns the other
 * fields from the pending Solana action; the test fixes every field so the derived commitment is
 * reproducible and the nonce carry can be asserted exactly.
 */
const SOLANA_PUBKEY = new Uint8Array(32).fill(0x11);
const ACTION_TAG = new Uint8Array(32).fill(0x22);
const FRESHNESS_RANDOM = new Uint8Array(32).fill(0x33);
const EXPIRY = 1_900_000_000;

function loadFixture(): EudiFixture {
  return JSON.parse(readFileSync(FIXTURE_URL, "utf8")) as EudiFixture;
}

describe("Holder emits a KB-JWT whose nonce carries the folded Solana commitment (P1-T04)", () => {
  const fixture = loadFixture();
  const commitment = deriveCommitment({
    solanaPubkey: SOLANA_PUBKEY,
    actionTag: ACTION_TAG,
    freshnessRandom: FRESHNESS_RANDOM,
    expiry: EXPIRY,
  });
  let holder: CredoHolder;
  let kbJwt: KbJwt;

  beforeEach(async () => {
    holder = await createCredoHolder({
      deviceKeySeed: new TextEncoder().encode(fixture.holderSeed),
    });
    const presentation = await presentOverChallenge({
      holder,
      compactSdJwtVc: fixture.compact,
      challenge: commitment,
      audience: AUDIENCE,
      issuedAt: Math.floor(Date.now() / 1000),
    });
    kbJwt = extractKbJwt(presentation);
  });

  afterEach(async () => {
    await holder.shutdown();
  });

  it("copies the folded commitment verbatim into the KB-JWT nonce", () => {
    expect(kbJwt.payload.nonce).toBe(commitment);
    expect(kbJwt.payload.aud).toBe(AUDIENCE);
  });

  it("emits a nonce that base64url-decodes to a 32-byte SHA-256 commitment", () => {
    expect(commitment).toMatch(/^[A-Za-z0-9_-]{43}$/u);
    const decoded = Buffer.from(kbJwt.payload.nonce, "base64url");
    expect(decoded).toHaveLength(32);
  });

  it("signs the commitment-bearing KB-JWT with the holder's P-256 device key", () => {
    expect(kbJwt.signature).toHaveLength(64);
    // Askar/RustCrypto p256 may emit high-S; the holder signature is still a valid ES256
    // signature over the signing input. Low-S normalization happens later, in P1-T07's
    // CredoSigner.produceProof when it packs the ProofEnvelope for the on-chain precompile.
    // It is out of scope here, so verify with lowS:false; this only proves the nonce is signed.
    const verified = p256.verify(kbJwt.signature, kbJwt.signingInput, holder.publicKeyCompressed, {
      prehash: true,
      lowS: false,
      format: "compact",
    });
    expect(verified).toBe(true);
  });
});
