// Register the native Askar backend before @credo-ts/askar is evaluated below (see
// register-askar.ts) — this import MUST stay first, ahead of any @credo-ts/* import.
import "../src/register-askar";

import { readFileSync } from "node:fs";

import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { type CredoHolder, createCredoHolder } from "../src/credo-holder";
import { extractKbJwt } from "../src/kb-jwt";
import { presentOverChallenge } from "../src/present";
import { recomputeSdHash } from "../src/sd-hash";

/**
 * Real EUDI PID fixture (issuer.eudiw.dev). `holderSeed` re-creates the deterministic P-256 device
 * key the credential's `cnf` is bound to, so the credential stays presentable offline.
 */
interface EudiFixture {
  readonly holderSeed: string;
  readonly compact: string;
}

const FIXTURE_URL = new URL("./fixtures/eudi-sdjwt-vc.json", import.meta.url);
const AUDIENCE = "https://verifier.eudi.example";
// A fixed 43-char base64url-nopad value; the recompute is over the disclosures, independent of it.
const CHALLENGE = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

function loadFixture(): EudiFixture {
  return JSON.parse(readFileSync(FIXTURE_URL, "utf8")) as EudiFixture;
}

/**
 * P2-T05 (ADR-0006): `sd_hash` is the verifier's off-chain integrity check, sealing the disclosures
 * shown under a valid KB-JWT signature. The gate never recomputes it; this proves the off-chain
 * recompute (the same the verifier performs) matches the KB-JWT claim for a real Credo presentation.
 */
describe("recomputeSdHash matches the KB-JWT sd_hash claim for a real Credo presentation (P2-T05)", () => {
  const fixture = loadFixture();
  let holder: CredoHolder;

  beforeEach(async () => {
    holder = await createCredoHolder({
      deviceKeySeed: new TextEncoder().encode(fixture.holderSeed),
    });
  });

  afterEach(async () => {
    await holder.shutdown();
  });

  function present(presentationFrame?: { readonly [claim: string]: boolean }): Promise<string> {
    return presentOverChallenge({
      holder,
      compactSdJwtVc: fixture.compact,
      challenge: CHALLENGE,
      audience: AUDIENCE,
      issuedAt: Math.floor(Date.now() / 1000),
      ...(presentationFrame ? { presentationFrame } : {}),
    });
  }

  it("recomputes sd_hash for a zero-disclosure presentation (`<issuer-jwt>~`)", async () => {
    const presentation = await present();
    // No disclosures: the presentation is exactly issuer-jwt ~ kb-jwt (two tilde segments).
    expect(presentation.split("~")).toHaveLength(2);
    expect(recomputeSdHash(presentation)).toBe(extractKbJwt(presentation).payload.sd_hash);
  });

  it("recomputes sd_hash over the exact disclosures shown", async () => {
    const presentation = await present({ family_name: true, given_name: true });
    // issuer-jwt ~ family_name ~ given_name ~ kb-jwt — two disclosure segments.
    expect(presentation.split("~")).toHaveLength(4);
    expect(recomputeSdHash(presentation)).toBe(extractKbJwt(presentation).payload.sd_hash);
  });

  it("is sensitive to disclosure content — a tampered disclosure breaks the recompute", async () => {
    const presentation = await present({ family_name: true, given_name: true });
    const segments = presentation.split("~");
    const tamperedFirstDisclosure = segments[1] === "AAAA" ? "BBBB" : "AAAA";
    const tampered = [segments[0], tamperedFirstDisclosure, ...segments.slice(2)].join("~");
    // The KB-JWT sd_hash (over the genuine disclosures) no longer matches the tampered prefix —
    // exactly the claim-swap the verifier rejects off-chain (P2-T17).
    expect(recomputeSdHash(tampered)).not.toBe(extractKbJwt(presentation).payload.sd_hash);
  });
});
