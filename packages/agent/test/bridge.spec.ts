import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import { credentialAttestationInputs } from "../src/bridge";

/**
 * P2-T09 (Option A): the off-chain→on-chain bridge over the REAL captured EUDI PID credential — verify
 * the issuer off-chain, then derive the gate's attestation inputs. The captured credential + its
 * Trusted-List anchor live in @eudi/signer-credo's fixtures; read by path so this stays an arms-length
 * consumer of the bridge over the real artifact.
 */
const fixtureUrl = (name: string): URL =>
  new URL(`../../signer-credo/test/fixtures/${name}`, import.meta.url);
const fixture = JSON.parse(readFileSync(fixtureUrl("eudi-sdjwt-vc.json"), "utf8")) as {
  readonly compact: string;
};
const TRUSTED_CA_PEM =
  readFileSync(fixtureUrl("pid-issuer-ca-ut-02.ts"), "utf8").match(
    /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/u,
  )?.[0] ?? "";
// A fixed instant inside the document signer's validity window (2025-04-10 … 2026-07-04).
const WITHIN_VALIDITY = new Date("2026-06-01T00:00:00Z");

const hex = (s: string): Uint8Array => Uint8Array.from(Buffer.from(s, "hex"));
// KATs computed independently (node crypto): issuer id = SHA-256(CA-root DER); holder-key hash =
// SHA-256(the cnf compressed P-256 key) — the latter is also the on-chain `holder_key_hash` (F7 KAT).
const EXPECTED_ISSUER_ID = hex("f5d8b03daf986de86202f886b98dc42a05bab4486ba3e262e9c5760bdf5c4500");
const EXPECTED_HOLDER_KEY_HASH = hex(
  "11ebb926fd0f1406cb234714d8e4fc232ebf1c0f8a4271dad98cbf22ad272957",
);

describe("credentialAttestationInputs: off-chain→on-chain bridge over the real EUDI PID (P2-T09)", () => {
  it("derives the CA-root issuer id + the cnf holder-key hash from a trusted credential", () => {
    const inputs = credentialAttestationInputs(fixture.compact, {
      trustAnchorsPem: [TRUSTED_CA_PEM],
      now: WITHIN_VALIDITY,
    });
    expect(inputs.issuerId).toEqual(EXPECTED_ISSUER_ID);
    expect(inputs.holderKeyHash).toEqual(EXPECTED_HOLDER_KEY_HASH);
  });

  it("attests nothing when the issuer chains to no trusted root", () => {
    expect(() =>
      credentialAttestationInputs(fixture.compact, { trustAnchorsPem: [], now: WITHIN_VALIDITY }),
    ).toThrow(/trusted root/u);
  });
});
