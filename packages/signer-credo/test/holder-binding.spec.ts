import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import { holderBindingKey } from "../src/holder-binding";
import { IssuerTrustError } from "../src/issuer-trust";

/**
 * P2-T09 (Option A bridge): the holder key the gate hashes into the binding PDA is the credential's
 * `cnf.jwk` — the key the issuer bound and the holder signs the KB-JWT with. `holderBindingKey`
 * extracts it as a 33-byte SEC1-compressed P-256 point, exercised against the REAL captured EUDI PID.
 */
const FIXTURE_URL = new URL("./fixtures/eudi-sdjwt-vc.json", import.meta.url);
const fixture = JSON.parse(readFileSync(FIXTURE_URL, "utf8")) as { readonly compact: string };

// KAT: the compressed cnf key of the captured PID, computed independently (node crypto over the
// fixture's cnf.jwk x/y) — pins the exact 33-byte holder key the gate hashes into the binding PDA.
const KAT_COMPRESSED = Uint8Array.from(
  Buffer.from("03093c93a266d8b4143ecc70c422d1bb27edf5a10a55f32adb8fbbb636a5b9977a", "hex"),
);

/** Re-encode the issuer JWT (segment 0) with a replacement payload, keeping header + signature. */
function withPayload(compact: string, payload: Record<string, unknown>): string {
  const segments = compact.split("~");
  const [header, , signature] = (segments[0] ?? "").split(".");
  const encoded = Buffer.from(JSON.stringify(payload)).toString("base64url");
  segments[0] = [header, encoded, signature].join(".");
  return segments.join("~");
}

/** The decoded issuer JWT payload of a compact SD-JWT VC. */
function payloadOf(compact: string): Record<string, unknown> {
  const segment = (compact.split("~")[0] ?? "").split(".")[1] ?? "";
  return JSON.parse(Buffer.from(segment, "base64url").toString("utf8")) as Record<string, unknown>;
}

describe("holderBindingKey: the SD-JWT VC cnf as the on-chain holder-binding key (P2-T09)", () => {
  it("extracts cnf.jwk as a 33-byte SEC1-compressed P-256 point (matches the captured PID)", () => {
    const key = holderBindingKey(fixture.compact);
    expect(key).toHaveLength(33);
    expect([0x02, 0x03]).toContain(key[0]);
    expect(key).toEqual(KAT_COMPRESSED);
  });

  it("fails closed when cnf is absent, not P-256, or has malformed coordinates", () => {
    const base = payloadOf(fixture.compact);
    const cases: ReadonlyArray<readonly [Record<string, unknown>, string]> = [
      [{ ...base, cnf: undefined }, "missing_holder_binding"],
      [
        { ...base, cnf: { jwk: { kty: "EC", crv: "secp256k1", x: "AA", y: "AA" } } },
        "unsupported_holder_key",
      ],
      [
        { ...base, cnf: { jwk: { kty: "EC", crv: "P-256", x: "AA", y: "AA" } } },
        "malformed_holder_binding",
      ],
    ];
    for (const [payload, code] of cases) {
      let caught: unknown;
      try {
        holderBindingKey(withPayload(fixture.compact, payload));
      } catch (error) {
        caught = error;
      }
      expect(caught).toBeInstanceOf(IssuerTrustError);
      expect((caught as IssuerTrustError).code).toBe(code);
    }
  });
});
