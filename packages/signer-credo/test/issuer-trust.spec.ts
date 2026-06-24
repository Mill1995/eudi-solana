import { createHash, X509Certificate } from "node:crypto";
import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import { IssuerTrustError, verifyIssuerSignature, verifyIssuerTrusted } from "../src/issuer-trust";
import { FORGED_SECP256K1_COMPACT } from "./fixtures/forged-secp256k1-credential";
import { PID_ISSUER_CA_UT_02_PEM } from "./fixtures/pid-issuer-ca-ut-02";

/**
 * P2-T09 (Option A, off-chain hemisphere): the gate verifies the holder signature + binding ON-chain;
 * the issuer's signature is verified OFF-chain (reproducible by anyone) and bridged on-chain by the
 * issuer-attestation PDA. `verifyIssuerSignature` is the integrity half — proof that the stored
 * SD-JWT VC was genuinely signed by the document-signer certificate it carries. Chaining that DS cert
 * to a Trusted-List root is the trust half (a later increment). Exercised against the REAL captured
 * EUDI PID fixture so it pins the actual issuer.eudiw.dev signature, not a synthetic one.
 */
interface EudiFixture {
  readonly holderSeed: string;
  readonly compact: string;
}
const FIXTURE_URL = new URL("./fixtures/eudi-sdjwt-vc.json", import.meta.url);
const fixture = JSON.parse(readFileSync(FIXTURE_URL, "utf8")) as EudiFixture;

/** Replace the issuer JWT (segment 0) of a compact SD-JWT VC, keeping the rest verbatim. */
function withIssuerJwt(compact: string, issuerJwt: string): string {
  const segments = compact.split("~");
  segments[0] = issuerJwt;
  return segments.join("~");
}

describe("verifyIssuerSignature: the issuer's signature over the real EUDI credential (P2-T09)", () => {
  it("verifies the issuer JWT against the embedded x5c document-signer cert", () => {
    const result = verifyIssuerSignature(fixture.compact);
    // The captured PID is signed by issuer.eudiw.dev's document signer (cf. ISSUE-0003: the cert SAN
    // is issuer.eudiw.dev while `iss` is backend.issuer.eudiw.dev — the off-chain trust check, not
    // this signature check, is where that mismatch matters).
    expect(result.iss).toBe("https://backend.issuer.eudiw.dev");
    expect(result.documentSigner.subject).toContain("PID DS - 01");
    expect(result.documentSigner.issuer).toContain("PID Issuer CA - UT 02");
    expect(result.documentSigner.sanList).toContain("DNS:issuer.eudiw.dev");
    // A stable 32-byte identifier for the document signer — the candidate id the off-chain→on-chain
    // bridge attests via `add_trusted_issuer` / `attest_holder` (P2-T06/T07).
    expect(result.documentSigner.certDerSha256).toHaveLength(32);
  });

  it("rejects a tampered issuer signature with the specific error", () => {
    const issuerJwt = fixture.compact.split("~")[0] ?? "";
    const [header, payload, signature] = issuerJwt.split(".");
    const sigBytes = Buffer.from(signature ?? "", "base64url");
    // Flip a high-order byte of r — stays in range, so ECDSA verification fails (not a parse error).
    sigBytes[10] = (sigBytes.at(10) ?? 0) ^ 0x01;
    const tampered = withIssuerJwt(
      fixture.compact,
      [header, payload, sigBytes.toString("base64url")].join("."),
    );
    expect(() => verifyIssuerSignature(tampered)).toThrow(IssuerTrustError);
    try {
      verifyIssuerSignature(tampered);
    } catch (error) {
      expect((error as IssuerTrustError).code).toBe("issuer_signature_invalid");
    }
  });

  it("rejects a credential whose issuer JWT carries no document-signer cert", () => {
    const issuerJwt = fixture.compact.split("~")[0] ?? "";
    const [header, payload, signature] = issuerJwt.split(".");
    const decodedHeader = JSON.parse(
      Buffer.from(header ?? "", "base64url").toString("utf8"),
    ) as Record<string, unknown>;
    delete decodedHeader["x5c"];
    const strippedHeader = Buffer.from(JSON.stringify(decodedHeader)).toString("base64url");
    const tampered = withIssuerJwt(fixture.compact, [strippedHeader, payload, signature].join("."));
    expect(() => verifyIssuerSignature(tampered)).toThrow(IssuerTrustError);
    try {
      verifyIssuerSignature(tampered);
    } catch (error) {
      expect((error as IssuerTrustError).code).toBe("missing_document_signer");
    }
  });

  it("rejects a non-P256 (secp256k1) document-signer key with the specific error", () => {
    // A holder-forged credential: self-signed with a secp256k1 key (NOT P-256) under an
    // attacker-chosen `iss`, advertising alg:ES256. Its 64-byte signature self-verifies, so only
    // pinning the curve to P-256 rejects it. BOTH APIs must reject it before returning any `iss`,
    // and the curve check precedes the trust-chain check (empty anchors here still reject on curve).
    for (const attempt of [
      (): unknown => verifyIssuerSignature(FORGED_SECP256K1_COMPACT),
      (): unknown => verifyIssuerTrusted(FORGED_SECP256K1_COMPACT, { trustAnchorsPem: [] }),
    ]) {
      let caught: unknown;
      try {
        attempt();
      } catch (error) {
        caught = error;
      }
      expect(caught).toBeInstanceOf(IssuerTrustError);
      expect((caught as IssuerTrustError).code).toBe("unsupported_issuer_key");
    }
  });
});

// The eIDAS Trusted-List anchor for the PoC: the EUDI reference "PID Issuer CA - UT 02" (the CA that
// signs the PID document signer). Provenance + re-fetch instructions live in the fixture module.
const TRUSTED_CA_PEM = PID_ISSUER_CA_UT_02_PEM;
// A fixed instant inside the document signer's validity window (2025-04-10 … 2026-07-04), so the
// validity check is deterministic rather than dependent on the wall clock.
const WITHIN_VALIDITY = new Date("2026-06-01T00:00:00Z");

/** The credential's own document-signer cert as PEM — a valid cert that is NOT a trusted root. */
function documentSignerPem(compact: string): string {
  const issuerJwt = compact.split("~")[0] ?? "";
  const headerSegment = issuerJwt.split(".")[0] ?? "";
  const header = JSON.parse(Buffer.from(headerSegment, "base64url").toString("utf8")) as {
    x5c?: readonly string[];
  };
  return new X509Certificate(Buffer.from(header.x5c?.[0] ?? "", "base64")).toString();
}

describe("verifyIssuerTrusted: chain the document signer to the eIDAS Trusted-List root (P2-T09)", () => {
  it("accepts the real credential when the document signer chains to the bundled PID Issuer CA", () => {
    const result = verifyIssuerTrusted(fixture.compact, {
      trustAnchorsPem: [TRUSTED_CA_PEM],
      now: WITHIN_VALIDITY,
    });
    expect(result.iss).toBe("https://backend.issuer.eudiw.dev");
    expect(result.trustedRootSubject).toContain("PID Issuer CA - UT 02");
    expect(result.documentSigner.certDerSha256).toHaveLength(32);
    // The on-chain issuer id = SHA-256 of the trusted CA-root cert DER (the bridge's `add_trusted_issuer`
    // key), keyed on the stable CA root rather than the rotating document signer (user decision 2026-06-24).
    const expectedIssuerId = new Uint8Array(
      createHash("sha256").update(new X509Certificate(TRUSTED_CA_PEM).raw).digest(),
    );
    expect(result.trustedRootCertDerSha256).toEqual(expectedIssuerId);
  });

  it("rejects an issuer that chains to no trusted root", () => {
    // No anchors configured, and the credential's own DS cert is not a trusted root (it did not issue
    // itself) — both must fail closed with the SPECIFIC `untrusted_issuer`, never a soft pass.
    for (const trustAnchorsPem of [[], [documentSignerPem(fixture.compact)]]) {
      let caught: unknown;
      try {
        verifyIssuerTrusted(fixture.compact, { trustAnchorsPem, now: WITHIN_VALIDITY });
      } catch (error) {
        caught = error;
      }
      expect(caught).toBeInstanceOf(IssuerTrustError);
      expect((caught as IssuerTrustError).code).toBe("untrusted_issuer");
    }
  });

  it("rejects a document signer evaluated outside its validity window", () => {
    // The DS cert expires 2026-07-04; evaluating after that must fail closed with the specific error
    // even though the signature and the trust chain are otherwise valid.
    const afterExpiry = new Date("2027-01-01T00:00:00Z");
    let caught: unknown;
    try {
      verifyIssuerTrusted(fixture.compact, { trustAnchorsPem: [TRUSTED_CA_PEM], now: afterExpiry });
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(IssuerTrustError);
    expect((caught as IssuerTrustError).code).toBe("issuer_certificate_expired");
  });
});
