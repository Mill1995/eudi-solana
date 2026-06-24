import { X509Certificate, verify as verifyEcdsaSignature } from "node:crypto";

import { sha256 } from "@noble/hashes/sha2.js";

/**
 * The off-chain hemisphere of the Option-A trust model (see the design note, "Option A splits the
 * work honestly"). The gate verifies the holder signature + binding ON-chain; the issuer's signature,
 * its rooting in a trusted issuer, and revocation are verified OFF-chain — reproducible by anyone
 * against the eIDAS Trusted List — and bridged on-chain by the issuer-attestation PDA (P2-T06/T07).
 *
 * `verifyIssuerSignature` is the integrity half: proof that a stored SD-JWT VC was genuinely signed
 * by the document-signer (DS) certificate it carries in its issuer JWT's `x5c` header. It needs no
 * trust anchor — it only establishes that the credential is internally consistent and surfaces the DS
 * cert identity. Chaining that DS cert to a Trusted-List root (the trust decision) is a separate step;
 * revocation is the one irreducibly-live bit (design: "the one irreducible off-chain bit: revocation")
 * and is checked at presentation time, not over an offline credential.
 *
 * The PoC verifies the issuer OFF-chain precisely so it never has to trust the wallet's in-wallet
 * verification — which is why ISSUE-0003 (Credo rejecting issuer.eudiw.dev's cert SAN ≠ `iss`) does
 * not block receiving the credential: trust is established here, off-chain, then attested on-chain.
 */

/** A failure of off-chain issuer verification, carrying a stable `code` for tests to assert. */
export class IssuerTrustError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "IssuerTrustError";
    this.code = code;
  }
}

/** The document-signer certificate that signed an SD-JWT VC, as needed for the off-chain trust check. */
export interface DocumentSigner {
  /** The DS cert subject DN (e.g. `CN=PID DS - 01, O=…, C=UT`). */
  readonly subject: string;
  /** The DS cert issuer DN — the CA that must chain to a Trusted-List root (e.g. `CN=PID Issuer CA …`). */
  readonly issuer: string;
  /** The DS cert Subject Alternative Names (e.g. `["DNS:issuer.eudiw.dev"]`); empty if none. */
  readonly sanList: readonly string[];
  /** SHA-256 of the DS cert DER — a stable 32-byte id for the off-chain→on-chain attestation bridge. */
  readonly certDerSha256: Uint8Array;
  /** The DS cert validity window (RFC 5280 notBefore/notAfter), for the trust-step expiry check. */
  readonly validityNotBefore: string;
  readonly validityNotAfter: string;
}

/** The result of verifying an SD-JWT VC's issuer signature: the `iss` claim and the DS cert identity. */
export interface IssuerSignatureResult {
  /** The credential's `iss` claim (e.g. `https://backend.issuer.eudiw.dev`). */
  readonly iss: string;
  /** The document-signer certificate the issuer signature verified against. */
  readonly documentSigner: DocumentSigner;
}

/** Inputs to {@link verifyIssuerTrusted}: the Trusted-List anchors and the validity-window instant. */
export interface IssuerTrustOptions {
  /**
   * PEM-encoded trusted root/CA certificates — the eIDAS Trusted List anchors for this deployment
   * (for the PoC, the EUDI reference PID Issuer CA). The document signer must chain to one of these.
   */
  readonly trustAnchorsPem: readonly string[];
  /** Instant to evaluate the DS cert validity window against; defaults to the current time. */
  readonly now?: Date;
}

/** Full off-chain issuer verification: a verified signature PLUS the trusted root it chained to. */
export interface IssuerTrustResult extends IssuerSignatureResult {
  /** Subject DN of the Trusted-List root (CA) the document signer chained to. */
  readonly trustedRootSubject: string;
  /**
   * SHA-256 of the trusted root (CA) certificate's DER — the stable 32-byte on-chain **issuer id**
   * the off-chain→on-chain bridge attests via `add_trusted_issuer` / `attest_holder` (P2-T06/T07).
   * Keyed on the CA root (not the document signer, which rotates) so the attestation — and the F3
   * revocation cascade — survives DS-cert rotation (user decision 2026-06-24).
   */
  readonly trustedRootCertDerSha256: Uint8Array;
}

/** P-256 ECDSA JOSE signature length in bytes (raw `r ‖ s`). */
const ES256_SIGNATURE_BYTES = 64;

function decodeJsonSegment(segment: string, what: string): Record<string, unknown> {
  let json: unknown;
  try {
    json = JSON.parse(Buffer.from(segment, "base64url").toString("utf8"));
  } catch {
    throw new IssuerTrustError("malformed_issuer_jwt", `issuer JWT ${what} is not base64url JSON`);
  }
  if (typeof json !== "object" || json === null) {
    throw new IssuerTrustError("malformed_issuer_jwt", `issuer JWT ${what} is not a JSON object`);
  }
  return json as Record<string, unknown>;
}

/** Assert a document-signer key is EC P-256 (`prime256v1`) — the only curve ES256 (RFC 7518) allows.
 * Without this, the ES256 verification (which never reads the header `alg`) would also accept a
 * signature from a different 256-bit curve (e.g. secp256k1), letting a holder forge a self-signed
 * credential under any `iss`. Pinning the curve closes that, independently of the trust-chain step. */
function assertEs256DocumentSigner(cert: X509Certificate): void {
  const key = cert.publicKey;
  if (key.asymmetricKeyType !== "ec" || key.asymmetricKeyDetails?.namedCurve !== "prime256v1") {
    throw new IssuerTrustError(
      "unsupported_issuer_key",
      "document-signer key is not an ES256 / P-256 (prime256v1) key",
    );
  }
}

function documentSignerCert(header: Record<string, unknown>): X509Certificate {
  // Only x5c[0] (the leaf document signer) is read; the trust anchor is supplied separately. An
  // issuer that ships intermediate CAs in x5c[1..] (the EUDI PID does not) is unsupported — a
  // fail-CLOSED gap (such a DS would be rejected as untrusted_issuer), not a bypass.
  const x5c = header["x5c"];
  if (!Array.isArray(x5c) || typeof x5c[0] !== "string" || x5c[0] === "") {
    throw new IssuerTrustError(
      "missing_document_signer",
      "issuer JWT header has no x5c document-signer certificate",
    );
  }
  let cert: X509Certificate;
  try {
    // x5c entries are standard base64 (not base64url) DER per RFC 7515.
    cert = new X509Certificate(Buffer.from(x5c[0], "base64"));
  } catch {
    throw new IssuerTrustError("malformed_document_signer", "x5c[0] is not a valid certificate");
  }
  assertEs256DocumentSigner(cert);
  return cert;
}

/** Split a compact SD-JWT VC's issuer JWT (segment 0) into its `[header, payload, signature]` parts. */
function issuerJwtSegments(compactSdJwtVc: string): [string, string, string] {
  const issuerJwt = compactSdJwtVc.split("~")[0];
  if (issuerJwt === undefined || issuerJwt === "") {
    throw new IssuerTrustError(
      "malformed_issuer_jwt",
      "compact SD-JWT VC has no issuer JWT segment",
    );
  }
  const [header, payload, signature] = issuerJwt.split(".");
  if (header === undefined || payload === undefined || signature === undefined) {
    throw new IssuerTrustError("malformed_issuer_jwt", "issuer JWT is not a compact JWS");
  }
  return [header, payload, signature];
}

/** Assert the issuer JWT's ES256 signature verifies against `cert` (the x5c document signer). */
function assertIssuerSignature(
  headerSegment: string,
  payloadSegment: string,
  signatureSegment: string,
  cert: X509Certificate,
): void {
  const signature = Buffer.from(signatureSegment, "base64url");
  if (signature.length !== ES256_SIGNATURE_BYTES) {
    throw new IssuerTrustError(
      "issuer_signature_invalid",
      `issuer signature must be ${ES256_SIGNATURE_BYTES} bytes (ES256 r‖s), got ${signature.length}`,
    );
  }
  const verified = verifyEcdsaSignature(
    "sha256",
    Buffer.from(`${headerSegment}.${payloadSegment}`),
    { key: cert.publicKey, dsaEncoding: "ieee-p1363" },
    signature,
  );
  if (!verified) {
    throw new IssuerTrustError(
      "issuer_signature_invalid",
      "issuer JWT signature does not verify against the x5c document-signer certificate",
    );
  }
}

/** Read the `iss` claim from a verified issuer JWT payload segment, failing closed if absent. */
function readIssuerClaim(payloadSegment: string): string {
  const payload = decodeJsonSegment(payloadSegment, "payload");
  const iss = payload["iss"];
  if (typeof iss !== "string" || iss === "") {
    throw new IssuerTrustError("missing_iss", "issuer JWT payload has no string `iss` claim");
  }
  return iss;
}

/** Summarize the document-signer certificate for the off-chain trust decision + on-chain bridge. */
function describeDocumentSigner(cert: X509Certificate): DocumentSigner {
  const sanList =
    cert.subjectAltName === undefined
      ? []
      : cert.subjectAltName.split(",").map((entry) => entry.trim());
  return {
    subject: cert.subject.replaceAll("\n", ", "),
    issuer: cert.issuer.replaceAll("\n", ", "),
    sanList,
    certDerSha256: sha256(new Uint8Array(cert.raw)),
    validityNotBefore: cert.validFrom,
    validityNotAfter: cert.validTo,
  };
}

/**
 * Verify that a compact SD-JWT VC was signed by the document-signer certificate in its issuer JWT's
 * `x5c` header.
 *
 * The issuer JWT is segment 0 of the `~`-joined presentation/credential; its signing input is
 * `base64url(header).base64url(payload)` and its ES256 signature is the raw `r ‖ s` (JOSE) form. The
 * signature is checked BEFORE the payload is trusted, so a forged credential is rejected before its
 * `iss` is read.
 *
 * @param compactSdJwtVc - a compact `<issuer-jwt>~<disclosure>…~` SD-JWT VC (presentation or stored).
 * @returns the verified `iss` and the document-signer certificate identity.
 * @throws {IssuerTrustError} `missing_document_signer` / `malformed_*` on structural problems,
 *   `issuer_signature_invalid` when the signature does not verify, `missing_iss` when the payload
 *   carries no string `iss`.
 */
export function verifyIssuerSignature(compactSdJwtVc: string): IssuerSignatureResult {
  const { cert, iss } = verifyAndExtract(compactSdJwtVc);
  return { iss, documentSigner: describeDocumentSigner(cert) };
}

/** Verify the issuer signature and return the document-signer certificate object + the `iss` claim. */
function verifyAndExtract(compactSdJwtVc: string): { cert: X509Certificate; iss: string } {
  const [headerSegment, payloadSegment, signatureSegment] = issuerJwtSegments(compactSdJwtVc);
  const cert = documentSignerCert(decodeJsonSegment(headerSegment, "header"));
  assertIssuerSignature(headerSegment, payloadSegment, signatureSegment, cert);
  return { cert, iss: readIssuerClaim(payloadSegment) };
}

/** Assert the document-signer cert is within its validity window at `now`, failing closed otherwise. */
function assertWithinValidity(cert: X509Certificate, now: Date): void {
  if (now < cert.validFromDate || now > cert.validToDate) {
    throw new IssuerTrustError(
      "issuer_certificate_expired",
      `document-signer certificate is outside its validity window (${cert.validFrom} … ${cert.validTo})`,
    );
  }
}

/** Find the trust anchor that issued `cert` (DN match AND signature verifies), or fail closed.
 *
 * `checkIssued` matches issuer DN / authority-key-id; `cert.verify(anchor.publicKey)` checks the
 * anchor's actual signature over `cert` — both are required (DN match alone is not cryptographic).
 * The anchors are TRUSTED deployment config (the eIDAS Trusted List), so they are not themselves
 * re-validated here for CA basic-constraints or their own validity window; supplying a non-CA or
 * expired anchor is a deployment error, not an attacker input. */
function trustedRootOf(cert: X509Certificate, trustAnchorsPem: readonly string[]): X509Certificate {
  for (const pem of trustAnchorsPem) {
    let anchor: X509Certificate;
    try {
      anchor = new X509Certificate(pem);
    } catch {
      continue;
    }
    if (cert.checkIssued(anchor) && cert.verify(anchor.publicKey)) {
      return anchor;
    }
  }
  throw new IssuerTrustError(
    "untrusted_issuer",
    "document signer does not chain to any trusted root (eIDAS Trusted List)",
  );
}

/**
 * Fully verify an SD-JWT VC's issuer off-chain (Option A): the issuer signature is genuine, the
 * document-signer certificate chains to a Trusted-List root, and that certificate is within its
 * validity window. This is the reproducible-by-anyone trust decision the orchestrator makes before
 * bridging "this holder is rooted in a trusted issuer" on-chain (`add_trusted_issuer`/`attest_holder`,
 * P2-T06/T07).
 *
 * Revocation — "is this credential still valid right now?" — is the one irreducibly-live bit (design:
 * "the one irreducible off-chain bit: revocation") and is NOT checked here; it is a presentation-time
 * concern against the issuer's CRL (the DS cert carries a `preprod.pki.eudiw.dev` CRL distribution
 * point), out of scope for verifying a stored credential.
 *
 * @param compactSdJwtVc - a compact `<issuer-jwt>~<disclosure>…~` SD-JWT VC.
 * @param options - the Trusted-List anchors and the validity-window instant.
 * @returns the verified `iss`, the document-signer identity, and the trusted root it chained to.
 * @throws {IssuerTrustError} as {@link verifyIssuerSignature}, plus `issuer_certificate_expired`
 *   (outside the validity window) and `untrusted_issuer` (no anchor chains to the signer).
 */
export function verifyIssuerTrusted(
  compactSdJwtVc: string,
  options: IssuerTrustOptions,
): IssuerTrustResult {
  const { cert, iss } = verifyAndExtract(compactSdJwtVc);
  assertWithinValidity(cert, options.now ?? new Date());
  const root = trustedRootOf(cert, options.trustAnchorsPem);
  return {
    iss,
    documentSigner: describeDocumentSigner(cert),
    trustedRootSubject: root.subject.replaceAll("\n", ", "),
    trustedRootCertDerSha256: sha256(new Uint8Array(root.raw)),
  };
}
