import { IssuerTrustError } from "./issuer-trust";

/**
 * Extract the holder's device-binding public key from a received SD-JWT VC — the issuer JWT's
 * `cnf.jwk` — as the 33-byte SEC1-compressed P-256 point the Solana gate hashes into the
 * holder-binding PDA seed.
 *
 * This is the key the issuer bound to the credential and the key the holder signs the KB-JWT with, so
 * `SHA-256(this key)` (via `@eudi/adapter-solana`'s `holderKeyHash`, identical to the on-chain
 * `eudi_gate::issuer::holder_key_hash`) is exactly what `attest_holder` must record — the holder half
 * of the off-chain→on-chain bridge (Option A, P2-T09). It re-uses no signature state: the cnf is read
 * from the (verified-elsewhere) credential, so this is pure structural extraction.
 */

/** SEC1-compressed P-256 point length (the holder-binding PDA seed input). */
const COMPRESSED_P256_BYTES = 33;
/** Length of a single P-256 affine coordinate (`x` or `y`) in bytes. */
const P256_COORDINATE_BYTES = 32;

/** Decode the issuer JWT (segment 0) payload of a compact SD-JWT VC to a JSON object, failing closed. */
function issuerJwtPayload(compactSdJwtVc: string): Record<string, unknown> {
  const issuerJwt = compactSdJwtVc.split("~")[0];
  const payloadSegment = issuerJwt === undefined ? undefined : issuerJwt.split(".")[1];
  if (payloadSegment === undefined || payloadSegment === "") {
    throw new IssuerTrustError(
      "malformed_holder_binding",
      "compact SD-JWT VC has no issuer JWT payload segment",
    );
  }
  let json: unknown;
  try {
    json = JSON.parse(Buffer.from(payloadSegment, "base64url").toString("utf8"));
  } catch {
    throw new IssuerTrustError(
      "malformed_holder_binding",
      "issuer JWT payload is not base64url JSON",
    );
  }
  if (typeof json !== "object" || json === null) {
    throw new IssuerTrustError(
      "malformed_holder_binding",
      "issuer JWT payload is not a JSON object",
    );
  }
  return json as Record<string, unknown>;
}

/** Read the EC P-256 confirmation JWK (`cnf.jwk`) the issuer bound as the holder key, failing closed. */
function readConfirmationJwk(payload: Record<string, unknown>): Record<string, unknown> {
  const cnf = payload["cnf"];
  const jwk =
    typeof cnf === "object" && cnf !== null ? (cnf as Record<string, unknown>)["jwk"] : undefined;
  if (typeof jwk !== "object" || jwk === null) {
    throw new IssuerTrustError("missing_holder_binding", "issuer JWT has no `cnf.jwk` holder key");
  }
  const key = jwk as Record<string, unknown>;
  if (key["kty"] !== "EC" || key["crv"] !== "P-256") {
    throw new IssuerTrustError(
      "unsupported_holder_key",
      "`cnf.jwk` holder key is not an EC P-256 key",
    );
  }
  return key;
}

/** Decode a base64url P-256 affine coordinate to exactly 32 bytes, failing closed otherwise. */
function decodeCoordinate(value: unknown, name: string): Uint8Array {
  if (typeof value !== "string") {
    throw new IssuerTrustError("malformed_holder_binding", `\`cnf.jwk.${name}\` is not a string`);
  }
  const bytes = new Uint8Array(Buffer.from(value, "base64url"));
  if (bytes.length !== P256_COORDINATE_BYTES) {
    throw new IssuerTrustError(
      "malformed_holder_binding",
      `\`cnf.jwk.${name}\` must be ${P256_COORDINATE_BYTES} bytes, got ${bytes.length}`,
    );
  }
  return bytes;
}

/**
 * The holder's `cnf` device key as a 33-byte SEC1-compressed P-256 point: `0x02`/`0x03` (by the `y`
 * parity) followed by the 32-byte `x`.
 *
 * @param compactSdJwtVc - a compact `<issuer-jwt>~<disclosure>…~` SD-JWT VC.
 * @returns the 33-byte SEC1-compressed P-256 holder key.
 * @throws {IssuerTrustError} `missing_holder_binding` / `unsupported_holder_key` /
 *   `malformed_holder_binding` when `cnf.jwk` is absent, not EC P-256, or has bad coordinates.
 */
export function holderBindingKey(compactSdJwtVc: string): Uint8Array {
  const jwk = readConfirmationJwk(issuerJwtPayload(compactSdJwtVc));
  const x = decodeCoordinate(jwk["x"], "x");
  const y = decodeCoordinate(jwk["y"], "y");
  const compressed = new Uint8Array(COMPRESSED_P256_BYTES);
  compressed[0] = ((y[P256_COORDINATE_BYTES - 1] ?? 0) & 1) === 1 ? 0x03 : 0x02;
  compressed.set(x, 1);
  return compressed;
}

/**
 * The holder's `cnf` device key as the 64-byte uncompressed P-256 point `x ‖ y` (no `0x04` prefix) —
 * the encoding the {@link import("@eudi/proof-core").ProofEnvelope} carries for an EVM P-256
 * precompile. The coordinates are read straight from the `cnf.jwk`, so no curve decompression is
 * needed; it is the same key {@link holderBindingKey} compresses.
 *
 * @param compactSdJwtVc - a compact `<issuer-jwt>~<disclosure>…~` SD-JWT VC.
 * @returns the 64-byte uncompressed P-256 holder key (`x ‖ y`).
 * @throws {IssuerTrustError} when `cnf.jwk` is absent, not EC P-256, or has bad coordinates.
 */
export function holderBindingKeyUncompressed(compactSdJwtVc: string): Uint8Array {
  const jwk = readConfirmationJwk(issuerJwtPayload(compactSdJwtVc));
  const x = decodeCoordinate(jwk["x"], "x");
  const y = decodeCoordinate(jwk["y"], "y");
  const uncompressed = new Uint8Array(P256_COORDINATE_BYTES * 2);
  uncompressed.set(x, 0);
  uncompressed.set(y, P256_COORDINATE_BYTES);
  return uncompressed;
}
