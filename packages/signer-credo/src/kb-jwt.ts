/**
 * Parse the Key-Binding JWT out of an SD-JWT VC compact presentation.
 *
 * The presentation is `<issuer-jwt>~<disclosure>~...~<kb-jwt>`; the KB-JWT is the final
 * tilde-separated segment, itself a compact JWS `base64url(header).base64url(payload).base64url(sig)`.
 * Downstream (P1-T04 on) the {@link signingInput} bytes become the `ProofEnvelope.rawMessage` the
 * Solana secp256r1 precompile verifies, and {@link signature} is the raw 64-byte `r || s` (which a
 * later step low-S-normalizes for the precompile).
 */

/** The KB-JWT JOSE header (`typ` is the SD-JWT VC key-binding constant `kb+jwt`). */
export interface KbJwtHeader {
  readonly alg: string;
  readonly typ: string;
}

/** The KB-JWT payload claims, per SD-JWT VC. */
export interface KbJwtPayload {
  readonly nonce: string;
  readonly aud: string;
  readonly iat: number;
  readonly sd_hash: string;
}

/** A decoded KB-JWT: its claims plus the exact bytes that were signed and the raw signature. */
export interface KbJwt {
  readonly header: KbJwtHeader;
  readonly payload: KbJwtPayload;
  /** ASCII bytes of `base64url(header).base64url(payload)` — the JWS signing input. */
  readonly signingInput: Uint8Array;
  /** Raw 64-byte `r || s` ECDSA signature (not DER), as emitted by Askar. */
  readonly signature: Uint8Array;
}

function decodeJsonSegment<T>(segment: string): T {
  return JSON.parse(Buffer.from(segment, "base64url").toString("utf8")) as T;
}

/**
 * Extract and decode the KB-JWT from an SD-JWT VC compact presentation.
 *
 * @param presentation - The compact SD-JWT VC presentation string ending in a KB-JWT.
 * @returns The decoded {@link KbJwt}.
 * @throws If the presentation carries no KB-JWT or it is not a 3-segment compact JWS.
 */
export function extractKbJwt(presentation: string): KbJwt {
  const kbJwt = presentation.split("~").pop();
  if (kbJwt === undefined || kbJwt === "") {
    throw new Error("SD-JWT VC presentation carries no KB-JWT (empty trailing segment)");
  }
  const [headerB64, payloadB64, signatureB64, ...rest] = kbJwt.split(".");
  if (
    headerB64 === undefined ||
    payloadB64 === undefined ||
    signatureB64 === undefined ||
    rest.length > 0
  ) {
    throw new Error("KB-JWT is not a compact JWS of the form header.payload.signature");
  }
  return {
    header: decodeJsonSegment<KbJwtHeader>(headerB64),
    payload: decodeJsonSegment<KbJwtPayload>(payloadB64),
    signingInput: new TextEncoder().encode(`${headerB64}.${payloadB64}`),
    signature: new Uint8Array(Buffer.from(signatureB64, "base64url")),
  };
}
