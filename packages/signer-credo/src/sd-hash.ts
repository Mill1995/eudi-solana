import { sha256 } from "@noble/hashes/sha2.js";

/**
 * Recompute the SD-JWT VC `sd_hash` over a compact presentation, per
 * draft-ietf-oauth-selective-disclosure-jwt §4.3.1: the digest binds the KB-JWT to the exact
 * issuer-signed JWT plus the set of disclosures shown. The hashed input is the presentation up to
 * AND INCLUDING the final `~` that precedes the KB-JWT (the KB-JWT segment itself excluded), so for
 * a zero-disclosure presentation it is `<issuer-jwt>~` and for an N-disclosure one it is
 * `<issuer-jwt>~<disclosure_1>~…~<disclosure_N>~`.
 *
 * This is the off-chain integrity check the verifier performs (ADR-0006); the on-chain gate never
 * recomputes it. Exported so the e2e — and any verifier-side parity check — can prove `sd_hash`
 * matches the disclosures shown, using the default `sha-256` algorithm SD-JWT VC mandates.
 *
 * @param presentation - A compact `<issuer-jwt>~<disclosure>…~<kb-jwt>` SD-JWT VC presentation.
 * @returns The base64url-nopad `sd_hash` value the presentation's KB-JWT should carry.
 * @throws If the presentation has no non-empty KB-JWT segment after the final `~` (mirroring
 *   {@link extractKbJwt}, which rejects the same empty trailing segment).
 */
export function recomputeSdHash(presentation: string): string {
  const lastTilde = presentation.lastIndexOf("~");
  if (lastTilde === -1 || lastTilde === presentation.length - 1) {
    throw new Error("SD-JWT VC presentation has no KB-JWT segment after the final '~'");
  }
  const hashedPrefix = presentation.slice(0, lastTilde + 1);
  const digest = sha256(new TextEncoder().encode(hashedPrefix));
  return Buffer.from(digest).toString("base64url");
}
