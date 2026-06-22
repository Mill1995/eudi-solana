import type { IPresentationFrame } from "@credo-ts/core";

import type { CredoHolder } from "./credo-holder";

/** Inputs to {@link presentOverChallenge}. */
export interface PresentOverChallengeOptions {
  /** The holder whose P-256 device key signs the KB-JWT (resolved via `holder.keyId`). */
  readonly holder: CredoHolder;
  /** The compact SD-JWT VC to present (e.g. a stored issuer.eudiw.dev PID). */
  readonly compactSdJwtVc: string;
  /**
   * The OpenID4VP `nonce` — the base64url-nopad binding commitment the wallet copies
   * verbatim into its KB-JWT. Carries the folded Solana account + action + freshness +
   * expiry (see `@eudi/proof-core` `deriveCommitment`).
   */
  readonly challenge: string;
  /** The verifier the presentation is bound to (KB-JWT `aud`). */
  readonly audience: string;
  /** KB-JWT issued-at, in unix seconds. */
  readonly issuedAt: number;
  /**
   * Which claims to selectively disclose (e.g. `{ family_name: true, given_name: true }`).
   * Defaults to `{}` — no disclosures, a bare binding proof the on-chain gate accepts. A live
   * verifier flow discloses the claims its DCQL query requests; the disclosures shown are what
   * `sd_hash` seals (see {@link recomputeSdHash}).
   */
  readonly presentationFrame?: IPresentationFrame;
}

/**
 * Present a stored SD-JWT VC over a binding challenge, producing a compact presentation whose
 * KB-JWT `nonce` is exactly the given commitment.
 *
 * The holder's P-256 device key signs the KB-JWT, so the commitment is cryptographically bound to
 * the key the credential's `cnf` attests — this is the binding the on-chain gate re-derives and
 * verifies, and the core of the Phase-1 `CredoSigner.produceProof`.
 *
 * @param options - The holder, the credential, and the OpenID4VP verifier metadata.
 * @returns The compact SD-JWT VC presentation ending in the commitment-bearing KB-JWT.
 */
export function presentOverChallenge(options: PresentOverChallengeOptions): Promise<string> {
  const { holder, compactSdJwtVc, challenge, audience, issuedAt } = options;
  const sdJwtVc = holder.agent.sdJwtVc.fromCompact(compactSdJwtVc);
  // present() signs the KB-JWT with the key it resolves from `kmsKeyId`; point it at the device
  // key's Askar id so the holder (not an issuer fingerprint Askar never stored) signs.
  sdJwtVc.kmsKeyId = holder.keyId;
  return holder.agent.sdJwtVc.present({
    sdJwtVc,
    presentationFrame: options.presentationFrame ?? {},
    verifierMetadata: { audience, nonce: challenge, issuedAt },
  });
}
