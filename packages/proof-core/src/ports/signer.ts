import type { ProofEnvelope } from "@eudi/proof-core/domain/proof-envelope";

/**
 * The single seam that makes the identity signer swappable across phases without
 * rewriting tests: a hand-rolled ES256 mock (Phase 0) → a real EUDI wallet library
 * (Credo, Phase 1) → a real phone wallet (Phase 4) all implement this one method.
 *
 * Every implementation is held to the SAME contract suite
 * (`@eudi/signer-contract`), so swapping a signer is a configuration change, not a
 * test rewrite.
 */
export interface ProofSigner {
  /**
   * Produce a proof over the given challenge (the OpenID4VP `nonce` string the wallet
   * copies verbatim into its KB-JWT).
   *
   * @param challenge - the base64url-nopad commitment string to sign over.
   * @returns the chain-agnostic {@link ProofEnvelope}.
   */
  produceProof(challenge: string): Promise<ProofEnvelope>;
}
