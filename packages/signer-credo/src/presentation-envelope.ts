import { sha256 } from "@noble/hashes/sha2.js";

import type { ProofEnvelope } from "@eudi/proof-core";

import { normalizeLowS } from "./credo-signer";
import { holderBindingKey, holderBindingKeyUncompressed } from "./holder-binding";
import { extractKbJwt } from "./kb-jwt";

/** Options for {@link presentationToEnvelope}. */
export interface PresentationToEnvelopeOptions {
  /**
   * Unix-seconds expiry the gate enforces against its clock (condition 6). It MUST equal the
   * `expiry` that was folded into the commitment the holder signed as the KB-JWT `nonce`, or the
   * on-chain re-derivation (condition 2) will not match.
   */
  readonly expiry: number;
}

/**
 * Pack an ALREADY-CAPTURED compact SD-JWT VC presentation into a chain-agnostic
 * {@link ProofEnvelope} — no live holder required.
 *
 * `CredoSigner` produces an envelope by signing a fresh presentation in-process; a real phone wallet
 * instead signs on-device and we only ever see the resulting `<issuer-jwt>~<disclosure>…~<kb-jwt>`
 * string (captured from the verifier's wallet response). This function recovers the same envelope
 * from that string: the signed bytes are the KB-JWT signing input, the signing key is the
 * credential's `cnf` device key (the only key whose signature the verifier would have accepted), and
 * the signature is low-S-normalized for the SIMD-0075 precompile (validity-preserving). So the swap
 * seam holds at the envelope boundary — a phone-captured presentation and a Credo one yield the same
 * {@link ProofEnvelope} shape and gate identically.
 *
 * @param compactSdJwtVc - the compact presentation ending in a KB-JWT (the captured `vp_token` entry).
 * @param options - the commitment-bound {@link PresentationToEnvelopeOptions.expiry}.
 * @returns the {@link ProofEnvelope} the chain adapter submits.
 */
export function presentationToEnvelope(
  compactSdJwtVc: string,
  options: PresentationToEnvelopeOptions,
): ProofEnvelope {
  const kbJwt = extractKbJwt(compactSdJwtVc);
  const rawMessage = kbJwt.signingInput;
  return {
    rawMessage,
    digest: sha256(rawMessage),
    pubkeyCompressed: holderBindingKey(compactSdJwtVc),
    pubkeyUncompressed: holderBindingKeyUncompressed(compactSdJwtVc),
    signature: normalizeLowS(kbJwt.signature),
    expiry: options.expiry,
  };
}
