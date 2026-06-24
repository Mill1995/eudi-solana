import { p256 } from "@noble/curves/nist.js";
import { sha256 } from "@noble/hashes/sha2.js";

import type { ProofEnvelope, ProofSigner } from "@eudi/proof-core";

import type { CredoHolder } from "./credo-holder";
import { extractKbJwt } from "./kb-jwt";
import { presentOverChallenge } from "./present";

/** Default proof validity window (seconds) when none is configured. */
const DEFAULT_VALIDITY_SECONDS = 300;

/** Options for {@link CredoSigner}. */
export interface CredoSignerOptions {
  /** An initialized holder whose P-256 device key signs the KB-JWT. */
  readonly holder: CredoHolder;
  /** The stored credential to present (e.g. the real issuer.eudiw.dev PID, as a compact string). */
  readonly compactSdJwtVc: string;
  /** The OpenID4VP verifier the presentation is bound to (KB-JWT `aud`). */
  readonly audience: string;
  /** How far ahead the reported `expiry` sits; defaults to {@link DEFAULT_VALIDITY_SECONDS}. */
  readonly validitySeconds?: number;
  /**
   * KB-JWT `iat` (unix seconds); defaults to the current wall-clock time. Override to bind the proof
   * to a different clock — e.g. a real-validator e2e derives it from the on-chain `Clock` sysvar,
   * which can lag wall-time, so the gate's `iat ≤ now` check (condition 6) holds.
   */
  readonly issuedAt?: number;
}

/**
 * The real EUDI-wallet {@link ProofSigner}: a Credo holder presents a stored SD-JWT VC over the
 * challenge, and the resulting KB-JWT is packed into a chain-agnostic {@link ProofEnvelope}. It
 * satisfies the SAME `@eudi/signer-contract` suite as the Phase-0 mock, so swapping the mock for a
 * real wallet is a configuration change, not a test rewrite.
 *
 * Unlike the mock (which signs the challenge bytes directly), the wallet signs a KB-JWT whose
 * `nonce` claim carries the challenge — so `rawMessage` is the KB-JWT signing input, not the bare
 * challenge. Askar/RustCrypto p256 emits high-S roughly half the time and SIMD-0075 rejects it, so
 * the signature is low-S-normalized (`s := n − s`, validity-preserving) before packing.
 */
export class CredoSigner implements ProofSigner {
  readonly #holder: CredoHolder;
  readonly #compactSdJwtVc: string;
  readonly #audience: string;
  readonly #validitySeconds: number;
  readonly #issuedAt: number | undefined;

  constructor(options: CredoSignerOptions) {
    this.#holder = options.holder;
    this.#compactSdJwtVc = options.compactSdJwtVc;
    this.#audience = options.audience;
    this.#validitySeconds = options.validitySeconds ?? DEFAULT_VALIDITY_SECONDS;
    this.#issuedAt = options.issuedAt;
  }

  async produceProof(challenge: string): Promise<ProofEnvelope> {
    const issuedAt = this.#issuedAt ?? Math.floor(Date.now() / 1000);
    const presentation = await presentOverChallenge({
      holder: this.#holder,
      compactSdJwtVc: this.#compactSdJwtVc,
      challenge,
      audience: this.#audience,
      issuedAt,
    });
    const kbJwt = extractKbJwt(presentation);
    const rawMessage = kbJwt.signingInput;
    return {
      rawMessage,
      digest: sha256(rawMessage),
      pubkeyCompressed: this.#holder.publicKeyCompressed,
      pubkeyUncompressed: this.#holder.publicKeyUncompressed,
      signature: normalizeLowS(kbJwt.signature),
      expiry: issuedAt + this.#validitySeconds,
    };
  }
}

/**
 * Normalize a 64-byte compact `r || s` ECDSA signature to its low-S form — the only form the
 * SIMD-0075 precompile accepts. A high-S `s` becomes `n − s` (the validity-preserving twin: both
 * `(r, s)` and `(r, n − s)` verify for the same message/key); a signature already low-S is
 * returned unchanged. Exported so the normalization can be tested deterministically — Askar's
 * own output is high-S only ~half the time, so contract coverage of this path is incidental.
 *
 * @param signature - 64-byte compact `r || s` signature (as emitted by Askar).
 * @returns The 64-byte compact low-S signature.
 */
export function normalizeLowS(signature: Uint8Array): Uint8Array {
  const sig = p256.Signature.fromBytes(signature, "compact");
  if (!sig.hasHighS()) return signature;
  return new p256.Signature(sig.r, p256.Point.Fn.ORDER - sig.s).toBytes("compact");
}
