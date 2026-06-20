import type { ProofEnvelope, ProofSigner } from "@eudi/proof-core";

import { deriveEs256KeyPair, sha256Digest, signEs256, type Es256KeyPair } from "./es256";

/** Default proof validity window (seconds) when none is configured. */
const DEFAULT_VALIDITY_SECONDS = 300;

/**
 * The Phase-0 stand-in {@link ProofSigner}: a hand-rolled ES256 signer that signs the
 * challenge directly (no real KB-JWT yet). It exists to drive the secp256r1 precompile path
 * end-to-end and to prove the swappable-signer seam — it satisfies the SAME
 * `@eudi/signer-contract` suite a real wallet must, so the later swap is a config change.
 *
 * The mock treats `challenge` as the opaque message to sign (`rawMessage = utf8(challenge)`),
 * which is exactly what the Phase-0 on-chain gate checks the precompile verified. Because the
 * challenge is an opaque string, the mock cannot recover the expiry folded into it; it reports
 * its own configured validity window instead. A real signer (Phase 1+) mirrors the KB-JWT's
 * own expiry.
 */
export class MockSigner implements ProofSigner {
  readonly #keypair: Es256KeyPair;
  readonly #validitySeconds: number;

  /**
   * @param secretKey - 32-byte P-256 secret scalar (test-only; never a real key).
   * @param validitySeconds - How far in the future the reported expiry sits.
   */
  constructor(secretKey: Uint8Array, validitySeconds: number = DEFAULT_VALIDITY_SECONDS) {
    this.#keypair = deriveEs256KeyPair(secretKey);
    this.#validitySeconds = validitySeconds;
  }

  produceProof(challenge: string): Promise<ProofEnvelope> {
    const rawMessage = new TextEncoder().encode(challenge);
    const envelope: ProofEnvelope = {
      rawMessage,
      digest: sha256Digest(rawMessage),
      pubkeyCompressed: this.#keypair.publicKeyCompressed,
      pubkeyUncompressed: this.#keypair.publicKeyUncompressed,
      signature: signEs256(rawMessage, this.#keypair.secretKey),
      expiry: Math.floor(Date.now() / 1000) + this.#validitySeconds,
    };
    return Promise.resolve(envelope);
  }
}
