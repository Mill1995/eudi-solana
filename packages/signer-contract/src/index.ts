import { p256 } from "@noble/curves/nist.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { describe, expect, it } from "vitest";

import type { ProofSigner } from "@eudi/proof-core";

/**
 * The shared behavioural contract every {@link ProofSigner} must satisfy — the mock ES256
 * signer (Phase 0), a real Credo wallet (Phase 1), and a phone wallet (Phase 4) are all held
 * to THIS exact suite, so swapping a signer is a configuration change, not a test rewrite.
 *
 * The suite depends only on `@eudi/proof-core` types and the curve primitives; it injects the
 * implementation as a factory and INDEPENDENTLY re-verifies every envelope invariant (it never
 * trusts the signer's own checks). See `docs/protocol/proof-envelope.md`.
 *
 * Two things are deliberately signer-specific and therefore injected, not assumed:
 * - `rawMessage` need NOT equal `utf8(challenge)` — the mock signs the challenge directly, but a
 *   real wallet signs a KB-JWT whose payload merely *carries* the challenge as the `nonce` claim.
 *   So binding is proven via the injected {@link SignerUnderTest.bindsChallenge} predicate rather
 *   than by string equality on the raw bytes.
 * - `expiry` consistency with the value folded into the challenge is enforced ON-CHAIN (the gate
 *   re-derives the commitment incl. expiry); the signer contract only sanity-checks it is a
 *   future timestamp.
 */

/** Two distinct, opaque challenge strings shaped like real base64url-nopad commitments. */
const CHALLENGE_A = "sU_KScuserCj-7bHIZ3HkP6isRTlGid56Q__veqWP7A";
const CHALLENGE_B = "9bWc5JMUGGKthTHOtgDltIk3Lv5Mr740oPAfhSHCL7s";
const CHALLENGES = [CHALLENGE_A, CHALLENGE_B] as const;

/** What a signer's test harness must supply to be held to the contract. */
export interface SignerUnderTest {
  /** Factory returning a fresh signer (sync or async). */
  readonly makeSigner: () => ProofSigner | Promise<ProofSigner>;
  /**
   * Decide whether `challenge` is provably bound into the signed `rawMessage`, in THIS signer's
   * format. Mock: `decode(rawMessage) === challenge`. Credo: parse the KB-JWT payload's `nonce`.
   * The suite asserts this is true for the signed challenge and false for any other.
   */
  readonly bindsChallenge: (rawMessage: Uint8Array, challenge: string) => boolean;
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((byte, i) => byte === b[i]);
}

/** Prepend the SEC1 `0x04` tag so a 64-byte uncompressed key parses as a curve point. */
function asSec1Uncompressed(pubkeyUncompressed: Uint8Array): Uint8Array {
  const tagged = new Uint8Array(1 + pubkeyUncompressed.length);
  tagged[0] = 0x04;
  tagged.set(pubkeyUncompressed, 1);
  return tagged;
}

function verifies(signature: Uint8Array, message: Uint8Array, pubkey: Uint8Array): boolean {
  return p256.verify(signature, message, pubkey, { prehash: true, lowS: true, format: "compact" });
}

/**
 * Run the shared `ProofSigner` contract against an implementation.
 *
 * @param name - Human label for the implementation under test (used in the describe block).
 * @param sut - The signer factory plus its challenge-binding predicate.
 */
export function runSignerContract(name: string, sut: SignerUnderTest): void {
  const proofFor = async (challenge: string) => (await sut.makeSigner()).produceProof(challenge);

  describe(`ProofSigner contract: ${name}`, () => {
    // Run the structural invariants as a property over several challenges, so a signer that
    // happens to behave for one fixed input but breaks for another cannot pass.
    describe.each(CHALLENGES)("for challenge %s", (challenge) => {
      const other = challenge === CHALLENGE_A ? CHALLENGE_B : CHALLENGE_A;

      it("produces an envelope with correctly-sized fields", async () => {
        const env = await proofFor(challenge);
        expect(env.rawMessage.length).toBeGreaterThan(0);
        expect(env.digest).toHaveLength(32);
        expect(env.pubkeyCompressed).toHaveLength(33);
        expect([0x02, 0x03]).toContain(env.pubkeyCompressed[0]);
        expect(env.pubkeyUncompressed).toHaveLength(64);
        expect(env.signature).toHaveLength(64);
        expect(Number.isInteger(env.expiry)).toBe(true);
      });

      it("carries digest === SHA-256(rawMessage)", async () => {
        const env = await proofFor(challenge);
        expect(bytesEqual(env.digest, sha256(env.rawMessage))).toBe(true);
      });

      it("carries compressed and uncompressed pubkeys for the SAME point", async () => {
        const env = await proofFor(challenge);
        const fromCompressed = p256.Point.fromBytes(env.pubkeyCompressed);
        const fromUncompressed = p256.Point.fromBytes(asSec1Uncompressed(env.pubkeyUncompressed));
        expect(fromUncompressed.equals(fromCompressed)).toBe(true);
      });

      it("carries a low-S (non-malleable) signature", async () => {
        const env = await proofFor(challenge);
        expect(p256.Signature.fromBytes(env.signature, "compact").hasHighS()).toBe(false);
      });

      it("verifies over rawMessage under BOTH pubkey encodings", async () => {
        const env = await proofFor(challenge);
        expect(verifies(env.signature, env.rawMessage, env.pubkeyCompressed)).toBe(true);
        expect(
          verifies(env.signature, env.rawMessage, asSec1Uncompressed(env.pubkeyUncompressed)),
        ).toBe(true);
      });

      it("does NOT verify over a different message", async () => {
        const env = await proofFor(challenge);
        const tampered = Uint8Array.from(env.rawMessage);
        tampered[0] = (tampered[0] ?? 0) ^ 0x01;
        expect(verifies(env.signature, tampered, env.pubkeyCompressed)).toBe(false);
      });

      it("sets an expiry in the future", async () => {
        const env = await proofFor(challenge);
        expect(env.expiry).toBeGreaterThan(Math.floor(Date.now() / 1000));
      });

      it("binds the signed bytes to THIS challenge and not another", async () => {
        const env = await proofFor(challenge);
        expect(sut.bindsChallenge(env.rawMessage, challenge)).toBe(true);
        expect(sut.bindsChallenge(env.rawMessage, other)).toBe(false);
      });
    });

    it("makes distinct challenges produce distinct signed bytes", async () => {
      const [a, b] = await Promise.all([proofFor(CHALLENGE_A), proofFor(CHALLENGE_B)]);
      // Assert on rawMessage, not the signature: ECDSA may be randomized, so distinct
      // signatures would NOT prove the challenge influenced what was signed.
      expect(bytesEqual(a.rawMessage, b.rawMessage)).toBe(false);
    });
  });
}
