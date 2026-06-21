// Register the native Askar backend before @credo-ts/askar is evaluated below (see
// register-askar.ts) — this import MUST stay first, ahead of any @credo-ts/* import.
import "../src/register-askar";

import { transformSeedToPrivateJwk } from "@credo-ts/askar";
import { DidKey, Kms, TypedArrayEncoder } from "@credo-ts/core";
import { p256 } from "@noble/curves/nist.js";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { type CredoHolder, createCredoHolder } from "../src/credo-holder";
import { extractKbJwt } from "../src/kb-jwt";

/** A base64url-nopad-shaped value standing in for a binding commitment (real one lands in P1-T04). */
const NONCE = "sU_KScuserCj-7bHIZ3HkP6isRTlGid56Q__veqWP7A";
const AUDIENCE = "https://verifier.eudi.example";

/**
 * Import a deterministic Ed25519 issuer key, derive its did:key, and register it so the agent can
 * sign an SD-JWT VC as that issuer. This is the only test-scaffold piece — the real issuer arrives
 * as a captured fixture in P1-T03; the holder (device) key under test stays the P-256 Askar key.
 */
async function registerIssuerDid(holder: CredoHolder): Promise<string> {
  const { privateJwk } = transformSeedToPrivateJwk({
    seed: TypedArrayEncoder.fromUtf8String("00000000000000000000000000000000"),
    type: { crv: "Ed25519", kty: "OKP" },
  });
  const imported = await holder.agent.kms.importKey({ privateJwk });
  const issuerKey = Kms.PublicJwk.fromPublicJwk(imported.publicJwk);
  const didKey = new DidKey(issuerKey);
  const didDocument = didKey.didDocument;
  const verificationMethodId = (didDocument.verificationMethod ?? [])[0]?.id;
  if (verificationMethodId === undefined)
    throw new Error("issuer did:key has no verification method");
  await holder.agent.dids.import({
    didDocument,
    did: didDocument.id,
    keys: [
      {
        didDocumentRelativeKeyId: `#${verificationMethodId.split("#")[1]}`,
        kmsKeyId: issuerKey.keyId,
      },
    ],
  });
  return verificationMethodId;
}

/** Self-issue a holder-bound SD-JWT VC and present it, returning the compact presentation. */
async function presentBoundKbJwt(holder: CredoHolder): Promise<string> {
  const issuerDidUrl = await registerIssuerDid(holder);
  const signed = await holder.agent.sdJwtVc.sign({
    payload: { vct: "https://eudi.example/identity", given_name: "Ada" },
    holder: { method: "jwk", jwk: holder.publicJwk },
    issuer: { method: "did", didUrl: issuerDidUrl },
  });
  // present() signs the KB-JWT with the holder key it resolves from `kmsKeyId`; supply the device
  // key's Askar id so it signs with that key (a bare compact string would fall back to a
  // fingerprint-derived id Askar never stored the key under).
  return holder.agent.sdJwtVc.present({
    sdJwtVc: { ...signed, kmsKeyId: holder.keyId },
    presentationFrame: {},
    verifierMetadata: {
      audience: AUDIENCE,
      nonce: NONCE,
      issuedAt: Math.floor(Date.now() / 1000),
    },
  });
}

describe("Credo emits a P-256 KB-JWT (P1-T02 guard)", () => {
  let holder: CredoHolder;
  let kbJwt: ReturnType<typeof extractKbJwt>;

  beforeEach(async () => {
    holder = await createCredoHolder();
    kbJwt = extractKbJwt(await presentBoundKbJwt(holder));
  });

  afterEach(async () => {
    await holder.shutdown();
  });

  it("signs the KB-JWT with ES256 and the kb+jwt type", () => {
    expect(kbJwt.header.alg).toBe("ES256");
    expect(kbJwt.header.typ).toBe("kb+jwt");
  });

  it("carries the verifier nonce verbatim in the KB-JWT payload", () => {
    expect(kbJwt.payload.nonce).toBe(NONCE);
    expect(kbJwt.payload.aud).toBe(AUDIENCE);
  });

  it("signs the exact JWS signing input base64url(header).base64url(payload)", () => {
    const presentation = kbJwt.signingInput;
    // The signing input is the first two dot-separated segments, as ASCII.
    expect(new TextDecoder().decode(presentation)).toMatch(/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/u);
  });

  it("verifies against the holder's P-256 device public key", () => {
    expect(kbJwt.signature).toHaveLength(64);
    // Askar/RustCrypto p256 may emit high-S; the guard only proves Credo's signature is a valid
    // ES256 signature over the signing input, so verify without the low-S constraint. Low-S
    // normalization for the on-chain precompile is the CredoSigner's job (P1-T04 on).
    const verified = p256.verify(kbJwt.signature, kbJwt.signingInput, holder.publicKeyCompressed, {
      prehash: true,
      lowS: false,
      format: "compact",
    });
    expect(verified).toBe(true);
  });
});
