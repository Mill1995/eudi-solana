// Register the native Askar backend before @credo-ts/askar is evaluated (see register-askar.ts).
import "../src/register-askar";

import { mkdirSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { transformSeedToPrivateJwk } from "@credo-ts/askar";
import { DidKey, Kms, TypedArrayEncoder } from "@credo-ts/core";

import { type CredoHolder, createCredoHolder } from "../src/credo-holder";
import { extractKbJwt } from "../src/kb-jwt";
import { recomputeSdHash } from "../src/sd-hash";
import {
  buildSpecs,
  type FixtureContext,
  type Jwk,
  type SdJwtSpec,
  type Temporal,
} from "./inspector-fixture-specs";

/**
 * Generate the cryptographic half of the EUDI Inspector test-vector matrix: self-issued SD-JWT VC
 * issuances and presentations — a known-good pair plus a known-bad matrix where each negative
 * isolates ONE failing verification check. Writes committed JSON into the inspector repo's
 * `src/fixtures/vectors/`. The OpenID4VP request vectors need no signer and are hand-authored JSON
 * in that same directory (`overasking-request-dcql.json`, `request-pex.json`); this script does not
 * touch them.
 *
 * No network — the issuer and holder are deterministic local keys. The committed JSON is the
 * canonical vector set; regenerating reproduces an equivalent matrix (same structure, claims, and
 * expected outcomes) but not identical bytes, because SD-JWT disclosure salts and the P-256 KB-JWT
 * signature are randomized per run. Run from this package:
 *
 *   pnpm --filter @eudi/signer-credo gen:inspector-fixtures
 *
 * Override the output directory with INSPECTOR_FIXTURES_DIR; it defaults to the sibling repo.
 */

/** Pinned "now" so every temporal check is deterministic (2026-05-30T09:46:40Z). */
const NOW = 1_780_000_000;
const ONE_HOUR = 3600;
const ONE_YEAR = 31_536_000;

/** The verifier the good presentation is bound to, and the fresh nonce it echoes. */
const AUDIENCE = "https://verifier.eudi.example";
const NONCE = "sU_KScuserCj-7bHIZ3HkP6isRTlGid56Q__veqWP7A";

const HOLDER_SEED = "eudi-inspector-holder-devicekey0";
const ISSUER_SEED = "eudi-inspector-issuer-signingkey";

const OUTPUT_DIR = new URL(
  process.env["INSPECTOR_FIXTURES_DIR"] ?? "../../../../eudi-token-inspector/src/fixtures/vectors/",
  import.meta.url,
);

const GOOD_TEMPORAL: Temporal = { iat: NOW - ONE_HOUR, nbf: NOW - ONE_HOUR, exp: NOW + ONE_YEAR };
const EXPIRED_TEMPORAL: Temporal = {
  iat: NOW - 2 * ONE_HOUR,
  nbf: NOW - 2 * ONE_HOUR,
  exp: NOW - ONE_HOUR,
};

/** Import a deterministic Ed25519 issuer key, register its did:key, return the did url + raw JWK. */
async function buildIssuer(holder: CredoHolder): Promise<{ didUrl: string; publicJwk: Jwk }> {
  const seed = TypedArrayEncoder.fromUtf8String(ISSUER_SEED);
  if (seed.length !== 32) throw new Error(`ISSUER_SEED must be 32 bytes, got ${seed.length}`);
  const { privateJwk } = transformSeedToPrivateJwk({ seed, type: { crv: "Ed25519", kty: "OKP" } });
  const imported = await holder.agent.kms.importKey({ privateJwk });
  const issuerKey = Kms.PublicJwk.fromPublicJwk(imported.publicJwk);
  const didDocument = new DidKey(issuerKey).didDocument;
  const vmId = (didDocument.verificationMethod ?? [])[0]?.id;
  if (vmId === undefined) throw new Error("issuer did:key has no verification method");
  await holder.agent.dids.import({
    didDocument,
    did: didDocument.id,
    keys: [{ didDocumentRelativeKeyId: `#${vmId.split("#")[1]}`, kmsKeyId: issuerKey.keyId }],
  });
  return { didUrl: vmId, publicJwk: imported.publicJwk as unknown as Jwk };
}

/** Self-issue a holder-bound PID SD-JWT VC with explicit temporal claims; return the compact form. */
async function signIssuance(
  holder: CredoHolder,
  issuerDidUrl: string,
  temporal: Temporal,
): Promise<string> {
  const signed = await holder.agent.sdJwtVc.sign({
    payload: {
      vct: "urn:eudi:pid:1",
      iss: "https://issuer.eudi.example",
      given_name: "Ada",
      family_name: "Lovelace",
      birthdate: "1815-12-10",
      ...temporal,
    },
    holder: { method: "jwk", jwk: holder.publicJwk },
    issuer: { method: "did", didUrl: issuerDidUrl },
    disclosureFrame: { _sd: ["given_name", "family_name", "birthdate"] },
  });
  return signed.compact;
}

/** Present a stored issuance over a challenge, disclosing name claims; return the presentation. */
function present(
  holder: CredoHolder,
  compact: string,
  audience: string,
  nonce: string,
): Promise<string> {
  const sdJwtVc = holder.agent.sdJwtVc.fromCompact(compact);
  sdJwtVc.kmsKeyId = holder.keyId;
  return holder.agent.sdJwtVc.present({
    sdJwtVc,
    presentationFrame: { given_name: true, family_name: true },
    verifierMetadata: { audience, nonce, issuedAt: NOW },
  });
}

/** The holder's `cnf` JWK, decoded from the issuer JWT payload of a compact SD-JWT VC. */
function holderJwkFromCompact(compact: string): Jwk {
  const issuerJwt = compact.split("~")[0] ?? "";
  const payloadB64 = issuerJwt.split(".")[1];
  if (payloadB64 === undefined) throw new Error("compact SD-JWT VC has no issuer JWT payload");
  const payload = JSON.parse(Buffer.from(payloadB64, "base64url").toString("utf8")) as {
    cnf?: { jwk?: Jwk };
  };
  const jwk = payload.cnf?.jwk;
  if (jwk === undefined) throw new Error("issuer JWT payload carries no cnf.jwk");
  return jwk;
}

/**
 * Flip a real byte of the issuer JWT signature — corrupts only the issuer signature.
 *
 * Operates on the decoded signature bytes, not the base64url text: a 64-byte Ed25519 signature encodes
 * to 86 base64url chars whose last char carries only 2 significant bits, so flipping the final char is
 * a no-op (the trailing bits are discarded on decode) and leaves a still-valid signature.
 */
function tamperIssuerSignature(compact: string): string {
  const [issuerJwt, ...rest] = compact.split("~");
  const [header, payload, signature] = (issuerJwt ?? "").split(".");
  if (header === undefined || payload === undefined || signature === undefined) {
    throw new Error("issuer JWT is not a 3-segment compact JWS");
  }
  const bytes = Buffer.from(signature, "base64url");
  const firstByte = bytes.at(0);
  if (firstByte === undefined) throw new Error("issuer JWT signature is empty");
  bytes[0] = firstByte ^ 0xff;
  return [`${header}.${payload}.${bytes.toString("base64url")}`, ...rest].join("~");
}

/** Drop the first disclosure from a presentation so its shown set no longer matches the KB sd_hash. */
function dropFirstDisclosure(presentation: string): string {
  const segments = presentation.split("~");
  if (segments.length < 3) throw new Error("presentation has no disclosure to drop");
  segments.splice(1, 1);
  return segments.join("~");
}

function writeFixture(spec: SdJwtSpec): void {
  const target = new URL(`${spec.id}.json`, OUTPUT_DIR);
  writeFileSync(target, `${JSON.stringify(spec, null, 2)}\n`);
  console.log(`wrote ${fileURLToPath(target)}`);
}

/** Cryptographically self-check the generated matrix before it is trusted as committed data. */
function assertMatrixInvariants(goodPresentation: string, sdHashMismatch: string): void {
  const goodKb = extractKbJwt(goodPresentation);
  if (goodKb.payload.aud !== AUDIENCE || goodKb.payload.nonce !== NONCE) {
    throw new Error("good presentation KB-JWT did not bind the expected aud/nonce");
  }
  if (recomputeSdHash(goodPresentation) !== goodKb.payload.sd_hash) {
    throw new Error("good presentation sd_hash does not seal its disclosures");
  }
  const mismatchKb = extractKbJwt(sdHashMismatch);
  if (mismatchKb.payload.sd_hash !== goodKb.payload.sd_hash) {
    throw new Error("sd-hash-mismatch fixture should reuse the good KB-JWT verbatim");
  }
  if (recomputeSdHash(sdHashMismatch) === mismatchKb.payload.sd_hash) {
    throw new Error("sd-hash-mismatch fixture still matches — dropping a disclosure had no effect");
  }
}

async function main(): Promise<void> {
  // Credo stamps the SD-JWT VC `iat` (and the KB-JWT `iat`) from Date.now(), overriding the payload
  // value. Freeze the clock at NOW so iat is deterministic (== NOW) and never falls after the pinned
  // verification time — otherwise a strict "issued in the future" check would fail the good fixture.
  Date.now = () => NOW * 1000;
  mkdirSync(fileURLToPath(OUTPUT_DIR), { recursive: true });
  const holder = await createCredoHolder({
    deviceKeySeed: TypedArrayEncoder.fromUtf8String(HOLDER_SEED),
  });
  try {
    const issuer = await buildIssuer(holder);
    const goodIssuance = await signIssuance(holder, issuer.didUrl, GOOD_TEMPORAL);
    const expiredIssuance = await signIssuance(holder, issuer.didUrl, EXPIRED_TEMPORAL);
    const goodPresentation = await present(holder, goodIssuance, AUDIENCE, NONCE);
    const wrongAud = await present(holder, goodIssuance, "https://attacker.example", NONCE);
    const wrongNonce = await present(holder, goodIssuance, AUDIENCE, "stale-nonce-value-000000");
    const sdHashMismatch = dropFirstDisclosure(goodPresentation);

    const context: FixtureContext = {
      verificationTimeSeconds: NOW,
      issuerPublicJwk: issuer.publicJwk,
      holderPublicJwk: holderJwkFromCompact(goodIssuance),
    };
    const specs = buildSpecs({
      goodIssuance,
      tamperedIssuance: tamperIssuerSignature(goodIssuance),
      expiredIssuance,
      goodPresentation,
      sdHashMismatch,
      wrongAud,
      wrongNonce,
      context,
      presContext: { ...context, expectedAudience: AUDIENCE, expectedNonce: NONCE },
    });

    for (const spec of specs) writeFixture(spec);
    assertMatrixInvariants(goodPresentation, sdHashMismatch);
    console.log(`\nDone. Generated ${specs.length} SD-JWT VC vectors for the EUDI Inspector.`);
  } finally {
    await holder.shutdown();
  }
}

try {
  await main();
} catch (error) {
  console.error(error);
  process.exit(1);
}
