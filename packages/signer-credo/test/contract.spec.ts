// Register the native Askar backend before @credo-ts/askar is evaluated (see register-askar.ts) —
// this import MUST stay first, ahead of any @credo-ts/* import.
import "../src/register-askar";

import { readFileSync } from "node:fs";

import { runSignerContract } from "@eudi/signer-contract";
import { afterAll, beforeAll } from "vitest";

import { type CredoHolder, createCredoHolder } from "../src/credo-holder";
import { CredoSigner } from "../src/credo-signer";

/**
 * The whole point of P1-T07: the real Credo wallet signer satisfies the SAME shared contract the
 * Phase-0 mock passed (P0-T09), with `@eudi/signer-contract` imported UNCHANGED — proving the
 * holder is swappable by configuration, not by rewriting tests. Unlike the mock (which signs the
 * challenge bytes directly), Credo signs a KB-JWT whose payload merely carries the challenge as
 * its `nonce`, so the binding predicate parses that claim out of the signed `rawMessage`.
 */
interface EudiFixture {
  readonly holderSeed: string;
  readonly compact: string;
}

const FIXTURE_URL = new URL("./fixtures/eudi-sdjwt-vc.json", import.meta.url);
const AUDIENCE = "https://verifier.eudi.example";

function loadFixture(): EudiFixture {
  return JSON.parse(readFileSync(FIXTURE_URL, "utf8")) as EudiFixture;
}

/** Parse the KB-JWT payload's `nonce` out of the signed `rawMessage` (`header_b64.payload_b64`). */
function nonceFromSignedBytes(rawMessage: Uint8Array): string | undefined {
  const payloadB64 = new TextDecoder().decode(rawMessage).split(".")[1];
  if (payloadB64 === undefined) return undefined;
  const payload = JSON.parse(Buffer.from(payloadB64, "base64url").toString("utf8")) as {
    nonce?: unknown;
  };
  return typeof payload.nonce === "string" ? payload.nonce : undefined;
}

const fixture = loadFixture();
// One shared holder/agent (seeded to the fixture's device key) reused across every produced proof;
// CredoSigner only re-presents the stored credential, which does not mutate the holder.
let holder: CredoHolder;

beforeAll(async () => {
  holder = await createCredoHolder({ deviceKeySeed: new TextEncoder().encode(fixture.holderSeed) });
});

afterAll(async () => {
  await holder.shutdown();
});

runSignerContract("CredoSigner", {
  makeSigner: () =>
    new CredoSigner({ holder, compactSdJwtVc: fixture.compact, audience: AUDIENCE }),
  bindsChallenge: (rawMessage, challenge) => nonceFromSignedBytes(rawMessage) === challenge,
});
