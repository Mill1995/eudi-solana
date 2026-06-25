#!/usr/bin/env node
/**
 * Diagnostic (not a test): reproduce the ENCRYPTED (direct_post.jwt / JARM) response path with our
 * known-good Credo PID holder, so we can read the EU verifier's exact acceptance/rejection without a
 * phone round-trip. Replicates what the wallet does: init direct_post.jwt → present → JWE-encrypt the
 * authorization response to the verifier's ECDH-ES key → POST `response=<jwe>` → read the result and
 * the events timeline.
 *
 *   pnpm --filter @eudi/e2e exec tsx bin/debug-eu-verifier-jarm.ts
 */
import { readFileSync } from "node:fs";

import { deriveCommitment } from "@eudi/proof-core";
import { createCredoHolder, presentOverChallenge } from "@eudi/signer-credo";
import { CompactEncrypt, importJWK, type JWK } from "jose";

const BASE_URL = process.env["VERIFIER_BASE_URL"] ?? "https://dev.verifier-backend.eudiw.dev";
const ENC = process.env["JARM_ENC"] ?? "A128GCM";
const QUERY_ID = "pid";
const FIXTURE_URL = new URL(
  "../../packages/signer-credo/test/fixtures/eudi-sdjwt-vc.json",
  import.meta.url,
);

interface EudiFixture {
  readonly holderSeed: string;
  readonly compact: string;
}

function decodeClaims(jwt: string): Record<string, unknown> {
  const payload = jwt.split(".")[1];
  if (payload === undefined) throw new Error("not a JWS");
  return JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) as Record<string, unknown>;
}

function fixtureVct(compact: string): string {
  const claims = decodeClaims(compact.split("~")[0] ?? "");
  if (typeof claims["vct"] !== "string") throw new Error("fixture has no vct");
  return claims["vct"];
}

interface InitForJarm {
  readonly transactionId: string;
  readonly clientId: string;
  readonly responseUri: string;
  readonly state: string;
  readonly nonce: string;
  readonly encJwk: JWK;
}

async function initDirectPostJwt(nonce: string, vct: string): Promise<InitForJarm> {
  const response = await fetch(`${BASE_URL}/ui/presentations`, {
    method: "POST",
    headers: { "content-type": "application/json", accept: "application/json" },
    body: JSON.stringify({
      type: "vp_token",
      nonce,
      dcql_query: {
        credentials: [
          {
            id: QUERY_ID,
            format: "dc+sd-jwt",
            meta: { vct_values: [vct] },
            claims: [{ path: ["family_name"] }, { path: ["given_name"] }],
          },
        ],
      },
      response_mode: "direct_post.jwt",
      jar_mode: "by_value",
    }),
  });
  const body = (await response.json()) as Record<string, unknown>;
  const request = body["request"];
  if (typeof request !== "string") throw new Error(`no request JWT: ${JSON.stringify(body)}`);
  const claims = decodeClaims(request);
  const metadata = claims["client_metadata"] as { jwks?: { keys?: JWK[] } };
  const encJwk = metadata.jwks?.keys?.find((k) => (k as { use?: string }).use === "enc");
  if (encJwk === undefined) throw new Error("no enc JWK in client_metadata");
  return {
    transactionId: String(body["transaction_id"]),
    clientId: String(body["client_id"]),
    responseUri: String(claims["response_uri"]),
    state: String(claims["state"]),
    nonce: String(claims["nonce"]),
    encJwk,
  };
}

/** JWE-encrypt the OpenID4VP authorization response to the verifier's ECDH-ES key (what the wallet does). */
async function encryptResponse(
  encJwk: JWK,
  payload: Record<string, unknown>,
  nonce: string,
): Promise<string> {
  const recipient = await importJWK(encJwk, "ECDH-ES");
  const header: Record<string, unknown> = { alg: "ECDH-ES", enc: ENC };
  if (encJwk.kid !== undefined) header["kid"] = encJwk.kid;
  // apu/apv participate in the ECDH-ES Concat-KDF; set only when JARM_APV=1 (experiment toggle).
  if (process.env["JARM_APV"] === "1") header["apv"] = Buffer.from(nonce).toString("base64url");
  return new CompactEncrypt(new TextEncoder().encode(JSON.stringify(payload)))
    .setProtectedHeader(header as Parameters<CompactEncrypt["setProtectedHeader"]>[0])
    .encrypt(recipient);
}

async function main(): Promise<void> {
  const fixture = JSON.parse(readFileSync(FIXTURE_URL, "utf8")) as EudiFixture;
  const vct = fixtureVct(fixture.compact);
  const commitment = deriveCommitment({
    solanaPubkey: new Uint8Array(32).fill(0x11),
    actionTag: new Uint8Array(32).fill(0x22),
    freshnessRandom: new Uint8Array(32).fill(0x33),
    expiry: 1_900_000_000,
  });

  const init = await initDirectPostJwt(commitment, vct);
  process.stdout.write(
    `verifier: ${BASE_URL}\nenc: ${ENC}\nclient_id: ${init.clientId}\nresponse_uri: ${init.responseUri}\n`,
  );

  const holder = await createCredoHolder({
    deviceKeySeed: new TextEncoder().encode(fixture.holderSeed),
  });
  try {
    const presentation = await presentOverChallenge({
      holder,
      compactSdJwtVc: fixture.compact,
      challenge: commitment,
      audience: init.clientId,
      issuedAt: Math.floor(Date.now() / 1000),
      presentationFrame: { family_name: true, given_name: true },
    });
    const jwe = await encryptResponse(
      init.encJwk,
      { vp_token: { [QUERY_ID]: [presentation] }, state: init.state },
      init.nonce,
    );
    const form = new URLSearchParams();
    form.set("response", jwe);
    const submit = await fetch(init.responseUri, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: form,
    });
    process.stdout.write(
      `\nsubmit status: ${submit.status}\nsubmit body: ${await submit.text()}\n`,
    );

    const poll = await fetch(
      `${BASE_URL}/ui/presentations/${encodeURIComponent(init.transactionId)}`,
      {
        headers: { accept: "application/json" },
      },
    );
    process.stdout.write(
      `poll status: ${poll.status}\npoll body: ${(await poll.text()).slice(0, 400)}\n`,
    );

    const events = await fetch(
      `${BASE_URL}/ui/presentations/${encodeURIComponent(init.transactionId)}/events`,
      { headers: { accept: "application/json" } },
    );
    process.stdout.write(`\nevents:\n${await events.text()}\n`);
  } finally {
    await holder.shutdown();
  }
}

await main().catch((error: unknown) => {
  process.stderr.write(`debug failed: ${error instanceof Error ? error.stack : String(error)}\n`);
  process.exitCode = 1;
});
