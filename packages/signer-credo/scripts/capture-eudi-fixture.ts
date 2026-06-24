// Register the native Askar backend before @credo-ts/askar is evaluated (see register-askar.ts).
import "../src/register-askar";

import { mkdirSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { dirname } from "node:path";
import { fileURLToPath } from "node:url";

import { AskarModule, transformSeedToPrivateJwk } from "@credo-ts/askar";
import { Agent, Kms, SdJwtVcRecord, TypedArrayEncoder, X509Module } from "@credo-ts/core";
import { agentDependencies } from "@credo-ts/node";
import { OpenId4VcModule } from "@credo-ts/openid4vc";
import type { OpenId4VcHolderApi } from "@credo-ts/openid4vc";
import { askar } from "@openwallet-foundation/askar-nodejs";

/**
 * One-time capture of a REAL SD-JWT VC from the EU reference issuer (issuer.eudiw.dev), bound to a
 * deterministic P-256 device key, written as the offline fixture the P1-T03 test loads. The flow is
 * superseded by the automated real-issuer flow in Phase 2 (P2-T09); this is the manual recorder.
 *
 * Reproduction (run on a machine with network + a browser; NOT the CC sandbox):
 *   1. Build the offer at https://issuer.eudiw.dev/credential_offer → select "PID (SD-JWT VC)" →
 *      keep "Authorization Code Grant" → Submit. The QR page (display_credential_offer_qr_code) shows
 *      only a QR and hides the raw URI; grab it from the DevTools console with `copy()`, which writes
 *      the FULL string to the clipboard (copying from the console's printed array truncates the long
 *      value with an ellipsis, which then fails JSON parsing):
 *        copy([...new Set(document.documentElement.outerHTML.match(/(?:openid-credential-offer|haip-vci):\/\/[^\s"'<>\\)]+/g))][0])
 *      Use the URL-encoded form (it should end in %7D%7D%7D, not "…"); both `haip-vci://` and
 *      `openid-credential-offer://` resolve. The offer is session-bound, so paste + run promptly.
 *   2. pnpm exec tsx packages/signer-credo/scripts/capture-eudi-fixture.ts '<offer URI>'
 *      It prints the issuer login URL and waits on http://localhost:8080/callback.
 *   3. Open that URL → Country Selection → FormEU (the no-real-eID test path) → fill any data
 *      (birth date ≥ 18; Country Code + Place of Birth are required, e.g. DE / Berlin) → Submit.
 *   4. The redirect hits the callback; the script binds the credential to the deterministic device
 *      key and writes test/fixtures/eudi-sdjwt-vc.json.
 *
 * Notes: the test issuer accepts a public `client_id` (`wallet-dev`, override via EUDI_CLIENT_ID),
 * a localhost redirect, and a self-built authorization-code offer. It is an "initial dev release",
 * so credential_configuration_ids and signing certs may change — read the live .well-known metadata
 * if a re-run fails. Credo's holder strict-verifies the received credential and rejects this
 * issuer (its cert SAN `issuer.eudiw.dev` != the `iss` `backend.issuer.eudiw.dev`); the issued,
 * key-bound credential is recovered from that failure (see requestCredentialCompact) because the
 * issuer is verified off-chain, not in the wallet. The fixture's issuer signature/exp are NOT
 * relied on by the offline test.
 */

/** 32-byte seed for the deterministic device key (recorded in the fixture; the test re-derives it). */
const HOLDER_SEED = "eudi-p1t03-holder-device-seed-01";
const REDIRECT_PORT = 8080;
const REDIRECT_URI = `http://localhost:${REDIRECT_PORT}/callback`;
const CLIENT_ID = process.env["EUDI_CLIENT_ID"] ?? "wallet-dev";
const FIXTURE_URL = new URL("../test/fixtures/eudi-sdjwt-vc.json", import.meta.url);

type HolderAgent = Agent<{ askar: AskarModule; openId4Vc: OpenId4VcModule; x509: X509Module }>;

function buildAgent(): HolderAgent {
  return new Agent({
    dependencies: agentDependencies,
    modules: {
      askar: new AskarModule({
        askar,
        store: {
          id: "eudi-capture",
          key: "eudi-capture-insecure-key",
          database: { type: "sqlite", config: { inMemory: true } },
        },
      }),
      openId4Vc: new OpenId4VcModule(),
      // Credo's OpenID4VCI holder verifies the issuer's X.509 chain on receipt. For this capture
      // tool we trust the cert the credential itself presents (the issuer signature is still checked
      // against it; only chaining to a trusted root is skipped). Real issuer trust against the eIDAS
      // Trusted List is deferred off-chain per the Option-A model (Phase 2).
      x509: new X509Module({
        getTrustedCertificatesForVerification: (_agentContext, { certificateChain }) =>
          certificateChain.map((certificate) => certificate.toString("base64")),
      }),
    },
  });
}

async function importDeviceKey(agent: HolderAgent, seed: Uint8Array): Promise<Kms.PublicJwk> {
  const { privateJwk } = transformSeedToPrivateJwk({ seed, type: { kty: "EC", crv: "P-256" } });
  const imported = await agent.kms.importKey({ privateJwk });
  return Kms.PublicJwk.fromPublicJwk(imported.publicJwk);
}

/** Block until the issuer redirects to the local callback, then return the authorization `code`. */
function waitForAuthorizationCode(): Promise<string> {
  return new Promise((resolve, reject) => {
    const server = createServer((req, res) => {
      const requestUrl = new URL(req.url ?? "/", REDIRECT_URI);
      if (requestUrl.pathname !== "/callback") {
        res.writeHead(404);
        res.end();
        return;
      }
      res.writeHead(200, { "content-type": "text/html" });
      res.end("<html><body>Authorization received — you can close this tab.</body></html>");
      server.close();
      const code = requestUrl.searchParams.get("code");
      if (code) resolve(code);
      else reject(new Error(`redirect carried no ?code=: ${requestUrl.toString()}`));
    });
    server.on("error", reject);
    server.listen(REDIRECT_PORT, () =>
      console.log(`Waiting for the issuer redirect on ${REDIRECT_URI} ...`),
    );
  });
}

type ResolvedOffer = Awaited<ReturnType<OpenId4VcHolderApi["resolveCredentialOffer"]>>;

function resolveOfferConfig(resolved: ResolvedOffer): { configId: string; scope: string } {
  const configId =
    process.env["EUDI_CONFIG_ID"] ?? Object.keys(resolved.offeredCredentialConfigurations)[0];
  if (!configId) throw new Error("credential offer lists no credential configurations");
  const scope = resolved.offeredCredentialConfigurations[configId]?.scope ?? configId;
  return { configId, scope };
}

/** Drive the authorization-code flow (auth request → browser login → token) and return the token. */
async function runAuthCodeFlow(holder: OpenId4VcHolderApi, resolved: ResolvedOffer, scope: string) {
  const authRequest = await holder.resolveOpenId4VciAuthorizationRequest(resolved, {
    clientId: CLIENT_ID,
    redirectUri: REDIRECT_URI,
    scope: [scope],
  });
  if (!("authorizationRequestUrl" in authRequest)) {
    throw new Error("issuer requires the presentation-during-issuance flow, not a plain redirect");
  }
  console.log(
    `\nOpen this URL, complete the FormEU login, and let it redirect:\n\n${authRequest.authorizationRequestUrl}\n`,
  );
  const code = await waitForAuthorizationCode();
  return holder.requestToken({
    resolvedCredentialOffer: resolved,
    code,
    clientId: CLIENT_ID,
    redirectUri: REDIRECT_URI,
    ...(authRequest.codeVerifier ? { codeVerifier: authRequest.codeVerifier } : {}),
  });
}

/**
 * Recover the issued compact SD-JWT VC from Credo's "Failed to validate sd-jwt-vc credentials"
 * error. The compact string is base64url segments joined by `.` and `~`, so it is unambiguous in
 * the serialized error. Returns undefined if the error is not a recoverable verification failure.
 */
function compactFromVerifyError(error: unknown): string | undefined {
  const message = error instanceof Error ? error.message : String(error);
  return message.match(/"compact":"([A-Za-z0-9_.~-]+)"/u)?.[1];
}

/**
 * Request the credential, returning its compact form. Credo's holder strict-verifies the received
 * credential; the EUDI test issuer fails that verification (its signing cert's SAN `issuer.eudiw.dev`
 * does not match the credential's `iss` `https://backend.issuer.eudiw.dev`). Since this PoC verifies
 * the issuer off-chain (Option-A) and not in the wallet, recover the issued (and key-bound)
 * credential from the verification failure. A well-formed issuer takes the normal path.
 */
async function requestCredentialCompact(
  holder: OpenId4VcHolderApi,
  resolved: ResolvedOffer,
  configId: string,
  devicePublicJwk: Kms.PublicJwk,
  tokenResponse: Awaited<ReturnType<OpenId4VcHolderApi["requestToken"]>>,
): Promise<string> {
  try {
    const { credentials } = await holder.requestCredentials({
      resolvedCredentialOffer: resolved,
      credentialConfigurationIds: [configId],
      clientId: CLIENT_ID,
      credentialBindingResolver: () => Promise.resolve({ method: "jwk", keys: [devicePublicJwk] }),
      ...tokenResponse,
    });
    const record = credentials[0]?.record;
    if (!(record instanceof SdJwtVcRecord)) throw new Error("issuer did not return an SD-JWT VC");
    return record.encoded;
  } catch (error) {
    const recovered = compactFromVerifyError(error);
    if (!recovered) throw error;
    console.warn(
      "Credo rejected the issuer metadata (EUDI cert SAN != iss); using the issued credential.",
    );
    return recovered;
  }
}

/** Capture the credential and return the data the fixture needs. */
async function captureCredential(
  agent: HolderAgent,
  devicePublicJwk: Kms.PublicJwk,
  offerUri: string,
) {
  const holder = agent.modules.openId4Vc.holder;
  const resolved = await holder.resolveCredentialOffer(offerUri);
  const { configId, scope } = resolveOfferConfig(resolved);
  console.log(`Requesting credential configuration '${configId}' (scope '${scope}')`);
  const tokenResponse = await runAuthCodeFlow(holder, resolved, scope);
  const compact = await requestCredentialCompact(
    holder,
    resolved,
    configId,
    devicePublicJwk,
    tokenResponse,
  );
  const vct = agent.sdJwtVc.fromCompact(compact).payload.vct;
  return { credentialConfigurationId: configId, vct, compact };
}

async function main(): Promise<void> {
  const offerUri = process.argv[2];
  if (!offerUri)
    throw new Error("usage: tsx capture-eudi-fixture.ts '<openid-credential-offer://...>'");
  const seed = TypedArrayEncoder.fromUtf8String(HOLDER_SEED);
  if (seed.length !== 32) throw new Error(`HOLDER_SEED must be 32 bytes, got ${seed.length}`);

  const agent = buildAgent();
  await agent.initialize();
  try {
    const devicePublicJwk = await importDeviceKey(agent, seed);
    const fixture = {
      holderSeed: HOLDER_SEED,
      ...(await captureCredential(agent, devicePublicJwk, offerUri)),
    };
    mkdirSync(dirname(fileURLToPath(FIXTURE_URL)), { recursive: true });
    writeFileSync(FIXTURE_URL, `${JSON.stringify(fixture, null, 2)}\n`);
    console.log(
      `\nWrote ${fixture.credentialConfigurationId} (vct=${fixture.vct}) to ${fileURLToPath(FIXTURE_URL)}`,
    );
  } finally {
    await agent.shutdown();
  }
}

try {
  await main();
} catch (error) {
  console.error(error);
  process.exit(1);
}
