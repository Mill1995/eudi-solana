#!/usr/bin/env node
/**
 * Phase-4 capture harness (P4-T01 guard): capture a REAL phone-wallet SD-JWT VC presentation bound
 * to a Solana action, via the EU's hosted OpenID4VP verifier — no self-hosted verifier, no APK
 * rebuild, no LAN/tunnel.
 *
 * Why this works (verified end-to-end against verifier-backend.eudiw.dev with a known-good holder):
 *  - The hosted verifier's `POST /ui/presentations` copies our caller-supplied `nonce` VERBATIM into
 *    the signed request object. We inject the Solana binding commitment as that nonce, so the
 *    released EUDI wallet copies it into its KB-JWT `nonce` and the on-chain gate re-derives it
 *    (condition 2) — the wallet never needs to know anything about Solana.
 *  - The verifier signs the request (JAR) with an x5c chain the released wallet already trusts, so the
 *    phone accepts it. Its `client_id` is an `x509_hash:<hash>` value, which becomes the KB-JWT `aud`
 *    — the value the gate's (now admin-configurable) condition 4 must accept. We record it in the
 *    fixture.
 *  - `response_mode` is `direct_post.jwt`: the EU verifier REQUIRES an encrypted (JARM) response and
 *    rejects plaintext `direct_post`. The phone encrypts the response to the verifier's ECDH-ES key
 *    natively — no crypto here — and the verifier decrypts server-side, so our poll still reads the
 *    plaintext vp_token. The KB-JWT is ES256 (P-256), so it verifies on the secp256r1 precompile
 *    after low-S normalization.
 *  - MUST target the PRODUCTION-paired backend `verifier-backend.eudiw.dev`, NOT `dev.*`: the verifier
 *    validates the SD-JWT VC issuer cert against its own trust list, and the released wallet's PID
 *    issuer (`backend.issuer.eudiw.dev`) is trusted by the prod backend but NOT by the dev backend
 *    (the dev backend rejects with `IssuerCertificateIsNotTrusted` before the response reaches us).
 *
 * Flow: derive a Solana-bound commitment → init a by_reference transaction (QR carries a short
 * `request_uri`) → render the wallet deep-link as a QR → the phone scans + presents → poll the
 * verifier for the validated `vp_token` → write a fixture the Phase-4 guard e2e consumes.
 *
 * Run (the laptop needs internet; the phone needs internet + a PID credential already loaded):
 *   pnpm --filter @eudi/e2e exec tsx bin/capture-phone-presentation.ts
 *
 * Config (env): VERIFIER_BASE_URL, PID_VCT, WALLET_SCHEME, PHONE_EXPIRY, CAPTURE_OUTPUT,
 *   CAPTURE_TIMEOUT_MS, AGENT_KEYPAIR (path to a Solana id.json to reuse; else a fresh one is
 *   generated and its secret stored in the fixture so the e2e can co-sign the gate tx).
 */
import { randomBytes } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";

import { deriveCommitment } from "@eudi/proof-core";
import { createVerifierClient } from "@eudi/verifier-client";
import { Keypair } from "@solana/web3.js";
import QRCode from "qrcode";

/**
 * The EU's hosted OpenID4VP verifier backend (public; the released wallet's own ecosystem).
 * Production-paired backend — trusts the released wallet's PID issuer. (The `dev.*` backend does not.)
 */
const DEFAULT_VERIFIER_BASE_URL = "https://verifier-backend.eudiw.dev";
/** PID credential type to request (the EU reference PID `vct`). */
const DEFAULT_PID_VCT = "urn:eudi:pid:1";
/** The released EUDI wallet's registered deep-link scheme for cross-device OpenID4VP. */
const DEFAULT_WALLET_SCHEME = "eudi-openid4vp";
/** Far-future expiry (2030) folded into the commitment — matches the e2e's FAR_EXPIRY. */
const DEFAULT_EXPIRY = 1_900_000_000;
/** How long to wait for the holder to scan + present before giving up. */
const DEFAULT_TIMEOUT_MS = 180_000;
/** Default DCQL credential-query id; the poll reads `vp_token[QUERY_ID][0]`. */
const QUERY_ID = "pid";

const repoRelative = (p: string): string => resolve(import.meta.dirname, "..", p);

/** Read a numeric env var, falling back to `fallback` when unset. */
function numberEnv(key: string, fallback: number): number {
  const value = process.env[key];
  return value === undefined ? fallback : Number(value);
}

interface Config {
  readonly verifierBaseUrl: string;
  readonly pidVct: string;
  readonly walletScheme: string;
  readonly expiry: number;
  readonly outputPath: string;
  readonly timeoutMs: number;
  readonly agentKeypairPath: string | undefined;
}

function readConfig(): Config {
  const env = process.env;
  return {
    verifierBaseUrl: env["VERIFIER_BASE_URL"] ?? DEFAULT_VERIFIER_BASE_URL,
    pidVct: env["PID_VCT"] ?? DEFAULT_PID_VCT,
    walletScheme: env["WALLET_SCHEME"] ?? DEFAULT_WALLET_SCHEME,
    expiry: numberEnv("PHONE_EXPIRY", DEFAULT_EXPIRY),
    outputPath: env["CAPTURE_OUTPUT"] ?? repoRelative("test/fixtures/phone-presentation.json"),
    timeoutMs: numberEnv("CAPTURE_TIMEOUT_MS", DEFAULT_TIMEOUT_MS),
    agentKeypairPath: env["AGENT_KEYPAIR"],
  };
}

/** Load the Solana agent keypair (the account the presentation will be bound to) or mint a fresh one. */
function loadOrCreateAgent(path: string | undefined): Keypair {
  if (path === undefined) return Keypair.generate();
  const secret = JSON.parse(readFileSync(path, "utf8")) as number[];
  return Keypair.fromSecretKey(Uint8Array.from(secret));
}

/** Minimal, dependency-free decode of a compact JWS segment's JSON payload. */
function decodeJsonSegment(segment: string): Record<string, unknown> {
  return JSON.parse(Buffer.from(segment, "base64url").toString("utf8")) as Record<string, unknown>;
}

interface KbJwtClaims {
  readonly alg: string;
  readonly nonce: string;
  readonly aud: string;
}

/** Pull the KB-JWT (final `~`-segment) claims out of a compact SD-JWT VC presentation, for sanity checks. */
function readKbJwtClaims(presentation: string): KbJwtClaims {
  const kbJwt = presentation.split("~").pop();
  if (kbJwt === undefined || kbJwt === "") {
    throw new Error("presentation carries no KB-JWT (empty trailing ~ segment)");
  }
  const [headerB64, payloadB64] = kbJwt.split(".");
  if (headerB64 === undefined || payloadB64 === undefined) {
    throw new Error("KB-JWT is not a compact JWS header.payload.signature");
  }
  const header = decodeJsonSegment(headerB64);
  const payload = decodeJsonSegment(payloadB64);
  return {
    alg: String(header["alg"]),
    nonce: String(payload["nonce"]),
    aud: String(payload["aud"]),
  };
}

/** The verifier's by_reference init response (the subset the cross-device QR needs). */
interface InitByReference {
  readonly transactionId: string;
  readonly clientId: string;
  readonly requestUri: string;
}

/**
 * Initiate a cross-device (by_reference) presentation: the QR will carry a short `request_uri` the
 * wallet fetches, rather than the whole signed request inline. Returns the ids the deep-link needs.
 */
async function initByReference(
  baseUrl: string,
  nonce: string,
  pidVct: string,
): Promise<InitByReference> {
  const response = await fetch(`${baseUrl.replace(/\/+$/u, "")}/ui/presentations`, {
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
            meta: { vct_values: [pidVct] },
            // Minimal disclosure: only `issuing_country` (credential metadata, not personal data).
            // The reference PID has no age_over_18 predicate; the gate reads no PID claims anyway.
            claims: [{ path: ["issuing_country"] }],
          },
        ],
      },
      response_mode: "direct_post.jwt",
      jar_mode: "by_reference",
      request_uri_method: "get",
    }),
  });
  if (!response.ok) {
    throw new Error(`verifier init failed (HTTP ${response.status}): ${await response.text()}`);
  }
  const body = (await response.json()) as Record<string, unknown>;
  const transactionId = body["transaction_id"];
  const clientId = body["client_id"];
  const requestUri = body["request_uri"];
  if (
    typeof transactionId !== "string" ||
    typeof clientId !== "string" ||
    typeof requestUri !== "string"
  ) {
    throw new TypeError(`verifier init response missing fields: ${JSON.stringify(body)}`);
  }
  return { transactionId, clientId, requestUri };
}

/** The cross-device OpenID4VP wallet invocation URI (what the QR encodes). */
function walletDeepLink(scheme: string, clientId: string, requestUri: string): string {
  const params = new URLSearchParams({ client_id: clientId, request_uri: requestUri });
  return `${scheme}://?${params.toString()}`;
}

/**
 * Dump the verifier's per-transaction events timeline. On a rejection the wallet's POST never reaches
 * `Submitted`, so our poll just times out; the timeline carries the real cause (e.g. a
 * `Wallet failed to post response` event with `IssuerCertificateIsNotTrusted`).
 */
async function dumpEvents(baseUrl: string, transactionId: string): Promise<void> {
  try {
    const url = `${baseUrl.replace(/\/+$/u, "")}/ui/presentations/${encodeURIComponent(transactionId)}/events`;
    const response = await fetch(url, { headers: { accept: "application/json" } });
    const body = (await response.json()) as { events?: { event?: string; cause?: string }[] };
    process.stderr.write(`\nVerifier events timeline (transaction ${transactionId}):\n`);
    for (const entry of body.events ?? []) {
      const cause = entry.cause === undefined ? "" : ` — ${entry.cause}`;
      process.stderr.write(`  • ${entry.event ?? "?"}${cause}\n`);
    }
  } catch (error: unknown) {
    process.stderr.write(
      `  (could not fetch events: ${error instanceof Error ? error.message : String(error)})\n`,
    );
  }
}

async function main(): Promise<void> {
  const config = readConfig();
  const agent = loadOrCreateAgent(config.agentKeypairPath);
  const actionTag = Uint8Array.from(randomBytes(32));
  const freshnessRandom = Uint8Array.from(randomBytes(32));
  const commitment = deriveCommitment({
    solanaPubkey: agent.publicKey.toBytes(),
    actionTag,
    freshnessRandom,
    expiry: config.expiry,
  });

  process.stdout.write(`\nEUDI × Solana — phone presentation capture\n`);
  process.stdout.write(`  verifier:   ${config.verifierBaseUrl}\n`);
  process.stdout.write(`  agent:      ${agent.publicKey.toBase58()}\n`);
  process.stdout.write(`  commitment: ${commitment}\n\n`);

  const init = await initByReference(config.verifierBaseUrl, commitment, config.pidVct);
  const deepLink = walletDeepLink(config.walletScheme, init.clientId, init.requestUri);
  const qrPngPath = config.outputPath.replace(/\.json$/u, ".qr.png");

  mkdirSync(dirname(config.outputPath), { recursive: true });
  await QRCode.toFile(qrPngPath, deepLink, { width: 512, margin: 2 });
  const terminalQr = await QRCode.toString(deepLink, { type: "terminal", small: true });
  process.stdout.write(terminalQr);
  process.stdout.write(`\nScan with the EUDI wallet (Present → scan QR).\n`);
  process.stdout.write(`  client_id (aud): ${init.clientId}\n`);
  process.stdout.write(`  QR image:        ${qrPngPath}\n`);
  process.stdout.write(`  deep link:       ${deepLink}\n\n`);
  process.stdout.write(`Waiting up to ${config.timeoutMs / 1000}s for the presentation…\n`);

  const client = createVerifierClient({ baseUrl: config.verifierBaseUrl });
  let response;
  try {
    response = await client.pollWalletResponse(init.transactionId, {
      timeoutMs: config.timeoutMs,
    });
  } catch (error: unknown) {
    await dumpEvents(config.verifierBaseUrl, init.transactionId);
    throw error;
  }
  const presentation = response.vpToken[QUERY_ID]?.[0];
  if (presentation === undefined) {
    throw new Error(
      `wallet response has no presentation under '${QUERY_ID}': ${JSON.stringify(response.vpToken)}`,
    );
  }

  const claims = readKbJwtClaims(presentation);
  if (claims.nonce !== commitment) {
    throw new Error(`captured KB-JWT nonce ${claims.nonce} ≠ our commitment ${commitment}`);
  }
  if (claims.aud !== init.clientId) {
    throw new Error(`captured KB-JWT aud ${claims.aud} ≠ verifier client_id ${init.clientId}`);
  }

  const fixture = {
    capturedAt: new Date().toISOString(),
    verifierBaseUrl: config.verifierBaseUrl,
    aud: claims.aud,
    kbJwtAlg: claims.alg,
    commitment,
    expiry: config.expiry,
    actionTagHex: Buffer.from(actionTag).toString("hex"),
    freshnessRandomHex: Buffer.from(freshnessRandom).toString("hex"),
    agentSecretKey: Array.from(agent.secretKey),
    compact: presentation,
  };
  writeFileSync(config.outputPath, `${JSON.stringify(fixture, null, 2)}\n`);

  process.stdout.write(`\n✓ Captured a real phone presentation.\n`);
  process.stdout.write(`  KB-JWT alg: ${claims.alg}\n`);
  process.stdout.write(`  aud:        ${claims.aud}\n`);
  process.stdout.write(`  fixture:    ${config.outputPath}\n`);
  process.stdout.write(
    `\nNext: run the Phase-4 guard e2e against a validator with the gate's aud set to this value.\n`,
  );
}

await main().catch((error: unknown) => {
  process.stderr.write(
    `\n✗ capture failed: ${error instanceof Error ? error.message : String(error)}\n`,
  );
  process.exitCode = 1;
});
