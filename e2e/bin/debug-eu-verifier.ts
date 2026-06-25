#!/usr/bin/env node
/**
 * Diagnostic (not a test): drive the EU hosted verifier with our KNOWN-GOOD Credo PID holder to
 * isolate why the phone capture's response was rejected. The Credo holder produces a well-formed
 * SD-JWT VC + ES256 KB-JWT (it passes our self-hosted v0.6.5 verifier), so if the EU hosted verifier
 * ALSO rejects a plaintext `direct_post` from it, the rejection is the verifier requiring an
 * ENCRYPTED response (direct_post.jwt) — not anything phone-specific. Prints the verifier's exact
 * error so we stop guessing.
 *
 *   pnpm --filter @eudi/e2e exec tsx bin/debug-eu-verifier.ts
 */
import { readFileSync } from "node:fs";

import { deriveCommitment } from "@eudi/proof-core";
import { createCredoHolder, presentOverChallenge } from "@eudi/signer-credo";
import { createVerifierClient, SD_JWT_VC_FORMAT, VerifierError } from "@eudi/verifier-client";

const BASE_URL = process.env["VERIFIER_BASE_URL"] ?? "https://dev.verifier-backend.eudiw.dev";
const QUERY_ID = "pid";
const FIXTURE_URL = new URL(
  "../../packages/signer-credo/test/fixtures/eudi-sdjwt-vc.json",
  import.meta.url,
);

interface EudiFixture {
  readonly holderSeed: string;
  readonly compact: string;
}

function fixtureVct(compact: string): string {
  const payload = compact.split("~")[0]?.split(".")[1];
  if (payload === undefined) throw new Error("fixture has no issuer JWT payload");
  const claims = JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) as { vct?: string };
  if (claims.vct === undefined) throw new Error("fixture issuer JWT has no vct");
  return claims.vct;
}

async function main(): Promise<void> {
  const fixture = JSON.parse(readFileSync(FIXTURE_URL, "utf8")) as EudiFixture;
  const vct = fixtureVct(fixture.compact);
  const client = createVerifierClient({ baseUrl: BASE_URL });
  const commitment = deriveCommitment({
    solanaPubkey: new Uint8Array(32).fill(0x11),
    actionTag: new Uint8Array(32).fill(0x22),
    freshnessRandom: new Uint8Array(32).fill(0x33),
    expiry: 1_900_000_000,
  });

  process.stdout.write(`verifier: ${BASE_URL}\nfixture vct: ${vct}\n`);
  const tx = await client.initiateTransaction({
    dcqlQuery: {
      credentials: [
        {
          id: QUERY_ID,
          format: SD_JWT_VC_FORMAT,
          meta: { vct_values: [vct] },
          claims: [{ path: ["family_name"] }, { path: ["given_name"] }],
        },
      ],
    },
    nonce: commitment,
  });
  process.stdout.write(`client_id: ${tx.clientId}\nresponse_uri: ${tx.responseUri}\n`);

  const holder = await createCredoHolder({
    deviceKeySeed: new TextEncoder().encode(fixture.holderSeed),
  });
  try {
    const presentation = await presentOverChallenge({
      holder,
      compactSdJwtVc: fixture.compact,
      challenge: commitment,
      audience: tx.clientId,
      issuedAt: Math.floor(Date.now() / 1000),
      presentationFrame: { family_name: true, given_name: true },
    });
    process.stdout.write(`\nsubmitting plaintext direct_post …\n`);
    try {
      await client.submitDirectPost(tx, { [QUERY_ID]: [presentation] });
      process.stdout.write(`✓ submit ACCEPTED (plaintext direct_post works)\n`);
      const response = await client.pollWalletResponse(tx.transactionId, { timeoutMs: 10_000 });
      process.stdout.write(`✓ polled vp_token keys: ${Object.keys(response.vpToken).join(",")}\n`);
    } catch (error) {
      if (error instanceof VerifierError) {
        process.stdout.write(
          `✗ verifier REJECTED: status=${error.status} code=${error.code ?? "<none>"} msg=${error.message}\n`,
        );
      } else {
        throw error;
      }
    }
  } finally {
    await holder.shutdown();
  }
}

await main().catch((error: unknown) => {
  process.stderr.write(`debug failed: ${error instanceof Error ? error.message : String(error)}\n`);
  process.exitCode = 1;
});
