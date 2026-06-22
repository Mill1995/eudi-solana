import { readFileSync } from "node:fs";

import { deriveCommitment } from "@eudi/proof-core";
import {
  type CredoHolder,
  createCredoHolder,
  extractKbJwt,
  presentOverChallenge,
  recomputeSdHash,
} from "@eudi/signer-credo";
import {
  createVerifierClient,
  type DcqlQuery,
  SD_JWT_VC_FORMAT,
  type VerifierClient,
} from "@eudi/verifier-client";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

// Phase-2 e2e (P2-T08 + P2-T05): the real OpenID4VP protocol flow. A self-hosted EUDI verifier
// (eudi-srv-web-verifier-endpoint-23220-4-kt, pinned in docker-compose.yml) drives a presentation
// transaction whose OpenID4VP `nonce` is the Solana binding commitment; the Credo holder presents a
// real PID SD-JWT VC; the verifier validates it (issuer sig, KB-JWT sig, nonce, aud AND sd_hash —
// the off-chain hemisphere of ADR-0006) and exposes the vp_token. Run, with the container up:
//   docker compose up -d verifier            # pulls the pinned image; serves :8080
//   pnpm --filter @eudi/e2e test             # then run this
// The verifier accepting the presentation IS condition 5 (sd_hash) being enforced off-chain; the
// on-chain gate never recomputes it. This file asserts the happy path; the claim-swap negative
// (P2-T17) and the on-chain gate tx (P2-T10/T19) live in their own specs.

// Defaults to the docker-compose host port (8081); set VERIFIER_BASE_URL if you remapped it.
const VERIFIER_BASE_URL = process.env["VERIFIER_BASE_URL"] ?? "http://localhost:8081";

/** Must equal the gate's `binding::VERIFIER_CLIENT_ID` (programs/eudi-gate/src/binding.rs) — the
 * KB-JWT `aud` the on-chain gate (condition 4) accepts. docker-compose sets the verifier's
 * pre-registered client_id to this exact value, so the verifier and the gate agree. */
const GATE_VERIFIER_CLIENT_ID = "https://verifier.eudi.example";

const QUERY_ID = "pid";

// The real EU PID fixture lives in signer-credo (single source of truth); read it directly.
interface EudiFixture {
  readonly holderSeed: string;
  readonly compact: string;
}
const FIXTURE_URL = new URL(
  "../../packages/signer-credo/test/fixtures/eudi-sdjwt-vc.json",
  import.meta.url,
);
const fixture = JSON.parse(readFileSync(FIXTURE_URL, "utf8")) as EudiFixture;

/** Read the credential's `vct` from the issuer-signed JWT so the DCQL query matches the fixture. */
function fixtureVct(compact: string): string {
  const issuerJwt = compact.split("~")[0];
  const payload = issuerJwt?.split(".")[1];
  if (payload === undefined) {
    throw new Error("fixture compact SD-JWT VC has no issuer JWT payload");
  }
  const claims = JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) as {
    vct?: string;
  };
  if (claims.vct === undefined) {
    throw new Error("fixture issuer JWT has no `vct` claim");
  }
  return claims.vct;
}

function pidQuery(vct: string): DcqlQuery {
  return {
    credentials: [
      {
        id: QUERY_ID,
        format: SD_JWT_VC_FORMAT,
        meta: { vct_values: [vct] },
        claims: [{ path: ["family_name"] }, { path: ["given_name"] }],
      },
    ],
  };
}

describe("Phase 2 e2e: a real PID presentation passes the self-hosted verifier (P2-T08, P2-T05)", () => {
  const client: VerifierClient = createVerifierClient({ baseUrl: VERIFIER_BASE_URL });
  const actionTag = new Uint8Array(32).fill(0xa1);
  const freshnessRandom = new Uint8Array(32).fill(0xf0);
  const expiry = 1_900_000_000;
  let holder: CredoHolder;

  beforeAll(async () => {
    if (!(await client.isReachable())) {
      throw new Error(
        `No EUDI verifier reachable at ${VERIFIER_BASE_URL}. Start it with ` +
          "`docker compose up -d verifier` (see docker-compose.yml / docs/protocol/verifier-flow.md).",
      );
    }
    holder = await createCredoHolder({
      deviceKeySeed: new TextEncoder().encode(fixture.holderSeed),
    });
  });

  afterAll(async () => {
    await holder.shutdown();
  });

  it("presents over a binding nonce and the verifier validates it (incl. sd_hash, off-chain)", async () => {
    const solanaPubkey = new Uint8Array(32).fill(0x11);
    const commitment = deriveCommitment({ solanaPubkey, actionTag, freshnessRandom, expiry });

    // 1. The verifier starts a transaction with OUR commitment as the OpenID4VP nonce.
    const tx = await client.initiateTransaction({
      dcqlQuery: pidQuery(fixtureVct(fixture.compact)),
      nonce: commitment,
    });
    // The verifier echoes our nonce and emits the client_id the gate (condition 4) expects.
    expect(tx.nonce).toBe(commitment);
    expect(tx.clientId).toBe(GATE_VERIFIER_CLIENT_ID);

    // 2. The holder presents the PID, disclosing exactly the claims the DCQL query requested,
    //    binding the KB-JWT to the verifier's client_id (aud) and our commitment (nonce).
    const presentation = await presentOverChallenge({
      holder,
      compactSdJwtVc: fixture.compact,
      challenge: commitment,
      audience: tx.clientId,
      issuedAt: Math.floor(Date.now() / 1000),
      presentationFrame: { family_name: true, given_name: true },
    });
    const kbJwt = extractKbJwt(presentation);
    expect(kbJwt.payload.aud).toBe(tx.clientId);
    expect(kbJwt.payload.nonce).toBe(commitment);

    // 3. Submit the presentation; a non-2xx would throw a VerifierError (e.g. an sd_hash mismatch
    //    surfaces here as the verifier rejecting the response).
    await client.submitDirectPost(tx, { [QUERY_ID]: [presentation] });

    // 4. Poll the verified result — a 200 means the verifier ran full SD-JWT presentation
    //    validation (sig, nonce, aud, sd_hash) and accepted it; the vp_token round-trips verbatim.
    const response = await client.pollWalletResponse(tx.transactionId);
    expect(response.vpToken[QUERY_ID]?.[0]).toBe(presentation);

    // P2-T05: the off-chain sd_hash recompute (the verifier's own check) matches the KB-JWT claim
    // for the disclosures shown. The on-chain gate never recomputes this (ADR-0006).
    expect(recomputeSdHash(presentation)).toBe(kbJwt.payload.sd_hash);
  });
});
