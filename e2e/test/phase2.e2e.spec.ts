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
  VerifierError,
} from "@eudi/verifier-client";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

// Phase-2 e2e (P2-T17): the claim-swap must-fail — the OFF-CHAIN half of the success benchmark.
// ADR-0006 places `sd_hash` (condition 5) at the verifier, not the gate: the gate does binding
// verification and never reads a disclosure, so a tampered claim cannot be caught on-chain. This
// proves the verifier catches it. A real PID presentation is built over a binding nonce, then ONE
// disclosure's value is swapped while the KB-JWT (its signature and its `sd_hash` claim) is left
// untouched — a claim-swap under a valid signature. The verifier must reject it, so no valid gate
// transaction is ever assembled. Run, with the container up:
//   docker compose up -d verifier            # the pinned verifier, serves :8081 on the host
//   pnpm --filter @eudi/e2e test             # then run this
// The on-chain replay/wrong-signer/expired/etc. negatives are litesvm (phase2_*.rs); the full
// validator-parity run is P2-T19. This file is the verifier-side claim-swap rejection only.

// Defaults to the docker-compose host port (8081); set VERIFIER_BASE_URL if you remapped it.
const VERIFIER_BASE_URL = process.env["VERIFIER_BASE_URL"] ?? "http://localhost:8081";

/** Must equal the gate's `binding::VERIFIER_CLIENT_ID`; docker-compose sets the verifier to it. */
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

/**
 * Swap the VALUE of the first disclosure (an object-property `[salt, name, value]` triple) while
 * leaving the issuer JWT and the KB-JWT — its signature and its `sd_hash` claim — untouched. The
 * forged disclosure hashes to a digest that is NOT in the issuer JWT's `_sd`, and the KB-JWT's
 * `sd_hash` (sealed over the genuine disclosures) no longer matches the presented prefix. This is the
 * claim-swap an attacker would attempt: a valid signature carrying a lied-about attribute.
 */
function swapFirstDisclosureValue(presentation: string): {
  readonly tampered: string;
  readonly claimName: string;
} {
  const segments = presentation.split("~");
  // [0] issuer JWT, [1..n-1] disclosures, [last] KB-JWT. Tamper the first disclosure only.
  const disclosure = segments[1];
  if (disclosure === undefined) {
    throw new Error("presentation has no disclosure segment to tamper");
  }
  const decoded = JSON.parse(Buffer.from(disclosure, "base64url").toString("utf8")) as unknown[];
  if (decoded.length !== 3 || typeof decoded[1] !== "string") {
    throw new Error("expected a [salt, claimName, value] object-property disclosure");
  }
  const forged = [decoded[0], decoded[1], "SWAPPED-CLAIM-VALUE"];
  segments[1] = Buffer.from(JSON.stringify(forged)).toString("base64url");
  return { tampered: segments.join("~"), claimName: decoded[1] };
}

describe("Phase 2 e2e: the verifier rejects a claim-swapped presentation (P2-T17, ADR-0006)", () => {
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

  it("rejects a tampered disclosure under a valid KB-JWT signature (sd_hash fails off-chain)", async () => {
    const solanaPubkey = new Uint8Array(32).fill(0x11);
    const commitment = deriveCommitment({ solanaPubkey, actionTag, freshnessRandom, expiry });

    // 1. The verifier starts a transaction with our binding commitment as the OpenID4VP nonce.
    const tx = await client.initiateTransaction({
      dcqlQuery: pidQuery(fixtureVct(fixture.compact)),
      nonce: commitment,
    });
    expect(tx.clientId).toBe(GATE_VERIFIER_CLIENT_ID);

    // 2. The holder presents the PID, disclosing the DCQL-requested claims — a genuine presentation
    //    whose KB-JWT `sd_hash` correctly seals the disclosures shown.
    const presentation = await presentOverChallenge({
      holder,
      compactSdJwtVc: fixture.compact,
      challenge: commitment,
      audience: tx.clientId,
      issuedAt: Math.floor(Date.now() / 1000),
      presentationFrame: { family_name: true, given_name: true },
    });
    const kbJwt = extractKbJwt(presentation);
    // issuer-jwt ~ family_name ~ given_name ~ kb-jwt
    expect(presentation.split("~")).toHaveLength(4);
    // Sanity: the genuine presentation's sd_hash matches the disclosures shown (it is well-formed).
    expect(recomputeSdHash(presentation)).toBe(kbJwt.payload.sd_hash);

    // 3. Forge a claim: swap one disclosure's value but keep the KB-JWT (signature + sd_hash claim).
    const { tampered, claimName } = swapFirstDisclosureValue(presentation);
    expect(tampered).not.toBe(presentation);
    // The KB-JWT is byte-identical, so its signature stays valid and its sd_hash claim is unchanged…
    expect(extractKbJwt(tampered).payload.sd_hash).toBe(kbJwt.payload.sd_hash);
    // …but the recompute over the forged disclosures no longer matches it — the claim-swap is real.
    expect(recomputeSdHash(tampered)).not.toBe(kbJwt.payload.sd_hash);

    // 4. The verifier MUST reject the forged presentation: the swapped disclosure's digest is not in
    //    the issuer JWT's `_sd` and its sd_hash no longer matches. The verifier validates sd_hash at
    //    the direct_post stage and returns 2xx ONLY on acceptance (docs/protocol/verifier-flow.md), so
    //    the claim-swap is rejected HERE with a non-2xx HTTP status, surfaced as a VerifierError.
    //    Asserting the direct_post rejection (not a poll) means no timeout path can pass this
    //    vacuously: no validated vp_token is produced, so no gate transaction can ever be assembled.
    let rejection: unknown;
    try {
      await client.submitDirectPost(tx, { [QUERY_ID]: [tampered] });
    } catch (error) {
      rejection = error;
    }
    expect(rejection).toBeInstanceOf(VerifierError);
    expect((rejection as VerifierError).status).toBeGreaterThanOrEqual(400);

    // The forged claim is the one we swapped — documents which attribute the attacker lied about.
    expect(["family_name", "given_name"]).toContain(claimName);
  });
});
