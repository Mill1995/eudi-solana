import { readFileSync } from "node:fs";

import { holderKeyHash } from "@eudi/adapter-solana";
import { deriveCommitment } from "@eudi/proof-core";
import {
  type CredoHolder,
  CredoSigner,
  createCredoHolder,
  presentOverChallenge,
} from "@eudi/signer-credo";
import {
  createVerifierClient,
  type DcqlQuery,
  SD_JWT_VC_FORMAT,
  type VerifierClient,
} from "@eudi/verifier-client";
import {
  Connection,
  Keypair,
  LAMPORTS_PER_SOL,
  PublicKey,
  sendAndConfirmTransaction,
  Transaction,
} from "@solana/web3.js";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { buildGateInstructions } from "../src/gate-tx";
import {
  bootstrapTrustedHolder,
  fixtureAttestationInputs,
  loadAdminKeypair,
  resolveGateProgramId,
} from "../src/registry-setup";

// Phase-2 e2e (P2-T19): the full real flow on a real validator + the on-chain replay/expired
// negatives — validator parity for the litesvm gate. The verifier validates the presentation
// off-chain (P2-T08/T05) and the SAME commitment gates the KB-JWT proof on-chain via the 6-account
// condition-7 tx; the trust anchor is bootstrapped through the @eudi/agent bridge, admin = the program
// upgrade authority (F1). The negatives describe needs only the validator. Run, with both up:
//   anchor build && anchor keys sync && solana-test-validator && anchor deploy
//   docker compose up -d verifier && pnpm --filter @eudi/e2e test
// SPECIFIC GateError variants are pinned in litesvm (phase2_*.rs); here we assert validator parity.
// Closes the on-chain half of P2-T19 (+ the [ISSUE-0004] drift); the claim-swap is phase2.e2e.spec.ts.

const RPC_URL = process.env["SOLANA_RPC_URL"] ?? "http://127.0.0.1:8899";
const VERIFIER_BASE_URL = process.env["VERIFIER_BASE_URL"] ?? "http://localhost:8081";

/** Must equal the gate's `binding::VERIFIER_CLIENT_ID`; docker-compose sets the verifier to it. */
const GATE_VERIFIER_CLIENT_ID = "https://verifier.eudi.example";
const QUERY_ID = "pid";

/** GateError custom codes (offset 6000): NonceConsumed = variant 3, Expired = variant 4. */
const NONCE_CONSUMED_CODE = 6003;
const EXPIRED_CODE = 6004;
/** Far-future / already-elapsed validity bounds for the happy path and the expired negative. */
const FAR_EXPIRY = 1_900_000_000;
const PAST_EXPIRY = 1_600_000_000;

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
  const payload = compact.split("~")[0]?.split(".")[1];
  if (payload === undefined) {
    throw new Error("fixture compact SD-JWT VC has no issuer JWT payload");
  }
  const claims = JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) as { vct?: string };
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

async function airdrop(connection: Connection, pubkey: PublicKey): Promise<void> {
  const signature = await connection.requestAirdrop(pubkey, LAMPORTS_PER_SOL);
  const blockhash = await connection.getLatestBlockhash();
  await connection.confirmTransaction({ signature, ...blockhash }, "confirmed");
}

/** The on-chain environment a gate flow needs: a Credo holder, the program id, and the issuer id. */
interface GateEnv {
  readonly holder: CredoHolder;
  readonly programId: PublicKey;
  readonly issuerId: Uint8Array;
}

/**
 * Bring up the validator-side environment: a Credo holder, the deployed program id, the off-chain-
 * derived issuer id, funded accounts, and the bootstrapped trust anchor (idempotent). Asserts the
 * holder's device key hashes to what we attest, so the gate's condition 7 can pass.
 */
async function prepareGateEnv(connection: Connection, fundees: PublicKey[]): Promise<GateEnv> {
  const holder = await createCredoHolder({
    deviceKeySeed: new TextEncoder().encode(fixture.holderSeed),
  });
  const programId = resolveGateProgramId();
  const inputs = fixtureAttestationInputs(fixture.compact);
  const gateHolderHash = holderKeyHash(holder.publicKeyCompressed);
  if (Buffer.compare(Buffer.from(gateHolderHash), Buffer.from(inputs.holderKeyHash)) !== 0) {
    throw new Error("holder device key ≠ credential cnf key — attest_holder and the gate disagree");
  }
  const admin = loadAdminKeypair();
  await Promise.all([...fundees, admin.publicKey].map((pubkey) => airdrop(connection, pubkey)));
  await bootstrapTrustedHolder({
    connection,
    programId,
    admin,
    issuerId: inputs.issuerId,
    holderKeyHash: inputs.holderKeyHash,
  });
  return { holder, programId, issuerId: inputs.issuerId };
}

describe("Phase 2 e2e: the full real flow passes the verifier AND the gate (P2-T19)", () => {
  const connection = new Connection(RPC_URL, "confirmed");
  const client: VerifierClient = createVerifierClient({ baseUrl: VERIFIER_BASE_URL });
  const agent = Keypair.generate();
  const actionTag = new Uint8Array(32).fill(0xb1);
  const freshnessRandom = new Uint8Array(32).fill(0xb0);
  let env: GateEnv;

  beforeAll(async () => {
    if (!(await client.isReachable())) {
      throw new Error(
        `No EUDI verifier reachable at ${VERIFIER_BASE_URL}. Start it with \`docker compose up -d verifier\`.`,
      );
    }
    try {
      await connection.getVersion();
    } catch (cause) {
      throw new Error(`No solana-test-validator reachable at ${RPC_URL}.`, { cause });
    }
    env = await prepareGateEnv(connection, [agent.publicKey]);
  });

  afterAll(async () => {
    await env.holder.shutdown();
  });

  it("the verifier validates the presentation and the gate accepts the bound KB-JWT", async () => {
    const solanaPubkey = agent.publicKey.toBytes();
    const commitment = deriveCommitment({
      solanaPubkey,
      actionTag,
      freshnessRandom,
      expiry: FAR_EXPIRY,
    });

    // Off-chain: the verifier runs full SD-JWT validation (incl. sd_hash, ADR-0006) over our nonce.
    const tx = await client.initiateTransaction({
      dcqlQuery: pidQuery(fixtureVct(fixture.compact)),
      nonce: commitment,
    });
    expect(tx.nonce).toBe(commitment);
    expect(tx.clientId).toBe(GATE_VERIFIER_CLIENT_ID);
    const presentation = await presentOverChallenge({
      holder: env.holder,
      compactSdJwtVc: fixture.compact,
      challenge: commitment,
      audience: tx.clientId,
      issuedAt: Math.floor(Date.now() / 1000),
      presentationFrame: { family_name: true, given_name: true },
    });
    await client.submitDirectPost(tx, { [QUERY_ID]: [presentation] });
    const response = await client.pollWalletResponse(tx.transactionId);
    expect(response.vpToken[QUERY_ID]?.[0]).toBe(presentation);

    // On-chain: the SAME commitment binds the KB-JWT proof; the gate accepts it on the validator.
    const envelope = await new CredoSigner({
      holder: env.holder,
      compactSdJwtVc: fixture.compact,
      audience: tx.clientId,
    }).produceProof(commitment);
    const [precompileIx, gateIx] = buildGateInstructions({
      programId: env.programId,
      boundPubkey: agent.publicKey,
      signer: agent.publicKey,
      envelope,
      actionTag,
      freshnessRandom,
      expiry: FAR_EXPIRY,
      issuerId: env.issuerId,
    });
    const signature = await sendAndConfirmTransaction(
      connection,
      new Transaction().add(precompileIx).add(gateIx),
      [agent],
    );
    expect(typeof signature).toBe("string");
  });
});

describe("Phase 2 e2e: gate negatives on the validator — replay, expired (P2-T19)", () => {
  const connection = new Connection(RPC_URL, "confirmed");
  const agent = Keypair.generate();
  let env: GateEnv;

  beforeAll(async () => {
    try {
      await connection.getVersion();
    } catch (cause) {
      throw new Error(`No solana-test-validator reachable at ${RPC_URL}.`, { cause });
    }
    env = await prepareGateEnv(connection, [agent.publicKey]);
  });

  afterAll(async () => {
    await env.holder.shutdown();
  });

  /** A real KB-JWT bound to `agent` over the given freshness + expiry, as the 6-account gate tx. */
  async function gateInstructionsFor(
    actionTag: Uint8Array,
    freshnessRandom: Uint8Array,
    expiry: number,
  ): Promise<ReturnType<typeof buildGateInstructions>> {
    const solanaPubkey = agent.publicKey.toBytes();
    const commitment = deriveCommitment({ solanaPubkey, actionTag, freshnessRandom, expiry });
    const envelope = await new CredoSigner({
      holder: env.holder,
      compactSdJwtVc: fixture.compact,
      audience: GATE_VERIFIER_CLIENT_ID,
    }).produceProof(commitment);
    return buildGateInstructions({
      programId: env.programId,
      boundPubkey: agent.publicKey,
      signer: agent.publicKey,
      envelope,
      actionTag,
      freshnessRandom,
      expiry,
      issuerId: env.issuerId,
    });
  }

  it("replaying a consumed nonce reverts with GateError::NonceConsumed", async () => {
    const actionTag = new Uint8Array(32).fill(0xa1);
    const freshnessRandom = new Uint8Array(32).fill(0xf1);
    const [precompileIx, gateIx] = await gateInstructionsFor(
      actionTag,
      freshnessRandom,
      FAR_EXPIRY,
    );

    // First use consumes the one-time nonce PDA.
    await sendAndConfirmTransaction(connection, new Transaction().add(precompileIx).add(gateIx), [
      agent,
    ]);

    // Replaying the SAME commitment re-derives the SAME (now program-owned) nonce PDA; a fresh
    // blockhash makes it a distinct tx so it reaches the handler instead of being deduped.
    const replay = new Transaction().add(precompileIx).add(gateIx);
    replay.feePayer = agent.publicKey;
    replay.recentBlockhash = (await connection.getLatestBlockhash()).blockhash;
    const { value } = await connection.simulateTransaction(replay, [agent]);
    expect(value.err).not.toBeNull();
    expect(JSON.stringify(value.err)).toMatch(
      new RegExp(`"Custom":\\s*${NONCE_CONSUMED_CODE}`, "u"),
    );
  });

  it("an expired presentation reverts with GateError::Expired", async () => {
    const actionTag = new Uint8Array(32).fill(0xa2);
    const freshnessRandom = new Uint8Array(32).fill(0xf2);
    const [precompileIx, gateIx] = await gateInstructionsFor(
      actionTag,
      freshnessRandom,
      PAST_EXPIRY,
    );

    const tx = new Transaction().add(precompileIx).add(gateIx);
    tx.feePayer = agent.publicKey;
    tx.recentBlockhash = (await connection.getLatestBlockhash()).blockhash;
    const { value } = await connection.simulateTransaction(tx, [agent]);
    expect(value.err).not.toBeNull();
    expect(JSON.stringify(value.err)).toMatch(new RegExp(`"Custom":\\s*${EXPIRED_CODE}`, "u"));
  });
});
