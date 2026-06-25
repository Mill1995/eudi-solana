import { readFileSync } from "node:fs";

import { actionTag, evaluate } from "@eudi/agent";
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

import { buildGateInstructions, deriveNoncePda } from "../src/gate-tx";
import {
  bootstrapTrustedHolder,
  ensureGateConfig,
  fixtureAttestationInputs,
  gateIssuedAt,
  loadAdminKeypair,
  resolveGateProgramId,
} from "../src/registry-setup";

// Phase-3 e2e (P3-T05): the policy agent refuses a high-value action without human sanction, and a
// human-authorized high-value action lands on-chain with a consumed nonce PDA as the marker.

const RPC_URL = process.env["SOLANA_RPC_URL"] ?? "http://127.0.0.1:8899";
const VERIFIER_BASE_URL = process.env["VERIFIER_BASE_URL"] ?? "http://localhost:8081";
/** Must equal the gate config's expected audience; the docker verifier sets its client_id to it. */
const GATE_VERIFIER_CLIENT_ID = "https://verifier.eudi.example";
const QUERY_ID = "pid";
const THRESHOLD_LAMPORTS = 1_000_000;
const HIGH_VALUE_LAMPORTS = 5_000_000;
const FAR_EXPIRY = 1_900_000_000;

interface EudiFixture {
  readonly holderSeed: string;
  readonly compact: string;
}
const FIXTURE_URL = new URL(
  "../../packages/signer-credo/test/fixtures/eudi-sdjwt-vc.json",
  import.meta.url,
);
const fixture = JSON.parse(readFileSync(FIXTURE_URL, "utf8")) as EudiFixture;

const highValueAction = {
  id: "agent-high-value-transfer",
  valueLamports: HIGH_VALUE_LAMPORTS,
  recipient: "recipient11111111111111111111111111111111",
};

function fixtureVct(compact: string): string {
  const payload = compact.split("~")[0]?.split(".")[1];
  if (payload === undefined) throw new Error("fixture SD-JWT VC has no issuer JWT payload");
  const claims = JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) as { vct?: string };
  if (claims.vct === undefined) throw new Error("fixture issuer JWT has no `vct` claim");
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

interface GateEnv {
  readonly holder: CredoHolder;
  readonly programId: PublicKey;
  readonly issuerId: Uint8Array;
}

async function prepareGateEnv(connection: Connection, fundees: PublicKey[]): Promise<GateEnv> {
  const holder = await createCredoHolder({
    deviceKeySeed: new TextEncoder().encode(fixture.holderSeed),
  });
  try {
    const programId = resolveGateProgramId();
    const inputs = fixtureAttestationInputs(fixture.compact);
    const gateHolderHash = holderKeyHash(holder.publicKeyCompressed);
    if (Buffer.compare(Buffer.from(gateHolderHash), Buffer.from(inputs.holderKeyHash)) !== 0) {
      throw new Error("holder device key ≠ attested cnf key (gate condition 7 would disagree)");
    }
    const admin = loadAdminKeypair();
    await Promise.all([...fundees, admin.publicKey].map((pubkey) => airdrop(connection, pubkey)));
    await ensureGateConfig({ connection, programId, admin, expectedAud: GATE_VERIFIER_CLIENT_ID });
    await bootstrapTrustedHolder({
      connection,
      programId,
      admin,
      issuerId: inputs.issuerId,
      holderKeyHash: inputs.holderKeyHash,
    });
    return { holder, programId, issuerId: inputs.issuerId };
  } catch (cause) {
    await holder.shutdown();
    throw cause;
  }
}

async function humanAuthorizedGateTx(
  connection: Connection,
  client: VerifierClient,
  env: GateEnv,
  agent: Keypair,
  freshnessRandom: Uint8Array,
): Promise<{ signature: string; noncePda: PublicKey }> {
  const tag = actionTag(highValueAction);
  const solanaPubkey = agent.publicKey.toBytes();
  const commitment = deriveCommitment({
    solanaPubkey,
    actionTag: tag,
    freshnessRandom,
    expiry: FAR_EXPIRY,
  });

  const tx = await client.initiateTransaction({
    dcqlQuery: pidQuery(fixtureVct(fixture.compact)),
    nonce: commitment,
  });
  const presentation = await presentOverChallenge({
    holder: env.holder,
    compactSdJwtVc: fixture.compact,
    challenge: commitment,
    audience: tx.clientId,
    issuedAt: Math.floor(Date.now() / 1000),
    presentationFrame: { family_name: true, given_name: true },
  });
  await client.submitDirectPost(tx, { [QUERY_ID]: [presentation] });
  await client.pollWalletResponse(tx.transactionId);

  const issuedAt = await gateIssuedAt(connection);
  const envelope = await new CredoSigner({
    holder: env.holder,
    compactSdJwtVc: fixture.compact,
    audience: tx.clientId,
    issuedAt,
  }).produceProof(commitment);

  const sanctionDecision = evaluate(
    highValueAction,
    { envelope, freshnessRandom, expiry: FAR_EXPIRY },
    {
      agentPubkey: solanaPubkey,
      thresholdLamports: THRESHOLD_LAMPORTS,
      now: Math.floor(Date.now() / 1000),
    },
  );
  expect(sanctionDecision).toEqual({ outcome: "proceed", mode: "human-authorized" });

  const [precompileIx, gateIx] = buildGateInstructions({
    programId: env.programId,
    boundPubkey: agent.publicKey,
    signer: agent.publicKey,
    envelope,
    actionTag: tag,
    freshnessRandom,
    expiry: FAR_EXPIRY,
    issuerId: env.issuerId,
  });

  const noncePda = deriveNoncePda(Buffer.from(commitment, "base64url"), env.programId);
  const signature = await sendAndConfirmTransaction(
    connection,
    new Transaction().add(precompileIx).add(gateIx),
    [agent],
  );
  return { signature, noncePda };
}

describe("Phase 3 e2e: policy agent human-authorization gate (P3-T05)", () => {
  const connection = new Connection(RPC_URL, "confirmed");
  const client: VerifierClient = createVerifierClient({ baseUrl: VERIFIER_BASE_URL });
  const agent = Keypair.generate();
  const freshnessRandom = new Uint8Array(32).fill(0xc3);
  let env: GateEnv | undefined;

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
    await env?.holder.shutdown();
  });

  it("refuses a high-value action without a valid human-sanction proof", () => {
    const decision = evaluate(highValueAction, undefined, {
      agentPubkey: agent.publicKey.toBytes(),
      thresholdLamports: THRESHOLD_LAMPORTS,
      now: Math.floor(Date.now() / 1000),
    });
    expect(decision).toEqual({ outcome: "refuse", reason: "missing-sanction" });
  });

  it("lands a human-authorized high-value action with an on-chain nonce PDA marker", async () => {
    if (env === undefined) throw new Error("gate env not initialized");
    const { signature, noncePda } = await humanAuthorizedGateTx(
      connection,
      client,
      env,
      agent,
      freshnessRandom,
    );
    expect(typeof signature).toBe("string");
    const nonceAccount = await connection.getAccountInfo(noncePda);
    expect(nonceAccount).not.toBeNull();
    expect(nonceAccount?.owner.toBase58()).toBe(env.programId.toBase58());
  });
});
