import { deriveCommitment } from "@eudi/proof-core";
import { MockSigner } from "@eudi/signer-mock";
import { describe, expect, it } from "vitest";

import { actionTag, evaluate, type AgentAction, type HumanSanction } from "../src/policy";

const THRESHOLD = 1_000_000;
const NOW = 1_700_000_000;
const FAR_EXPIRY = 1_900_000_000;
const AGENT_PUBKEY = new Uint8Array(32).fill(0xaa);
const FRESHNESS = new Uint8Array(32).fill(0xbb);
const SIGNER_SECRET = new Uint8Array(32).fill(0x01);

function action(overrides: Partial<AgentAction> = {}): AgentAction {
  return {
    id: "transfer-1",
    valueLamports: 5_000_000,
    recipient: "recipient11111111111111111111111111111111",
    ...overrides,
  };
}

async function boundSanction(forAction: AgentAction): Promise<HumanSanction> {
  const tag = actionTag(forAction);
  const commitment = deriveCommitment({
    solanaPubkey: AGENT_PUBKEY,
    actionTag: tag,
    freshnessRandom: FRESHNESS,
    expiry: FAR_EXPIRY,
  });
  const envelope = await new MockSigner(SIGNER_SECRET).produceProof(commitment);
  return { envelope, freshnessRandom: FRESHNESS, expiry: FAR_EXPIRY };
}

const policyCtx = {
  agentPubkey: AGENT_PUBKEY,
  thresholdLamports: THRESHOLD,
  now: NOW,
};

describe("policy agent: high-value human-sanction gate (P3-T01, P3-T02)", () => {
  it("refuses a transfer over the threshold without a human-sanction proof", () => {
    const decision = evaluate(action(), undefined, policyCtx);
    expect(decision).toEqual({ outcome: "refuse", reason: "missing-sanction" });
  });

  it("refuses when the sanction proof is bound to a different action", async () => {
    const other = action({ id: "transfer-other", valueLamports: 5_000_000 });
    const sanction = await boundSanction(other);
    const decision = evaluate(action(), sanction, policyCtx);
    expect(decision).toEqual({ outcome: "refuse", reason: "commitment-mismatch" });
  });

  it("proceeds human-authorized when above threshold with a valid bound proof", async () => {
    const high = action({ valueLamports: 5_000_000 });
    const sanction = await boundSanction(high);
    const decision = evaluate(high, sanction, policyCtx);
    expect(decision).toEqual({ outcome: "proceed", mode: "human-authorized" });
  });

  it("proceeds autonomously when below the threshold without a proof", () => {
    const low = action({ valueLamports: 100 });
    const decision = evaluate(low, undefined, policyCtx);
    expect(decision).toEqual({ outcome: "proceed", mode: "autonomous" });
  });
});
