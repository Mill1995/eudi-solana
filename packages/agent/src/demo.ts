import { deriveCommitment } from "@eudi/proof-core";
import type { ProofSigner } from "@eudi/proof-core";

import { actionTag, evaluate, type AgentAction, type PolicyDecision } from "./policy";

/** One step in the scripted demo run. */
export interface DemoStep {
  readonly action: AgentAction;
  readonly valueLamports: number;
  readonly decision: PolicyDecision;
}

/** The ordered output of the scripted policy-agent demo. */
export interface DemoRun {
  readonly steps: readonly DemoStep[];
}

/** Inputs to {@link runDemo}. */
export interface DemoOptions {
  readonly signer: ProofSigner;
  readonly agentPubkey: Uint8Array;
  readonly thresholdLamports?: number;
  readonly now?: number;
}

const DEFAULT_THRESHOLD = 1_000_000;
const DEFAULT_NOW = 1_700_000_000;
const FAR_EXPIRY = 1_900_000_000;
const FRESHNESS_HIGH = new Uint8Array(32).fill(0xf1);

function demoActions(): AgentAction[] {
  return [
    {
      id: "autonomous-transfer",
      valueLamports: 100,
      recipient: "low1111111111111111111111111111111111",
    },
    {
      id: "human-authorized-transfer",
      valueLamports: 5_000_000,
      recipient: "high111111111111111111111111111111111",
    },
    {
      id: "rejected-transfer",
      valueLamports: 5_000_000,
      recipient: "reject1111111111111111111111111111111",
    },
  ];
}

async function sanctionFor(
  signer: ProofSigner,
  agentPubkey: Uint8Array,
  action: AgentAction,
  freshnessRandom: Uint8Array,
): Promise<{
  envelope: Awaited<ReturnType<ProofSigner["produceProof"]>>;
  freshnessRandom: Uint8Array;
  expiry: number;
}> {
  const commitment = deriveCommitment({
    solanaPubkey: agentPubkey,
    actionTag: actionTag(action),
    freshnessRandom,
    expiry: FAR_EXPIRY,
  });
  const envelope = await signer.produceProof(commitment);
  return { envelope, freshnessRandom, expiry: FAR_EXPIRY };
}

/**
 * Run the scripted policy-agent demo: autonomous low-value, human-authorized high-value with proof,
 * and a refused high-value without proof.
 *
 * @param options - the human signer, agent pubkey, and optional threshold/clock.
 * @returns the ordered demo steps with policy decisions.
 */
export async function runDemo(options: DemoOptions): Promise<DemoRun> {
  const threshold = options.thresholdLamports ?? DEFAULT_THRESHOLD;
  const now = options.now ?? DEFAULT_NOW;
  const ctx = { agentPubkey: options.agentPubkey, thresholdLamports: threshold, now };
  const actions = demoActions();
  const low = actions[0];
  const high = actions[1];
  const rejected = actions[2];
  if (low === undefined || high === undefined || rejected === undefined) {
    throw new Error("demo actions misconfigured");
  }
  const highSanction = await sanctionFor(options.signer, options.agentPubkey, high, FRESHNESS_HIGH);

  const steps: DemoStep[] = [
    { action: low, valueLamports: low.valueLamports, decision: evaluate(low, undefined, ctx) },
    {
      action: high,
      valueLamports: high.valueLamports,
      decision: evaluate(high, highSanction, ctx),
    },
    {
      action: rejected,
      valueLamports: rejected.valueLamports,
      decision: evaluate(rejected, undefined, ctx),
    },
  ];

  return { steps };
}

/** Exposed for tests that need the freshness used for the human-authorized step. */
export const demoFreshnessHigh = FRESHNESS_HIGH;
