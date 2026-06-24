import type { ProofSigner } from "@eudi/proof-core";

import { runDemo, type DemoRun } from "./demo";
import type { PolicyDecision } from "./policy";

/** A line writer injected into the CLI for testability. */
export type CliWriter = (line: string) => void;

/** Inputs to {@link runCli}. */
export interface CliOptions {
  readonly signer: ProofSigner;
  readonly agentPubkey: Uint8Array;
  readonly write?: CliWriter;
  readonly thresholdLamports?: number;
  readonly now?: number;
}

function formatDecision(decision: PolicyDecision): string {
  if (decision.outcome === "proceed") {
    return "accept";
  }
  return `reject ${decision.reason}`;
}

/**
 * Run the policy-agent CLI: prints `accept` or `reject <reason>` per demo step, or `--json` for the
 * full {@link DemoRun}.
 *
 * @param argv - process argv (e.g. `["node", "cli", "--json"]`).
 * @param options - signer, agent pubkey, and an optional writer (defaults to stdout).
 * @returns the demo run (also printed unless only JSON is requested).
 */
export async function runCli(argv: readonly string[], options: CliOptions): Promise<DemoRun> {
  const write = options.write ?? ((line: string) => process.stdout.write(`${line}\n`));
  const run = await runDemo({
    signer: options.signer,
    agentPubkey: options.agentPubkey,
    ...(options.thresholdLamports === undefined
      ? {}
      : { thresholdLamports: options.thresholdLamports }),
    ...(options.now === undefined ? {} : { now: options.now }),
  });

  if (argv.includes("--json")) {
    write(JSON.stringify(run));
    return run;
  }

  for (const step of run.steps) {
    write(`${step.action.id}: ${formatDecision(step.decision)}`);
  }

  return run;
}
