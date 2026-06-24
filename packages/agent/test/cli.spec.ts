import { MockSigner } from "@eudi/signer-mock";
import { describe, expect, it } from "vitest";

import { runCli } from "../src/cli";

const AGENT_PUBKEY = new Uint8Array(32).fill(0xaa);
const SIGNER_SECRET = new Uint8Array(32).fill(0x01);

describe("policy-agent CLI surfaces accept / reject (P3-T03)", () => {
  it("prints accept on valid and reject with the specific reason on invalid", async () => {
    const lines: string[] = [];
    await runCli(["node", "cli"], {
      signer: new MockSigner(SIGNER_SECRET),
      agentPubkey: AGENT_PUBKEY,
      write: (line) => lines.push(line),
    });

    expect(lines).toEqual([
      "autonomous-transfer: accept",
      "human-authorized-transfer: accept",
      "rejected-transfer: reject missing-sanction",
    ]);
  });

  it("emits the full DemoRun as JSON when --json is passed", async () => {
    const lines: string[] = [];
    const run = await runCli(["node", "cli", "--json"], {
      signer: new MockSigner(SIGNER_SECRET),
      agentPubkey: AGENT_PUBKEY,
      write: (line) => lines.push(line),
    });

    expect(lines).toHaveLength(1);
    expect(JSON.parse(lines[0] ?? "{}")).toEqual(run);
    expect(run.steps).toHaveLength(3);
  });
});
