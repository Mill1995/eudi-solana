#!/usr/bin/env node
import { MockSigner } from "@eudi/signer-mock";

import { runCli } from "../src/cli.js";

const AGENT_PUBKEY = new Uint8Array(32).fill(0xaa);
const SIGNER_SECRET = new Uint8Array(32).fill(0x42);

await runCli(process.argv, {
  signer: new MockSigner(SIGNER_SECRET),
  agentPubkey: AGENT_PUBKEY,
});
