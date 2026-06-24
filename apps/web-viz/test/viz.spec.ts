// @vitest-environment jsdom

import { runDemo } from "@eudi/agent";
import { MockSigner } from "@eudi/signer-mock";
import { beforeEach, describe, expect, it } from "vitest";

import { renderViz } from "../src/viz";

const AGENT_PUBKEY = new Uint8Array(32).fill(0xaa);
const SIGNER_SECRET = new Uint8Array(32).fill(0x01);

function cardAt(container: HTMLElement, index: number): HTMLElement {
  const card = container.querySelectorAll(".step-card")[index];
  if (card === undefined) {
    throw new Error(`expected step card at index ${index}`);
  }
  return card as HTMLElement;
}

describe("web viz renders autonomous vs human-authorized state (P3-T04)", () => {
  let container: HTMLElement;

  beforeEach(() => {
    container = document.createElement("div");
    document.body.append(container);
  });

  it("renders accepted/rejected + autonomous/human-authorized from a real demo run", async () => {
    const run = await runDemo({
      signer: new MockSigner(SIGNER_SECRET),
      agentPubkey: AGENT_PUBKEY,
    });
    renderViz(run, container);

    expect(container.querySelectorAll(".step-card")).toHaveLength(3);
    expect(cardAt(container, 0).dataset["authorization"]).toBe("autonomous");
    expect(cardAt(container, 0).dataset["outcome"]).toBe("accepted");
    expect(cardAt(container, 1).dataset["authorization"]).toBe("human-authorized");
    expect(cardAt(container, 1).dataset["outcome"]).toBe("accepted");
    expect(cardAt(container, 2).dataset["authorization"]).toBe("rejected");
    expect(cardAt(container, 2).dataset["outcome"]).toBe("rejected");
    expect(cardAt(container, 2).querySelector(".reason")?.textContent).toBe("missing-sanction");
  });
});
