import type { DemoRun, DemoStep } from "@eudi/agent";
import type { PolicyDecision } from "@eudi/agent";

function authorizationLabel(decision: PolicyDecision): string {
  if (decision.outcome === "refuse") {
    return "rejected";
  }
  return decision.mode === "human-authorized" ? "human-authorized" : "autonomous";
}

function outcomeLabel(decision: PolicyDecision): string {
  return decision.outcome === "proceed" ? "accepted" : "rejected";
}

function renderStep(step: DemoStep): HTMLElement {
  const card = document.createElement("article");
  card.className = "step-card";
  card.dataset["actionId"] = step.action.id;
  card.dataset["authorization"] = authorizationLabel(step.decision);
  card.dataset["outcome"] = outcomeLabel(step.decision);

  const title = document.createElement("h2");
  title.textContent = step.action.id;
  card.append(title);

  const value = document.createElement("p");
  value.className = "value";
  value.textContent = `${step.valueLamports} lamports`;
  card.append(value);

  const badge = document.createElement("span");
  badge.className = "badge authorization";
  badge.textContent = authorizationLabel(step.decision);
  card.append(badge);

  const outcome = document.createElement("span");
  outcome.className = "badge outcome";
  outcome.textContent = outcomeLabel(step.decision);
  card.append(outcome);

  if (step.decision.outcome === "refuse") {
    const reason = document.createElement("p");
    reason.className = "reason";
    reason.textContent = step.decision.reason;
    card.append(reason);
  }

  return card;
}

/**
 * Render a policy-agent demo run into a container: one card per step with autonomous vs
 * human-authorized badges and accepted/rejected state. The browser loads {@link ../viz.js}
 * (classic script on `globalThis`); vitest uses this typed entrypoint.
 *
 * @param run - the demo run from {@link runDemo} or the CLI `--json` output.
 * @param container - the DOM element to populate.
 */
export function renderViz(run: DemoRun, container: HTMLElement): void {
  container.replaceChildren();
  container.classList.add("demo-viz");

  const heading = document.createElement("h1");
  heading.textContent = "Agent authorization demo";
  container.append(heading);

  const list = document.createElement("section");
  list.className = "step-list";
  for (const step of run.steps) {
    list.append(renderStep(step));
  }
  container.append(list);
}
