// Browser build of src/viz.ts — keep in sync. Loaded as a classic script (not type=module)
// so static servers never mis-label it as video/mp2t (.ts) or choke on ES imports.

function authorizationLabel(decision) {
  if (decision.outcome === "refuse") {
    return "rejected";
  }
  return decision.mode === "human-authorized" ? "human-authorized" : "autonomous";
}

function outcomeLabel(decision) {
  return decision.outcome === "proceed" ? "accepted" : "rejected";
}

function renderStep(step) {
  const card = document.createElement("article");
  card.className = "step-card";
  card.dataset.actionId = step.action.id;
  card.dataset.authorization = authorizationLabel(step.decision);
  card.dataset.outcome = outcomeLabel(step.decision);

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

function renderViz(run, container) {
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

globalThis.renderViz = renderViz;
