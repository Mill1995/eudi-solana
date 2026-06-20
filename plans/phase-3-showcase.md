# Phase 3 — Showcase: human-authorization for agents

<!-- VAULT-LINK: design note → "Concrete walkthrough: Human-authorization for agents" and "Build roadmap" / "Phase 3". -->

**Goal:** a scripted policy-agent that, before a high-value Solana action over its threshold, requires
a "a verified accountable human sanctioned this" P-256 proof bound to that exact transaction — a clean
on-chain human-authorized vs autonomous distinction. Demo = a CLI run showing the gated tx pass/fail +
a minimal web viz. Claim scoped to *"a verified accountable human"* (uniqueness/nullifiers are V2).

**Acceptance gate (P3-T05):** the scripted demo runs accept + reject end-to-end.
_Build-in-public line:_ "a government-grade human-in-the-loop primitive no other wallet stack offers."

> Layers: **T** vitest · **E** e2e vs validator.

---

- [ ] **P3-T01** — Policy-agent refuses a high-value tx without a valid bound human-sanction proof
  - **Verifying test:** `packages/agent/test/policy.spec.ts` (**T**)
  - **Acceptance:** a transfer over the configured threshold is refused unless accompanied by a valid human-sanction proof bound to that exact action.
  - **Depends on:** P2-T20 · **Type:** must-fail · **Status:**

- [ ] **P3-T02** — High-value tx proceeds with a valid bound human-sanction proof; low-value stays autonomous
  - **Verifying test:** `packages/agent/test/policy.spec.ts` (**T**)
  - **Acceptance:** above-threshold with a valid proof executes (flagged human-authorized); below-threshold runs autonomously.
  - **Depends on:** P3-T01 · **Type:** happy-path · **Status:**

- [ ] **P3-T03** — CLI surfaces the verify / accept / reject decision
  - **Verifying test:** `packages/agent/test/cli.spec.ts` (**T**)
  - **Acceptance:** the CLI prints `accept` on valid, and `reject` + the specific reason on invalid.
  - **Depends on:** P3-T02 · **Type:** happy-path · **Status:**

- [ ] **P3-T04** — Minimal web viz renders autonomous-vs-human-authorized state
  - **Verifying test:** `apps/web-viz/test/viz.spec.ts` (**T**, jsdom)
  - **Acceptance:** the viz renders accepted/rejected + autonomous/human-authorized state from real run output.
  - **Depends on:** P3-T03 · **Type:** happy-path · **Status:**

- [ ] **P3-T05** — Phase-3 acceptance gate
  - **Verifying test:** `e2e/test/phase3.e2e.spec.ts` (**E**) + Phase-3 specs green
  - **Acceptance:** on a real validator, a high-value tx WITHOUT a valid human proof is rejected; WITH a valid bound proof it lands and is on-chain-distinguishable as human-authorized. Reported to the user.
  - **Depends on:** P3-T04 · **Type:** gate · **Status:**
