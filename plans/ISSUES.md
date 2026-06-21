# Issues — escalations awaiting review

Append-only, newest first. See [`PROCESS.md`](PROCESS.md) for what must be escalated and the
required format. Resolved issues are kept (status flipped to `RESOLVED`) for an audit trail.

<!-- VAULT-LINK: design-changing resolutions are folded back into the design note's
     "Blockers & open design decisions" section (vault = canonical for design). -->

---

## ISSUE-0002 · scaffold · cargo-deny advisories ignored (transitive Solana deps)
- **Status:** RESOLVED · 2026-06-20 · user accepted the justified `ignore` list (Option 1); re-audit on each Solana/Anchor bump.
- **Opened:** 2026-06-20
- **Blocks:** nothing (resolved so CI is green); flagged for a security decision.
- **What happened:** `cargo deny check` initially failed on 7 RustSec advisories — all in the
  TRANSITIVE Solana/Anchor dependency tree, none in our code, none upgradable independently of
  the pinned Solana stack. Two are vulnerabilities, five are "unmaintained":
  - `RUSTSEC-2022-0093` ed25519-dalek double-public-key signing oracle (1.x)
  - `RUSTSEC-2024-0344` curve25519-dalek `Scalar` sub timing variability
  - `RUSTSEC-2021-0139` ansi_term · `RUSTSEC-2024-0388` derivative · `RUSTSEC-2024-0436` paste ·
    `RUSTSEC-2025-0141` bincode 1.x · `RUSTSEC-2025-0161` libsecp256k1 (all unmaintained)
- **Why it matters:** these are the well-known advisories every Solana program inherits today.
  More precisely (verified via `cargo tree`): the two vulnerable versions (ed25519-dalek 1.0.1,
  curve25519-dalek 3.2.0) are reachable **only** through `litesvm → gate-tests` (a `publish = false`
  test crate). The deployed `eudi-gate` program tree carries **no** ed25519-dalek and only the
  **patched** curve25519-dalek 4.1.3 — so the shipped artifact is patched/absent, not merely
  "exposed-but-unexploitable".
- **Options (with tradeoffs):**
  1. Ignore them in `deny.toml` with per-ID justification (done) — green CI; revisit on each
     Solana/Anchor bump. _Chosen, pending your confirmation._
  2. Block on upstream fixes — would stall the project on dependencies we don't control.
- **Recommendation:** Option 1; re-audit the ignore list whenever the Solana stack is bumped.
- **Decision:** Accepted (Option 1) — 2026-06-20.

---

## ISSUE-0001 · scaffold · git init + toolchain install are sandbox-blocked
- **Status:** AWAITING USER REVIEW
- **Opened:** 2026-06-20
- **Blocks:** the initial commit; full Rust compilation; `anchor build`; the on-chain e2e.
- **What happened:** During the scaffold pass, the command sandbox denies writes to `.git/`
  (so `git init` and commits fail) and to `~/.local/share` and `~/.avm` (so the Solana CLI
  installer and `avm`/Anchor installs fail). Network and repo-dir writes work, so all files,
  configs, the `plans/` system, and `Cargo.lock` were produced successfully; only these
  environment mutations could not run in-sandbox.
- **Why it matters:** Per the project rule, environment changes the agent cannot perform are
  surfaced rather than worked around. The dependency matrix already resolves (`Cargo.lock`
  committed), but compiling the Rust tree and building the program need the Solana/Anchor
  toolchain installed.
- **Options (with tradeoffs):**
  1. Run the bootstrap commands yourself via the session `!` prefix (see README "Toolchain
     bootstrap"). Simple, no sandbox change; output lands in the session. _Recommended._
  2. Adjust the Claude Code sandbox to allow writes to `.git/`, `~/.local/share`, and `~/.avm`,
     then the agent runs them. More setup; keeps everything agent-driven.
  3. Defer entirely until Phase 0 begins.
- **Recommendation:** Option 1 for the one-time toolchain bootstrap + `git init`; thereafter the
  agent can run cargo/pnpm/anchor inside the sandbox (repo-dir and `~/.cargo` are writable).
- **Decision:** _(user fills in)_

---

## Template (copy for new issues)

```
## ISSUE-000N · <task-id or area> · <one-line title>
- **Status:** AWAITING USER REVIEW
- **Opened:** YYYY-MM-DD
- **Blocks:** <task IDs / what is stuck>
- **What happened:** <facts; the failing test/assertion>
- **Why it matters:** <impact on the design's core claim>
- **Options (with tradeoffs):**
  1. ...
  2. ...
- **Recommendation:** <one>
- **Decision:** _(user fills in)_
```
