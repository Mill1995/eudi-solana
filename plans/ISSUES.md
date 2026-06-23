# Issues — escalations awaiting review

Append-only, newest first. See [`PROCESS.md`](PROCESS.md) for what must be escalated and the
required format. Resolved issues are kept (status flipped to `RESOLVED`) for an audit trail.

<!-- VAULT-LINK: design-changing resolutions are folded back into the design note's
     "Blockers & open design decisions" section (vault = canonical for design). -->

---

## ISSUE-0004 · P2-T19 · Phase-1 validator e2e broken by gate condition 7 (issuer trust)
- **Status:** DEFERRED → P2-T19 (user decision 2026-06-22)
- **Opened:** 2026-06-22
- **Blocks:** nothing on the primary path. `pnpm verify` and the default `cargo test` stay green; the
  litesvm `bpf-program` suite (the PRIMARY gate) fully covers condition 7. Only the user-run
  `pnpm --filter @eudi/e2e test` (phase1.e2e.spec.ts) is affected.
- **What happened:** P2-T07 made the trusted-issuer check (condition 7) a mandatory part of
  `verify_bound_presentation`, adding a required `holder_binding` account. `e2e/test/phase1.e2e.spec.ts`
  builds the gate tx with the old 4-account layout and no registry/attestation setup, so it now fails
  (missing account / `UntrustedIssuer`).
- **Why it matters:** the phase-1 real-validator e2e is the cross-runtime parity check; leaving it red
  means no validator-level coverage of the post-condition-7 gate until it is updated.
- **Options:** (a) update phase1.e2e.spec.ts now — needs new TS builders for `init_issuer_registry` /
  `add_trusted_issuer` / `attest_holder` (the e2e has none); (b) fold that setup into **P2-T19** (the
  full real-flow e2e), which builds the issuer-instruction TS path anyway.
- **Recommendation:** (b) — avoids throwaway TS now and aligns the e2e work with P2-T19.
- **Decision:** Deferred to P2-T19 (user, 2026-06-22). The litesvm bpf gate covers condition 7 in the
  interim.

---

## ISSUE-0003 · P2-T09 · Credo holder rejects the EUDI test issuer (cert SAN ≠ iss)
- **Status:** DEFERRED → P2-T09 (user decision 2026-06-21)
- **Opened:** 2026-06-21
- **Blocks:** P2-T09 (automated real `issuer.eudiw.dev` OpenID4VCI receive flow). Does **not** block
  P1-T03 — the offline fixture was captured via the workaround below.
- **What happened:** issuer.eudiw.dev signs its PID (`urn:eudi:pid:1`, `dc+sd-jwt`) with an x5c
  document-signer cert whose only SAN is `issuer.eudiw.dev`, but sets the credential `iss` to
  `https://backend.issuer.eudiw.dev`. Credo 0.7's OpenID4VCI holder strict-verifies every received
  credential (`SdJwtVcService.assertValidX5cJwtIssuer`), which requires the `iss` host to match a
  cert SAN-URI/SAN-DNS — so `requestCredentials` throws *"The 'iss' claim … does not match a
  'SAN-URI' name …"*. The credential is otherwise valid and bound to our key. (There is also no
  EUDI-preprod trust root configured; we trust the presented cert on first use, after which only the
  SAN/`iss` mismatch remains — see `packages/signer-credo/scripts/capture-eudi-fixture.ts`.)
- **Why it matters:** Phase 2's headline flow receives a real EUDI credential into the holder, and
  Credo cannot store it as-is. P1-T03's capture tool works around it by recovering the issued compact
  credential from the verification failure (issuer trust is off-chain per Option-A), but P2-T09 needs
  a deliberate, non-hacky approach.
- **Options (with tradeoffs):**
  1. Keep recovering from the verification failure (as the capture tool does). Simple; but relies on
     Credo's error format and bypasses Credo's verify entirely.
  2. Receive via the credential endpoint directly (no in-wallet verify) and verify the issuer
     **off-chain** against the eIDAS Trusted List — the Option-A design. More code; most faithful to
     the trust model.
  3. Configure a custom issuer-verification hook if Credo exposes a SAN/`iss` override. Stays inside
     Credo's flow; may not be supported in 0.7.
  4. Report the SAN/`iss` inconsistency upstream as an EUDI issuer bug (cert should carry
     `backend.issuer.eudiw.dev` as a SAN, or `iss` should be `issuer.eudiw.dev`); track until fixed.
- **Recommendation:** Option 2 for P2-T09 (matches Option-A), with Option 4 in parallel (report
  upstream). Re-confirm against the live issuer when P2-T09 starts — it may have changed.
- **Decision:** **Deferred to P2-T09** (2026-06-21). Phase 1 was unaffected (it runs on the offline
  fixture). When P2-T09 starts: (1) **re-confirm** the live `issuer.eudiw.dev` SAN/`iss` behavior
  first — it may already be fixed; (2) if still mismatched, take **Option 2** (receive via the
  credential endpoint without in-wallet verify, then verify the issuer off-chain against the eIDAS
  Trusted List — Option-A) **+ Option 4** (report the SAN/`iss` inconsistency upstream) in parallel.
  Linked from P2-T09 in [`phase-2-harden-core.md`](phase-2-harden-core.md) so it is not missed.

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
