# Issues — escalations awaiting review

Append-only, newest first. See [`PROCESS.md`](PROCESS.md) for what must be escalated and the
required format. Resolved issues are kept (status flipped to `RESOLVED`) for an audit trail.

<!-- VAULT-LINK: design-changing resolutions are folded back into the design note's
     "Blockers & open design decisions" section (vault = canonical for design). -->

---

## ISSUE-0005 · Phase-2 · Adversarial security audit — 11 confirmed findings (1 high, 8 medium, 2 low)

- **Status:** RESOLVED · 2026-06-24 — all confirmed findings remediated and verified. F2/F6/F7
  (batch 1), F1/F3 (batch 2), F4/F5 (batch 3) implemented test-first per the recorded Decision; F8 =
  [ISSUE-0004] (RESOLVED). The pending out-of-sandbox confirmation is done: the freshly-built `.so`
  (post-F1/F3/F4/F5) passes the full `cargo test -p gate-tests --features bpf-program` primary gate
  (7 on-chain must-fail + happy-full + the F1/F3/F5/F6 negatives), with host `cargo test --workspace`
  - clippy `--all-features -D warnings` + deny clean. The optional upstream SAN/`iss` filing (Option 4)
    is tracked under [ISSUE-0003] and does not gate Phase 2.
- **Blocks:** nothing today — the deployed gate has **0 critical** findings and no forgery/replay/
  signer/expiry/audience bypass against a correctly-operated live system (the litesvm must-fail suite
  holds). The findings are fail-open-**under-conditions**, defense-in-depth, a DoS, and test/CI gaps.
- **What happened:** a 9-surface adversarial audit (53 agents; each finding independently verified
  against source, 32 false positives refuted) of the on-chain gate + off-chain stack + tests. Run
  against the working tree incl. the uncommitted off-chain issuer verification. Confirmed findings,
  de-duplicated, with suggested disposition:
  - **F1 [HIGH] Registry admin = first caller (init_issuer_registry front-run).** `init_issuer_registry`
    sets `registry.admin = signer` with no authority guard (`lib.rs:91-96,206-223`); the singleton PDA
    is seeded only by `[b"issuer_registry"]`. On a fresh deploy an attacker can front-run the operator's
    init, become the **permanent** registry admin (no `set_admin`), then `add_trusted_issuer` +
    `attest_holder` arbitrary keys → condition 7 (the Option-A trust anchor) is attacker-controlled and
    forged-trust presentations pass. Bounded by the deploy→init race (detectable; re-deploy recovers).
    **Fix:** bind `admin` to the program's upgrade authority (constrain `ProgramData.upgrade_authority`)
    or a hardcoded pubkey, + a must-fail test that a non-authority cannot init. _Interface change → user
    sign-off._
  - **F2 [HIGH/process] CI never runs the bpf-program primary gate.** `.github/workflows/ci.yml` runs
    only `cargo test --workspace` (no `bpf-program` feature, no `anchor build`); the e2e workflow defers
    deploy. So the litesvm dispatched-handler tests — _the_ primary acceptance gate — are unverified in
    automation (only manual/local). This is why the missing negatives below went unnoticed. **Fix:** a
    CI job that runs `anchor build` then `cargo test -p gate-tests --features bpf-program`.
  - **F3 [MEDIUM] Issuer revocation does not cascade.** `remove_trusted_issuer` closes the
    `IssuerAttestation`, but `assert_holder_trusted` (`issuer.rs:116-125`) only checks the `HolderBinding`
    exists — it never re-reads the attestation, so already-bridged holders keep passing condition 7
    after their issuer is revoked. **Fix:** add the `issuer_attestation` account to
    `VerifyBoundPresentation` and require it exist (re-derived from `binding.issuer`) at gate time.
    _Account-layout/design change → user sign-off._
  - **F4 [MEDIUM] On-chain KB-JWT claim-matching is a substring scan → parser differential.**
    `contains_string_claim` (`binding.rs:147-157`) and `parse_iat_claim`'s first-match accept duplicate
    / extra `nonce`/`aud`/`iat` claims and match position-independently; a crafted payload could be
    read differently on-chain (substring) vs off-chain (JSON). Not a confirmed direct fail-open, but a
    non-canonical-input defect. **Fix:** a no-std compact-JSON scanner that matches a key only at a
    member boundary, takes its single value, and rejects a duplicate key.
  - **F5 [MEDIUM] Nonce-PDA prefunding griefing (DoS).** `nonce::consume_nonce` uses
    `system_program::create_account`, which fails if the PDA already holds lamports; a flow observer can
    prefund the (deterministic) nonce PDA 1 lamport to permanently block that exact presentation.
    **Fix:** prefund-resilient creation (transfer top-up → `allocate` → `assign`), as Anchor `init` does.
  - **F6 [MEDIUM] Root-of-trust + PDA-substitution guards have no negative tests.** The `program_id`
    introspection guard (`introspection.rs:121-123`, code 6007), `NoncePdaMismatch` (6008), and
    `HolderBindingPdaMismatch` (6010) have **no** must-fail test — a refactor weakening them merges
    green. (The shipped guards are correct; this is regression risk on the most security-critical lines.)
    **Fix:** add litesvm negatives for each.
  - **F7 [LOW] `holder_key_hash` has a Rust KAT but no TS parity test;** `issuer.rs` docstring overclaims
    an off-chain parity that isn't written. **Fix:** add the TS known-answer test + correct the docstring.
  - **F8 [LOW/known] Phase-1 e2e builds a stale 4-account gate tx** (missing `holder_binding`) — this is
    [ISSUE-0004], already deferred to P2-T19.

- **Suggested disposition:** F2 (CI) + F6/F7 (test/coverage) are clear-cut, no design change — fix now,
  test-first. F1 (admin authority), F3 (revocation cascade), F4 (JSON scanner), F5 (DoS) touch the
  security-critical program's interface/behavior — recommend fixing test-first **after** a user decision
  on approach. F8 is already tracked.
- **Recommendation:** fix F2 + F6 + F7 immediately (they also harden every later change); take F1 and F3
  next as the two genuinely security-relevant gate changes; then F4, F5. Each as its own red→green task.
- **Progress (2026-06-24):** **F2/F6/F7 remediated** (user-chosen first batch; adversarially re-verified
  non-vacuous). F2 — a `gate-bpf` CI job builds the `.so` and runs `cargo test -p gate-tests --features
bpf-program` (the primary gate now runs in CI). F6 — must-fail negatives for the `program_id`
  introspection guard (6007, host) and the nonce/holder-binding PDA-substitution guards (6008/6010,
  bpf). F7 — `@eudi/adapter-solana` `holderKeyHash` + a Rust↔TS KAT.
- **Progress (2026-06-24, batch 2): F1 + F3 implemented test-first; all in-sandbox gates green
  (`cargo fmt`/`clippy --all-features`/`test --workspace`/`deny`; bpf suite compiles) + each
  adversarially re-verified (PASS).** F1 — `init_issuer_registry` binds the admin to the program's
  **upgrade authority** via Anchor's canonical ProgramData constraint (`UnauthorizedRegistryAdmin`
  on a non-authority init; the front-run is closed, no hardcoded key). New bpf must-fail + happy
  tests; the litesvm harness gains `set_program_upgrade_authority` (litesvm loads programs with
  `upgrade_authority == None`). F3 — `verify_bound_presentation` gains an `issuer_attestation`
  account; `assert_holder_trusted` re-derives it from the `HolderBinding`'s stored issuer and
  requires it to still exist, so revoking an issuer cascades to its holders (`UntrustedIssuer`). New
  `IssuerAttestationPdaMismatch` (6011) guard + a revocation-cascade bpf test (with positive control)
  - an attestation-substitution must-fail. **Pending: the USER must `anchor build` (out-of-sandbox)
    then `cargo test -p gate-tests --features bpf-program` to confirm the bpf tests pass — the program
    changed, so the on-disk `.so` is stale.** The F1 adversarial review caught a sibling-test regression
    (`phase2_issuer_attestation.rs` init paths needed the upgrade-authority setup) — fixed.
    **Off-chain follow-up:** the gate tx is now 6 accounts (…, `holder_binding`, `issuer_attestation`,
    `system_program`); the off-chain/TS builder (already stale per [ISSUE-0004], deferred to P2-T19)
    must add `issuer_attestation` as the 5th account when P2-T19 builds the condition-7 TS path.
- **Progress (2026-06-24, batch 3): F4 + F5 implemented test-first; all in-sandbox gates green + each
  adversarially re-verified (PASS, no must-fix).** F4 — the on-chain KB-JWT claim matching is now a
  minimal compact-JSON top-level-member scanner (`binding.rs::object_member`) instead of a
  position-independent substring scan: it matches a key only at a member boundary, reads its single
  value, and fails closed on malformed JSON or a duplicate key, closing the parser differential with
  the off-chain verifier (`nonce`/`aud`/`iat`). Host tests pin the differential (nested decoy,
  duplicate key, escaped/non-string value, truncated input — each would have passed the old scan); a
  differential-fuzz against a real JSON parser found no looser case. F5 — `nonce::consume_nonce` is
  now prefund-resilient (top-up shortfall → `allocate` → `assign`, all PDA-signed), so an attacker
  pre-funding the deterministic nonce PDA can no longer DoS that presentation; the one-time-use check
  is unchanged and still precedes any state change. New bpf prefund test. **Pending: the USER's
  `anchor build` + `cargo test -p gate-tests --features bpf-program` confirms the bpf suite (F1/F3/F5
  tests + no regression to F4's gate-level use) — F4's own scanner tests are host and already pass.**
  With F4 + F5 done, **all confirmed findings F1–F7 are remediated**; F8 is [ISSUE-0004] (phase-1 e2e),
  deferred to P2-T19.
- **Decision:** F1 → **bind admin to the program upgrade authority** (ProgramData constraint, no
  hardcoded key); F3 → **add the issuer-attestation re-check at gate time** (revocation cascade); F4 →
  **compact-JSON member scanner**; F5 → **prefund-resilient nonce creation**. All decided/implemented
  by the user's batches on 2026-06-24. Remaining audit work: none (F8 tracked as ISSUE-0004 / P2-T19).

---

## ISSUE-0004 · P2-T19 · Phase-1 validator e2e broken by gate condition 7 (issuer trust)

- **Status:** RESOLVED · 2026-06-24 — `phase1.e2e.spec.ts` rebuilt onto the shared 6-account gate-tx
  builder + the trusted-issuer bootstrap; `pnpm --filter @eudi/e2e test` is 17/17 green on a real
  validator (P2-T19). The fix is the reusable `e2e/src/gate-tx.ts` + `registry-setup.ts` builders, not
  throwaway TS — exactly option (b).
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
- **Progress (2026-06-24):** the condition-7 TS tx-builder layer + the e2e wiring this fix needs are
  now BUILT + in-sandbox-verified (option (b), via reusable builders — not throwaway TS).
  `@eudi/adapter-solana` gains `build{InitIssuerRegistry,AddTrustedIssuer,AttestHolder}Data` (Anchor
  discriminators pinned, verified against the generated IDL); `e2e/src/gate-tx.ts` assembles the
  **6-account** gate tx + the registry-bootstrap ixs (PDA known-answers + a 6-account-layout assertion
  in `e2e/test/gate-tx.spec.ts`); `e2e/src/registry-setup.ts` adds the admin keypair, the off-chain
  bridge inputs, and an idempotent `bootstrapTrustedHolder`. **`phase1.e2e.spec.ts` is rebuilt onto the
  6-account tx + bootstrap — this issue's fix is implemented in code.** In-sandbox GREEN: tsc + oxlint +
  oxfmt + vitest. **Flip to RESOLVED** once the user runs `pnpm install` (new `@eudi/agent` dep) +
  `pnpm --filter @eudi/e2e test` green on a real validator (admin = the program upgrade authority).

---

## ISSUE-0003 · P2-T09 · Credo holder rejects the EUDI test issuer (cert SAN ≠ iss)

- **Status:** RESOLVED · 2026-06-24 — the re-probe of the live issuer (the P2-T09-start mandate)
  confirms the SAN ≠ `iss` bug PERSISTS (a fresh PID re-fetched 2026-06-24 still has
  `iss = https://backend.issuer.eudiw.dev` and a DS cert whose only SAN is `DNS:issuer.eudiw.dev`).
  Resolved per the decided plan: the credential is received via the off-chain-verify path (the capture
  script recovers the issued, key-bound credential; trust is decided off-chain by `verifyIssuerTrusted`
  — Option-A) and a fresh real PID flows through the full holder→verifier→gate pipeline (P2-T09 /
  P2-T19, 17/17 e2e green). The mismatch is documented upstream (Option 4 —
  `docs/upstream/eudi-issuer-san-iss-mismatch.md`) and now **reconciled** (probe
  `scripts/probe-eudi-issuer.ts`, 2026-06-24): the canonical SD-JWT VC issuer `issuer-backend.eudiw.dev`
  (`PID DS - 04`) is internally consistent, while the documented `issuer.eudiw.dev` offer flow issues
  credentials whose `iss` (`backend.issuer.eudiw.dev`) is in no SAN of its `PID DS - 01` leaf — a real
  but **narrowly-scoped, low-urgency** defect (a reverse-proxy hostname leak — DS-01/DS-04 share the CA
  and validity window, so not a stale cert). **Already tracked upstream — no filing needed:**
  [`eudi-srv-web-issuing-eudiw-py` #161](https://github.com/eu-digital-identity-wallet/eudi-srv-web-issuing-eudiw-py/issues/161)
  (opened 2026-05-11; maintainer-confirmed 2026-05-20 that `iss` should be `https://issuer.eudiw.dev`,
  fix pending) — confirming our reconciliation, the repo, and the chosen fix. The Option-4 action is
  CLOSED. The PoC's receive blocker — this issue — is resolved regardless (`iss`-vs-SAN is never checked
  on-chain or off-chain in this design).
- **Opened:** 2026-06-21
- **Blocks:** P2-T09 (automated real `issuer.eudiw.dev` OpenID4VCI receive flow). Does **not** block
  P1-T03 — the offline fixture was captured via the workaround below.
- **What happened:** issuer.eudiw.dev signs its PID (`urn:eudi:pid:1`, `dc+sd-jwt`) with an x5c
  document-signer cert whose only SAN is `issuer.eudiw.dev`, but sets the credential `iss` to
  `https://backend.issuer.eudiw.dev`. Credo 0.7's OpenID4VCI holder strict-verifies every received
  credential (`SdJwtVcService.assertValidX5cJwtIssuer`), which requires the `iss` host to match a
  cert SAN-URI/SAN-DNS — so `requestCredentials` throws _"The 'iss' claim … does not match a
  'SAN-URI' name …"_. The credential is otherwise valid and bound to our key. (There is also no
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

- **Status:** RESOLVED · 2026-06-24 — obsolete (Option 1). The repo is initialized (40+ commits) and
  the Solana/Anchor toolchain is installed: `anchor`, `cargo-build-sbf`, and `solana` resolve, and the
  bpf-program gate builds + runs the deployed `.so`. The one-time bootstrap was done by the user; the
  agent now runs cargo/pnpm/anchor against the live toolchain.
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
- **Decision:** Option 1 (user, 2026-06-20) — bootstrap run out-of-sandbox; resolved.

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
