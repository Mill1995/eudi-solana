# Process — TDD, Definition of Done & the honesty gate

This file is the rulebook. It is intentionally short and binding.

## The one rule everything serves

> A task is `- [x]` only when a named, committed test proves it, with lint/types/clippy/fmt
> clean — and **a test is never weakened to get there.** When honesty and green can't
> coexist, work stops and the task becomes an escalation in [`ISSUES.md`](ISSUES.md).

## Per-task TDD loop

1. **Pick** the lowest-ID unblocked task (all its `Depends on` are `- [x]`, no open blocking issue).
2. **RED** — write exactly the test named in the task's *Verifying test* field. Run it; confirm
   it fails for the *right reason* (missing behavior, not a typo). Negative tests must assert a
   **specific** error variant (`GateError::X` / a named revert), never "any failure".
3. **GREEN** — write the minimum production code to pass. No test edits beyond the one just written.
4. **REFACTOR** under green — ≤100 lines/fn, complexity ≤8, ≤5 positional params, ≤100-char lines,
   absolute imports (no `..`), Google-style docstrings, newtypes over primitives, `tracing` not
   `println`, `thiserror`/anchor `#[error_code]` for errors.
5. **VERIFY (zero warnings)** — all clean:
   `cargo fmt --check` · `cargo clippy --all-targets --all-features -- -D warnings` ·
   `cargo test --workspace` · `cargo deny check` · `oxfmt --check .` · `oxlint` ·
   `tsc --noEmit` · `vitest run`. Locally: `pnpm verify` mirrors CI.
6. **HONESTY CHECK** — green must NOT have required weakening/`.skip`/`.only`/looser assertions on
   this or any sibling test. If it did → STOP, revert the weakening, open an issue. A diff touching
   both tests and source needs a `TEST-CHANGE-JUSTIFIED:` commit trailer (enforced by the commit-msg
   hook, `scripts/check-test-integrity.sh`).
7. **TICK** — flip `- [ ]` → `- [x]` and fill the **Status** with `YYYY-MM-DD · <commit SHA>`.
   Commit with the task ID in the subject, e.g. `P2-T11: replay rejection (red→green)`.
8. **Update the dashboard** counts in [`ROADMAP.md`](ROADMAP.md) (or run `pnpm progress`).

## Definition of Done (copy per task)

```
- [ ] Verifying test exists and is committed
- [ ] It failed first for the right reason (red observed)
- [ ] Production code makes it pass (green)
- [ ] No test weakened / skipped / .only'd / assertions loosened
- [ ] Full suite green (not just the new test)
- [ ] cargo fmt + clippy -D warnings + cargo deny clean
- [ ] oxfmt + oxlint + tsc --noEmit + vitest clean
- [ ] (must-fail tasks) asserts the SPECIFIC error/revert
- [ ] Status filled with date + commit SHA
- [ ] No open blocking ISSUES.md entry for this task
```

## Test layers

- **L — Rust litesvm** (`tests/gate/tests/*.rs`): the PRIMARY acceptance gate. Runs the real
  secp256r1 precompile in-process (litesvm `precompiles` feature + litesvm's mainnet feature set).
  The six on-chain gate conditions and seven on-chain must-fail cases live here — fast,
  deterministic, no validator. (`sd_hash`/claim-swap is verified off-chain at the **E** layer — ADR-0006.)
- **T — TS vitest unit/contract** (`packages/*/test/*.spec.ts`): off-chain logic — commitment
  parity, the swappable-signer contract suite, adapters, agent policy.
- **E — TS vitest e2e** (`e2e/test/*.e2e.spec.ts`): one per phase, against a real
  `solana-test-validator` (+ the EUDI verifier container from Phase 2). Proves real-runtime parity.

## Phase sign-off

A phase is done iff: every task `- [x]` (or `~~dropped~~` with an issue ref); the phase's full
suite green in one clean CI run; the design note's phase acceptance gate met verbatim (for Phase 2,
the IFF benchmark in [`ROADMAP.md`](ROADMAP.md)); and it is **reported to the user** before the next
phase starts. The user is the reviewer of record for phase transitions.

## Issue-escalation protocol

Record in [`ISSUES.md`](ISSUES.md) (append-only, newest first, status `AWAITING USER REVIEW`).
**Mandatory escalation** when: a test can't be satisfied without weakening it; an upstream library
limit (e.g. Credo can't sign a P-256 KB-JWT); the precompile doesn't work under the chosen runner;
a design-note assumption proves false; or a security concern (TOCTOU on nonce consumption,
malleability not actually rejected, a replay window). Each entry: what happened · task/test ·
why it matters · options with tradeoffs · recommendation · `Decision:` (user fills in). The blocked
task stays `- [ ]` and points at the issue. Design-changing resolutions are folded back into the
vault note's **"Blockers & open design decisions"** section (the vault is canonical for design).

Ordinary red→green iteration, refactors, renames, and picking a reasonable PDA seed do **not** escalate.

## Toolchain matrix

The pinned on-chain matrix (anchor-lang 1.0.2 / litesvm 0.13.0 / solana-sdk 4.0.0 /
solana-secp256r1-program 3.0.0 / agave-feature-set 4.0.0) **resolves** (`Cargo.lock` committed,
validated 2026-06-20). If a future bump breaks resolution or compilation, that is a P0 issue — do
**not** silently downgrade. Known-good fallback constellation if needed: Anchor 0.31.1 + Solana 2.1.x.
The `@coral-xyz/anchor` TS client (npm latest 0.32.1) lags the 1.0 Rust crate; the TS side primarily
uses `@solana/web3.js`, so this lag is not on the critical path — confirm only if/when the anchor TS
client is actually needed.
