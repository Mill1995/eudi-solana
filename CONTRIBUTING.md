# Contributing

This is a build-in-public proof of concept. The workflow is strict, test-first, and documented in
[`plans/PROCESS.md`](plans/PROCESS.md). The essentials:

## Test-driven, always

- Every task in `plans/phase-*.md` names a **Verifying test**. Write that test first (it must fail
  for the right reason), then make it pass, then refactor under green.
- A task is ticked `- [x]` only when its test passes **and** `pnpm verify` is clean.
- **Never weaken a test to make code pass.** Negative tests assert a *specific* error variant. If
  green can't be reached honestly, STOP and open an entry in [`plans/ISSUES.md`](plans/ISSUES.md).
  A commit touching both tests and source needs a `TEST-CHANGE-JUSTIFIED:` trailer (enforced by a hook).

## Before you commit

```bash
pnpm verify     # fmt + lint + typecheck + vitest + cargo fmt/clippy/test/deny
prek run        # the same checks as git hooks (incl. the honesty gate)
```

- Zero warnings. Clippy runs with `-D warnings`; oxlint/oxfmt and `tsc --noEmit` must be clean.
- Conventional, imperative commit subjects prefixed with the task ID, e.g.
  `P2-T11: replay rejection (red→green)`.
- Never commit secrets or keypairs (`.gitignore` covers them).

## Code style

Rust and TypeScript standards are encoded in the configs (`Cargo.toml` lints, `.oxlintrc.json`,
`tsconfig.base.json`, `oxfmt.toml`): ≤100 lines/function, complexity ≤8, ≤5 positional params,
≤100-char lines, absolute imports (no `..`), newtypes over primitives, typed errors (no panics).

## Design changes

The canonical design lives in the Obsidian vault (see `DESIGN.local.md`); the repo holds a snapshot at
[`docs/design/EUDI-Wallet-and-Solana.md`](docs/design/EUDI-Wallet-and-Solana.md). Design-changing
decisions are folded back into the note's "Blockers & open design decisions" section, then the snapshot
is refreshed at the next milestone.
