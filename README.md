# EUDI Wallet × Solana

Binding an EU Digital Identity (EUDI) Wallet to Solana on-chain actions via the shared
**P-256 (secp256r1)** curve and Solana's **SIMD-0075** precompile — so a government-verified
identity can sanction an on-chain action with no trusted middleman.

> **Design & rationale:** [`docs/design/EUDI-Wallet-and-Solana.md`](docs/design/EUDI-Wallet-and-Solana.md)
> — the full concept, architecture, and the v1 resolved decisions (a snapshot of the canonical
> Obsidian design note).
> **Build plan & status:** [`plans/ROADMAP.md`](plans/ROADMAP.md) — the tickable, per-phase, TDD plan.
> **How we work:** [`plans/PROCESS.md`](plans/PROCESS.md) — red→green, the honesty gate, escalation.

## What it does

A holder's EUDI wallet signs (P-256) a challenge that binds _this exact_ Solana account + action +
a fresh nonce. The Solana program verifies that signature on-chain via the SIMD-0075 precompile
(by **introspecting** it through the Instructions sysvar — precompiles are not CPI-callable),
re-derives the commitment, binds the actual transaction signer, and gates the action — all atomic.
The headline showcase is **human-authorization for agents**: a "a verified accountable human
sanctioned this" proof attached to an autonomous agent's high-value transactions.

## Repository structure

A monorepo with two halves that meet at the P-256 curve: an **on-chain** Rust/Anchor program
(verified by fast Rust tests) and an **off-chain** TypeScript workspace (the holder, the binding
core, the chain adapters, the showcase agent). Supporting it: a tickable TDD plan, design/protocol
docs, and the tooling/guardrail config.

```
eudi-solana/
├── programs/eudi-gate/        ON-CHAIN — the Anchor program (Rust)
│   └── src/{lib,error}.rs       gate entrypoints + typed GateError; introspects the precompile
├── tests/gate/                ON-CHAIN TESTS — Rust litesvm suite (PRIMARY acceptance gate)
│   └── tests/phase0_*.rs        runs the real secp256r1 precompile in-process; the on-chain gate
│                                conditions + every on-chain must-fail case prove out here
│
├── packages/                  OFF-CHAIN — TypeScript workspace (pnpm), one package per concern
│   ├── proof-core/              chain-agnostic types + ports ONLY (zero chain/crypto deps)
│   ├── signer-mock/             Phase-0 hand-rolled ES256 holder (@noble/curves)
│   ├── signer-credo/            Phase-1 real EUDI wallet holder (credo-ts)
│   ├── signer-contract/         shared suite every ProofSigner must pass (the swap seam)
│   ├── adapter-solana/          builds the Solana tx (precompile ix + gate ix)
│   ├── adapter-contract/        scaffold; the shared ChainAdapter suite lands with EVM (Phase 4)
│   ├── verifier-client/         talks to the self-hosted EUDI verifier (Phase 2)
│   └── agent/                   Phase-3 scripted human-authorization policy agent + CLI
├── apps/web-viz/              OFF-CHAIN — minimal autonomous-vs-human-authorized visualization
├── e2e/                       INTEGRATION — TS tests vs a real solana-test-validator
│                                (+ the EUDI verifier container); one e2e per phase
│
├── plans/                     EXECUTION — source of truth for status (plugin-free Markdown)
│   ├── ROADMAP.md               index + progress dashboard + vault backlink
│   ├── PROCESS.md               the TDD loop, Definition of Done, the honesty gate
│   ├── ISSUES.md                append-only escalation log (issues awaiting review)
│   └── phase-{0..4}-*.md         the 51 tickable tasks, each naming its verifying test
├── docs/                      REFERENCE
│   ├── design/                  snapshot of the canonical Obsidian design note
│   ├── protocol/                exact byte layouts (nonce-commitment, proof-envelope)
│   └── plan/adr/                architecture decision records
├── scripts/                   progress.sh (task counts) · check-test-integrity.sh (honesty gate)
│
└── <root config>             workspace + guardrails (see below)
    ├── Cargo.toml · Cargo.lock · rust-toolchain.toml · deny.toml   Rust workspace + lints + audit
    ├── package.json · pnpm-workspace.yaml · pnpm-lock.yaml · .npmrc  TS workspace + supply chain
    ├── tsconfig*.json · vitest.config.ts · .oxlintrc.json · oxfmt.toml  TS types/tests/lint/format
    ├── Anchor.toml · docker-compose.yml                            Anchor toolchain · EUDI verifier
    ├── .pre-commit-config.yaml                                     prek hooks (delegate to pnpm scripts)
    └── .github/workflows/{ci,e2e}.yml                              CI (fast) + e2e (nightly), SHA-pinned
```

**Where to start:** read `plans/ROADMAP.md` for what's being built and what's next, `CLAUDE.md` for
how the pieces fit and the workflow rules, and `docs/design/` for the full rationale. The dependency
flow is one-directional: `proof-core` (types/ports) ← everything; concrete signers/adapters are
injected into the shared contract suites, so swapping a holder or a chain is a config change, not a
rewrite. `DESIGN.local.md` is gitignored and only holds the local path back to the Obsidian vault.

## Develop

```bash
pnpm install              # TS deps (pinned exact, ignore-scripts)
pnpm verify               # fmt + lint + typecheck + vitest + cargo fmt/clippy/test/deny
pnpm test                 # vitest (unit + contract)
cargo test --workspace    # Rust litesvm gate tests (the acceptance gate)
pnpm progress             # done/total per phase
prek install              # git hooks (incl. the honesty gate)
```

### Toolchain bootstrap (one-time)

```bash
# Solana CLI (Agave) 4.0.3
sh -c "$(curl -sSfL https://release.anza.xyz/v4.0.3/install)"
# Anchor 1.0.2 via avm
cargo install --git https://github.com/solana-foundation/anchor avm --locked --force
avm install 1.0.2 && avm use 1.0.2
```

The pinned on-chain matrix (anchor-lang 1.0.2 / litesvm 0.13 / solana-sdk 4.0.0 /
solana-secp256r1-program 3.0.0) is resolved and locked in `Cargo.lock`.

## Demo

Narrative, recording script, and reproduction steps for the real-phone walkthrough:
[`docs/demo/STORY.md`](docs/demo/STORY.md).

## License

Apache-2.0 — see [`LICENSE`](LICENSE).
