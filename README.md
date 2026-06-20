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

A holder's EUDI wallet signs (P-256) a challenge that binds *this exact* Solana account + action +
a fresh nonce. The Solana program verifies that signature on-chain via the SIMD-0075 precompile
(by **introspecting** it through the Instructions sysvar — precompiles are not CPI-callable),
re-derives the commitment, binds the actual transaction signer, and gates the action — all atomic.
The headline showcase is **human-authorization for agents**: a "a verified accountable human
sanctioned this" proof attached to an autonomous agent's high-value transactions.

## Layout

```
programs/eudi-gate/   on-chain gate (Rust + Anchor)
tests/gate/           Rust litesvm acceptance tests (PRIMARY test layer; runs the precompile)
packages/             chain-agnostic core, swappable signers, Solana adapter, agent (TypeScript)
e2e/                  TS e2e vs solana-test-validator (+ EUDI verifier container)
docs/                 design snapshot + exact protocol byte-layouts + ADRs
plans/                ROADMAP / PROCESS / ISSUES + per-phase tickable tasks
```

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

## License

Apache-2.0 — see [`LICENSE`](LICENSE).
