# Build Roadmap — EUDI Wallet × Solana

> **Design reference:** [`../docs/design/EUDI-Wallet-and-Solana.md`](../docs/design/EUDI-Wallet-and-Solana.md)
> (a snapshot of the canonical Obsidian design note).
> This file is the **source of truth for execution status.** Tick boxes in the per-phase
> files as work completes; the vault note only mirrors a coarse current-phase line.

## What this is

A proof of concept that binds an EU Digital Identity (EUDI) Wallet to Solana on-chain
actions via the shared **P-256 (secp256r1)** curve and Solana's **SIMD-0075** precompile.
The work is decomposed into 5 phases, each gated by tests (see [`PROCESS.md`](PROCESS.md)).

## Progress

| Phase                 | Done | Total | Gate met |
| --------------------- | ---- | ----- | -------- |
| 0 — Hello world       | 11   | 11    | ☑        |
| 1 — Tracer bullet     | 9    | 9     | ☑        |
| 2 — Harden the core   | 21   | 21    | ☑        |
| 3 — Showcase          | 5    | 5     | ☑        |
| 4 — Real phone wallet | 2    | 6     | ☐        |
| **Total**             | 48   | 52    |          |

**Current milestone (2026-06-25):** the released EUDI reference Android wallet gates a Solana action
on a live validator — P4-T01 (`5ff2212`) + P4-T02 (`9ea2991`). A captured real-phone presentation
(`test/fixtures/phone-presentation.json`) passes the hardened Phase-2 verifier pipeline unchanged;
replay reverts `NonceConsumed`. Gate condition 4's expected `aud` is now admin-configurable on-chain
(ADR-0007) so the EU hosted verifier's `x509_hash` client_id is accepted without a redeploy.

**Remaining in Phase 4:** stretch EVM adapter (P4-T03/T04), build-in-public + funding artifacts
(P4-T05), and the phase acceptance gate (P4-T06).

Open issues: none awaiting review — all entries in [`ISSUES.md`](ISSUES.md) are `RESOLVED`.
Must-fail coverage (Phase 2): 7 / 7 on-chain negatives green + the off-chain claim-swap rejection at
the verifier (P2-T17) green.
Run `pnpm progress` (or `bash scripts/progress.sh`) for live counts.

## Phases

- [x] **[Phase 0 — Hello world](phase-0-hello-world.md)** · hand-rolled ES256 verified by the precompile on litesvm + validator; tampered/high-S provably fail.
- [x] **[Phase 1 — Tracer bullet](phase-1-tracer-bullet.md)** · a real Credo-emitted SD-JWT VC KB-JWT gates a Solana action end-to-end. _Kills the #1 integration risk._
- [x] **[Phase 2 — Harden the core](phase-2-harden-core.md)** · replay / wrong-signer / stale / expired / wrong-aud / unknown-issuer all provably fail on-chain; claim-swap (`sd_hash`) fails off-chain at the verifier; full real flow. _THE reusable artifact._
- [x] **[Phase 3 — Showcase](phase-3-showcase.md)** · scripted human-authorization-for-agents policy agent + CLI + minimal web viz.
- [ ] **[Phase 4 — Real phone wallet + funding](phase-4-real-phone-wallet.md)** · **core path green** (P4-T01–T02: real EUDI Android wallet → hardened pipeline → validator gate; ADR-0007 configurable `aud`); stretch EVM adapter (P4-T03/T04); build-in-public + Superteam/Colosseum (P4-T05/T06).

## Phase-2 success benchmark (the headline gate)

A transaction passes **IFF** (KB-JWT P-256 sig valid **AND** its `nonce` re-derives to the
bound Solana signer + action **AND** nonce fresh/unconsumed **AND** not expired **AND**
`aud` == verifier **AND** `sd_hash` matches **AND** issuer attested-trusted), and provably
**fails** on replay, wrong-signer, stale-nonce, expired, wrong-audience, unknown-issuer.
The on-chain gate enforces six of these (1–4, 6, 7); `sd_hash` is verified **off-chain by the
verifier** (ADR-0006), so the claim-swap negative is an off-chain/e2e check. Hitting this de-risks
~80% of every idea in the design note.

## Toolchain (pinned, validated 2026-06-25)

| tool               | version                                                                                                                                 | notes                                                    |
| ------------------ | --------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------- |
| rustc              | 1.95.0                                                                                                                                  | `rust-toolchain.toml`                                    |
| Solana CLI (Agave) | 4.0.3                                                                                                                                   | `Anchor.toml`, `.tool-versions`                          |
| Anchor             | 1.0.2 (avm)                                                                                                                             | `Anchor.toml`                                            |
| Node / pnpm        | 22 / 11.5.2                                                                                                                             | `.nvmrc`, `package.json`                                 |
| on-chain crates    | anchor-lang 1.0.2 · litesvm 0.13.0 · solana-{keypair,signer,transaction} 3.x · solana-secp256r1-program 3.0.0 · agave-feature-set 4.0.0 | matrix builds + smoke test green; `Cargo.lock` committed |
| TS deps            | typescript 6.0.3 · vitest 4.1.9 · oxlint 1.70.0 · oxfmt 0.55.0 · @solana/web3.js 1.98.4 · @noble/curves 2.2.0                           | pinned exact                                             |
