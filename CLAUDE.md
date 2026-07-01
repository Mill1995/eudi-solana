# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

A proof of concept that binds an EU Digital Identity (EUDI) Wallet to Solana on-chain actions via the
shared **P-256 (secp256r1)** curve and Solana's **SIMD-0075** precompile. A holder's EUDI wallet signs
(P-256) a challenge bound to *this exact* Solana account + action + a fresh nonce; the on-chain program
verifies that signature via the precompile and gates the action — atomically, with no trusted middleman.

Design is canonical in the Obsidian vault (snapshot at `docs/design/EUDI-Wallet-and-Solana.md`).
**Execution status is canonical in `plans/`** — never track task state anywhere else.

## Commands

```bash
pnpm install                       # TS deps (pinned exact; honors .npmrc outside the CC sandbox)
pnpm verify                        # the full gate: fmt+lint+typecheck+vitest + cargo fmt/clippy/deny
pnpm test                          # vitest unit/contract (packages/* + apps/*); e2e is excluded
pnpm typecheck                     # tsc --noEmit (root tsconfig globs all packages)
pnpm progress                      # done/total per phase (reads plans/phase-*.md checkboxes)

cargo test --workspace             # Rust litesvm gate tests — the PRIMARY acceptance gate
cargo test -p gate-tests <name>    # run one Rust test (e.g. precompile_accepts_valid_low_s_signature)
cargo clippy --workspace --all-targets --all-features -- -D warnings   # CI parity (zero warnings)
cargo deny check                   # licenses/advisories/bans/sources

pnpm --filter @eudi/e2e test       # e2e vs a running solana-test-validator (+ docker verifier, Phase 2)
anchor build                       # BPF program build (needs the Solana/Anchor toolchain)
```

Single vitest: `pnpm exec vitest run -t "<test name>"` or `pnpm --filter @eudi/proof-core test`.

Toolchain bootstrap (one-time; Solana CLI 4.0.3 + Anchor 1.0.2 via avm) is in README. The litesvm Rust
tests need only `rustc`/`cargo`; the Solana CLI + Anchor are required only for `anchor build` and the e2e.

## Non-negotiable workflow (see plans/PROCESS.md)

- **TDD, test-first.** Every task in `plans/phase-*.md` names a *Verifying test*. Write it (RED) → make
  it pass (GREEN) → refactor → tick `- [x]` with date + commit SHA. A task is done only when its test
  passes AND `pnpm verify` is clean.
- **Never weaken a test to make code pass.** Negative tests assert a *specific* `GateError` variant
  (`programs/eudi-gate/src/error.rs`), never "any failure". If green can't be reached honestly, **STOP**
  and open an entry in `plans/ISSUES.md` (status `AWAITING USER REVIEW`) — do not work around it.
- A commit touching both tests and source needs a `TEST-CHANGE-JUSTIFIED:` trailer (enforced by the
  commit-msg hook `scripts/check-test-integrity.sh`). Install hooks: `prek install`.
- Report issues to the user; resolutions that change the *design* are folded back into the vault note's
  "Blockers & open design decisions" section, then the `docs/design/` snapshot is refreshed.

## Architecture (the big picture)

**The binding mechanic.** The anti-replay/key-binding commitment is folded into the OpenID4VP `nonce`
the wallet copies verbatim into its SD-JWT VC Key-Binding JWT (KB-JWT):
`nonce = base64url_nopad(SHA-256(domain ‖ solana_pubkey ‖ action ‖ freshness ‖ expiry))`
(exact layout: `docs/protocol/nonce-commitment.md`). The on-chain gate enforces **6 of the 7**
conditions: precompile-verified KB-JWT P-256 sig · commitment re-derives to the signed nonce · bound
pubkey == the tx's Ed25519 signer · `aud` == verifier · nonce PDA unconsumed & within `iat…expiry` ·
issuer attested-trusted. Condition 5 — `sd_hash` matches disclosures — is verified **off-chain by the
verifier** (the gate does binding verification and never reads a disclosure; see
`docs/plan/adr/0006-sd-hash-verified-off-chain.md`). It must provably FAIL on replay/wrong-signer/
stale/expired/wrong-aud/unknown-issuer on-chain, and on claim-swap off-chain at the verifier (the
Phase-2 benchmark in `plans/ROADMAP.md`).

**Precompiles are not CPI-callable.** The gating program cannot call the secp256r1 precompile and read a
result; verification is enforced at the *transaction* level. So the program **introspects** the sibling
precompile instruction via the Instructions sysvar (`load_instruction_at_checked`), confirms its
`program_id`, and checks the verified message bytes contain the expected commitment.

**Why SD-JWT VC, not mdoc.** A wallet signs a rigid structure, not your bare challenge. SD-JWT VC's
KB-JWT signing input is plain-ASCII `base64url(header).base64url(payload)` with the value as a direct
`nonce` claim — so the program re-derives and compares with no on-chain CBOR. (mdoc buries the nonce in
a `SessionTranscript` CBOR — deferred.)

**Trust model = Option A.** Verify the holder's signature **on-chain** (atomic, replay-proof); verify
the issuer signature + revocation **off-chain** (reproducible against the eIDAS Trusted List) and bridge
"holder key is rooted in a trusted issuer" via an on-chain issuer-attestation PDA. Revocation is
irreducibly off-chain.

**Ports & adapters (the swap seam).** `packages/proof-core` holds chain-agnostic types/ports only
(`ProofEnvelope`, `ProofSigner`, `ChainAdapter`) — zero chain/crypto deps. `ProofEnvelope` carries BOTH
pubkey encodings (33-byte compressed for Solana, 64-byte uncompressed for EVM) and BOTH raw message +
SHA-256 digest, so the same proof binds on either chain. Every signer (mock → Credo → phone) is held to
a shared contract suite (`@eudi/signer-contract`), so swapping a holder is a config change, not a test
rewrite; the parallel `@eudi/adapter-contract` for chains (Solana → EVM) is a scaffold that gains its
suite when the EVM adapter lands (Phase 4) (`docs/protocol/proof-envelope.md`).

**Test layers.** Rust **litesvm** (`tests/gate/tests/*.rs`) is the PRIMARY gate — it runs the real
secp256r1 precompile in-process (litesvm `precompiles` feature + litesvm's mainnet feature set); the 6
on-chain conditions and 7 on-chain must-fail cases live here (`sd_hash`/claim-swap is verified
off-chain — ADR-0006). One TS vitest **e2e per phase** (`e2e/`) checks real-validator parity. TS
**unit/contract** tests cover off-chain logic.

**Where new code goes** (full file map: README "Repository structure"):
- On-chain instruction → `programs/eudi-gate/src/instructions/` + a typed `GateError` variant; its test
  → `tests/gate/tests/phaseN_*.rs` (litesvm), asserting a SPECIFIC error for negatives.
- New holder (e.g. a real wallet) → a `packages/signer-*` package implementing `ProofSigner`; prove it
  by running `@eudi/signer-contract` unchanged — never edit the suite to fit a signer.
- New chain → a `packages/adapter-*` implementing `ChainAdapter`, validated by `@eudi/adapter-contract`
  (build its `describeAdapter` suite with the first non-Solana adapter — it is a scaffold until then).
- Shared types/ports → `packages/proof-core` ONLY (keep it free of chain/crypto deps).
- One real-runtime check per phase → `e2e/` (vs solana-test-validator); everything else stays litesvm/vitest.

## Toolchain matrix (a real gotcha)

litesvm 0.13 is built against the Solana **3.x library crates** (`solana-transaction` 3.1.0, etc.).
**Do NOT use the `solana-sdk` 4.0 meta-crate** in test code — it pulls `solana-transaction` 4.0.0, which
won't satisfy litesvm's `send_transaction(impl Into<VersionedTransaction>)`. Use the individual crates
(`solana-keypair`/`solana-signer`/`solana-transaction`) pinned in the workspace `Cargo.toml`. The
runtime feature-set crate is `agave-feature-set = 4.0.0` (must match litesvm's bpf-loader line).
Anchor macros need `unexpected_cfgs` check-cfg entries (already in workspace lints) to keep
`-D warnings` green. Known-good fallback if a bump breaks: Anchor 0.31.1 + Solana 2.1.x — as a P0 issue,
never a silent downgrade.

**Loading the compiled `.so` into litesvm (P2-T00+):** the shared SVM (`gate_tests::svm_with_precompiles`)
builds from litesvm's **mainnet feature set**, NOT `FeatureSet::all_enabled()`. `all_enabled()` activates
`disable_sbpf_v0_execution`, which breaks in-process VM creation for the `anchor build`-produced `.so`
(an sBPF-v0 program, `e_flags == 0`) with `ProgramEnvironmentSetupFailure` ("Invalid memory region at
index 5") before the handler runs. The mainnet set runs v0 programs and keeps `enable_secp256r1_precompile`
+ `move_precompile_verification_to_svm` active, so the precompile still verifies in-SVM. The program-
invocation test sits behind a `bpf-program` cargo feature (needs the `.so` from `anchor build`); the
default `cargo test --workspace` stays toolchain-free, and CI runs `cargo test -p gate-tests --features
bpf-program` after the build.

## Lint policy (Anchor-compatible)

CI runs `clippy -- -D warnings`, so every lint set to `warn`/`deny` is a hard gate. Workspace clippy is
deliberately `clippy::all` + a few hygiene denies only — the aggressive panic-prevention family
(`unwrap_used`/`panic`/...) and `pedantic`/`nursery` are **not** enforced workspace-wide because they
raise false positives on Anchor-generated and test code. On-chain panic-avoidance is guaranteed by typed
`GateError` + the gate tests; tighten per-module in the program crate in Phase 1.
