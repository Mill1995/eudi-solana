# Phase 0 — Hello world

<!-- VAULT-LINK: design note → "Build roadmap" / "Phase 0 — Hello world". -->

**Goal:** prove the SIMD-0075 secp256r1 precompile path end-to-end with a hand-rolled ES256
signature — verified on litesvm and on a real validator — and that a tampered or high-S signature
provably fails. This is the foundation everything else stands on.

**Acceptance gate (P0-T11):** the full Phase-0 suite is green AND the tampered + high-S negatives
provably fail. _Build-in-public line:_ "Solana verifying the same curve your phone's secure enclave uses."

> Test layers: **L** = Rust litesvm · **T** = TS vitest unit/contract · **E** = TS vitest e2e vs validator.
> See [`PROCESS.md`](PROCESS.md) for the per-task loop and Definition of Done.

---

- [x] **P0-T01** — Toolchain bootstrap: install Solana CLI 4.0.3 + Anchor 1.0.2 (avm); `git init`
  - **Verifying test:** `solana --version`, `anchor --version`, `git status` all succeed at pinned versions
  - **Acceptance:** versions match `.tool-versions` / `Anchor.toml`; repo is a git repo. (See ISSUE-0001 — likely a user-run step.)
  - **Depends on:** —
  - **Type:** setup · **Status:** ✅ 2026-06-20 · 384d9e9 — git initialized; solana 4.0.3, anchor 1.0.2 confirmed.

- [x] **P0-T02** — Scaffold compiles: `cargo build` + `pnpm install` + `tsc --noEmit` + `vitest` green
  - **Verifying test:** `pnpm verify` exits 0; `cargo build --workspace` exits 0
  - **Acceptance:** the committed scaffold builds and the (empty/stub) suites pass under the installed toolchain.
  - **Depends on:** P0-T01
  - **Type:** setup · **Status:** ✅ 2026-06-20 · 384d9e9 — `pnpm verify` + `cargo test --workspace` green.

- [x] **P0-T03** — Precompile smoke: litesvm accepts a valid low-S P-256 signature
  - **Verifying test:** `tests/gate/tests/phase0_precompile_smoke.rs::precompile_accepts_valid_low_s_signature` (**L**)
  - **Acceptance:** a fixed-key P-256 signature over a message verifies via the secp256r1 precompile under litesvm (`precompiles` + `FeatureSet::all_enabled()`). _If this can't pass, STOP & open an issue — everything downstream depends on it._
  - **Depends on:** P0-T02
  - **Type:** happy-path · **Status:** ✅ 2026-06-20 · 384d9e9 — precompile verifies a valid low-S P-256 sig in-process.

- [x] **P0-T04** — TS ES256 helper signs + self-verifies; S is low
  - **Verifying test:** `packages/signer-mock/test/es256.spec.ts` (**T**)
  - **Acceptance:** `@noble/curves` p256 helper produces a 64-byte low-S signature and a 33-byte compressed pubkey; self-verifies.
  - **Depends on:** P0-T02
  - **Type:** happy-path · **Status:** ✅ 2026-06-20 · 2fdfbd7 — 6 tests: 64-byte low-S sig, 33-byte compressed key, self-verify, tamper-fail, RFC-6979 determinism, isLowS discriminates high-S.

- [x] **P0-T05** — TS↔Rust commitment parity (known-answer vectors)
  - **Verifying test:** `packages/proof-core/test/commitment.spec.ts` (**T**) + `programs/eudi-gate/src/commitment.rs::tests::matches_cross_language_kat` (**L-host**)
  - **Acceptance:** `base64url_nopad(SHA-256(domain‖pubkey‖action‖freshness‖expiry))` produces identical 43-char output in TS and Rust for shared KATs; charset-legal for the OID4VP nonce.
  - **Depends on:** P0-T04
  - **Type:** happy-path · **Status:** ✅ 2026-06-20 · 1f542cb — KAT `yQRu1y2…Bwahc` reproduced independently by python3, TS (`node:crypto`) and Rust (`sha2`); fixed 32-byte fields + u64-BE expiry; 4 TS + 2 Rust tests.

- [x] **P0-T06** — Minimal program introspects the precompile ix via the Instructions sysvar
  - **Verifying test:** `tests/gate/tests/phase0_introspect.rs` (host: parse round-trip + full sysvar path via `construct_instructions_data`)
  - **Acceptance:** a minimal `eudi-gate` instruction reads the sibling secp256r1 ix via `load_instruction_at_checked`, confirms `program_id` and parses the verified message bytes.
  - **Depends on:** P0-T03
  - **Type:** happy-path · **Status:** ✅ 2026-06-20 · d079699 — `parse_verified_message` (single-sig + all-indices-0xFFFF self-contained guard + bounds) & `load_verified_message`; id cross-checked vs the crate; 7 tests. Adversarial review (13 agents): 0 must-fix; 2 confirmed Phase-1-hardening items carried to phase-1 (index-0 binding, empty message); byte-layout verified exact vs agave-precompiles source.

- [x] **P0-T07** — Tampered signature must PROVABLY fail
  - **Verifying test:** `tests/gate/tests/phase0_tamper.rs` (**L**)
  - **Acceptance:** flipping one signature/message byte makes the precompile reject the tx (specific failure, not a panic).
  - **Depends on:** P0-T03
  - **Type:** must-fail · **Status:** ✅ 2026-06-20 · 48daf66 — sig-byte (in `r`) & message-byte tamper each rejected with the SPECIFIC `PrecompileError::InvalidSignature` (`Custom(2)`); valid twin accepted via the same `run_precompile` harness, so the flipped bit is the sole cause. Mutation-verified teeth (neutralizing each flip → RED). Shared fixtures live in the `gate_tests` crate lib (`tests/gate/src/lib.rs`). Adversarial review (6 agents): verdict SHIP, 0 must-fix.

- [x] **P0-T08** — High-S (malleable) signature must PROVABLY fail
  - **Verifying test:** `tests/gate/tests/phase0_high_s.rs` (**L**)
  - **Acceptance:** a non-low-S signature is rejected by the precompile (SIMD-0075 enforces low-S).
  - **Depends on:** P0-T03
  - **Type:** must-fail · **Status:** ✅ 2026-06-20 · 84c8e16 (test bundled in the `chore(hooks)` commit — no dedicated P0-T08 commit) — low-S twin accepted, high-S `(r, n−s)` twin rejected with `PrecompileError::InvalidSignature`. `sign_high_s` proves off-chain the twin is otherwise a VALID ECDSA sig (default p256 verify doesn't enforce low-S), so the rejection is provably the low-S policy ALONE, not a broken sig. Mutation-verified teeth. Adversarial review: SHIP, 0 must-fix.

- [x] **P0-T09** — Mock signer passes the shared signer contract
  - **Verifying test:** `packages/signer-mock/test/contract.spec.ts` (**T**) via `@eudi/signer-contract`
  - **Acceptance:** `MockSigner` (hand-rolled ES256) satisfies the shared `runSignerContract` suite (both pubkey encodings consistent, digest == SHA256(raw), low-S, expiry future).
  - **Depends on:** P0-T04, P0-T05
  - **Type:** happy-path · **Status:** ✅ 2026-06-20 · 90f21ca — built `runSignerContract` (signer-agnostic; independently re-verifies every envelope invariant with `@noble`) + `MockSigner`. Contract proves: field sizes, digest==SHA256(raw), compressed/uncompressed same point, low-S, verifies under BOTH encodings, negative-verify, expiry future, and challenge-binding via an injected `bindsChallenge` predicate (asserted both directions) + distinct-challenge→distinct-rawMessage — run as a property over a challenge table. Mutation-verified teeth (wrong digest / past expiry / ignored challenge / inconsistent pubkey each trip the matching check). Adversarial review (4 agents): SHIP, 0 must-fix (binding-soundness + vitest-dep should-fixes addressed).

- [x] **P0-T10** — E2E parity: mock → adapter → validator accepts; tampered rejected
  - **Verifying test:** `e2e/test/phase0.e2e.spec.ts` (**E**)
  - **Acceptance:** the Solana adapter builds the precompile ix from a mock envelope; a real `solana-test-validator` accepts the valid tx and rejects the tampered one — matching litesvm.
  - **Depends on:** P0-T06, P0-T09
  - **Type:** happy-path · **Status:** ✅ 2026-06-20 · 0790428 — GREEN against a real `solana-test-validator` 4.0.3 (user-run): valid mock→`@eudi/adapter-solana`→tx accepted; one-bit-tampered sig rejected with `Custom(2)` = `InvalidSignature` (litesvm parity, via `simulateTransaction`). Adapter emits byte-for-byte the canonical Rust `new_secp256r1_instruction_with_signature` (KAT parity incl. a real MockSigner envelope → @noble RFC-6979 == Rust p256). Adversarial review (4 agents): SHIP after tightening the tampered assertion to the specific code.

- [x] **P0-T11** — Phase-0 acceptance gate
  - **Verifying test:** `tests/gate/tests/phase0_*` + `packages/*` Phase-0 specs + `e2e/test/phase0.e2e.spec.ts` all green
  - **Acceptance:** full Phase-0 suite green; tampered + high-S provably fail; reported to the user before Phase 1.
  - **Depends on:** P0-T07, P0-T08, P0-T10
  - **Type:** gate · **Status:** ✅ 2026-06-20 · 4636c86 — full Phase-0 suite GREEN: `pnpm verify` (oxfmt/oxlint/tsc/vitest + cargo fmt/clippy -Dwarnings/test/deny) EXIT 0; litesvm tamper + high-S provably fail with the specific `PrecompileError::InvalidSignature`; the validator e2e passes (user-run). Reported to the user; Phase 0 sign-off pending the user's go-ahead for Phase 1.
