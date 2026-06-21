# Phase 1 — Tracer bullet (the heart)

<!-- VAULT-LINK: design note → "Build roadmap" / "Phase 1 — Tracer bullet" and "Using a REAL wallet as the holder". -->

**Goal:** the thinnest end-to-end slice through the *real* core — a genuine Credo-emitted
**SD-JWT VC KB-JWT** over a `nonce` carrying the freshness-folded Solana commitment, gating a Solana
action verified on a local validator. Shallow on purpose (one hardcoded issuer key, no policy
nuance). **This kills the #1 integration risk against reality.**

**Acceptance gate (P1-T09):** a genuine KB-JWT over a Solana-bound nonce is accepted end-to-end.
_Build-in-public line:_ "a real EU-shaped credential just gated a Solana transaction."

> **P1-T02 is an early guard:** if Credo cannot sign a KB-JWT with ES256/P-256, that invalidates the
> design's core assumption — STOP and escalate (ISSUES.md) before any downstream P1 work.

> [!warning] Security carry-overs from the P0-T06 introspection audit (confirmed, deferred to here)
> The Phase-0 gate proves only *"some secp256r1 precompile verified these exact bytes"* — it does **not**
> yet bind them. Two items MUST be closed by the binding tasks below (P1-T05/T06):
> 1. **Bind the message, don't just read it.** `verify_precompile_message` reads the precompile at a
>    hardcoded index and trusts a caller-supplied `expected_message`. P1 must instead re-derive the
>    expected commitment on-chain and require the precompile's verified pubkey to be the attested holder
>    key bound to the tx's Ed25519 signer (and, Phase 2, a fresh nonce + trusted issuer). Keep the index
>    program-controlled (don't accept a caller-supplied index — avoids an introspection-target attack).
> 2. **Empty message.** A zero-length verified message currently parses to `Ok(&[])`; commitment
>    equality in P1 naturally rejects it (a real commitment is never empty), so no separate guard is
>    needed once binding lands.

> [!note] Carry-over from the P0-T07/T08 must-fail audit (deferred to here)
> The Phase-0 tamper test (P0-T07) covers signature- and message-byte flips per its spec, but not a
> **tampered public key**. Once P1 binds the precompile's verified pubkey to the attested holder key
> (item 1 above), add a must-fail twin that flips a byte of the bound pubkey. Note: a corrupted
> compressed point may surface as `PrecompileError::InvalidPublicKey` (code 0) rather than
> `InvalidSignature` (2), or as a binding `GateError` — assert the SPECIFIC variant for the case built,
> never "any failure".

---

- [x] **P1-T01** — Credo (TS) holder initializes with a P-256 device key (Askar)
  - **Verifying test:** `packages/signer-credo/test/credo-init.spec.ts` (**T**)
  - **Acceptance:** a Credo agent is created with a P-256 device key; the key handle is usable for signing.
  - **Depends on:** P0-T11
  - **Type:** setup · **Status:** 2026-06-21 · 7cd88fe

- [x] **P1-T02** — GUARD: Credo emits a KB-JWT signed with ES256/P-256
  - **Verifying test:** `packages/signer-credo/test/kbjwt-p256.spec.ts` (**T**)
  - **Acceptance:** the KB-JWT header `alg` is `ES256`; it verifies against the device public key; signing input is `base64url(header).base64url(payload)`.
  - **Depends on:** P1-T01
  - **Type:** happy-path (guard) · **Status:** 2026-06-21 · 6460cee

- [x] **P1-T03** — Load a real SD-JWT VC (fixture from issuer.eudiw.dev) with a `cnf` P-256 key
  - **Verifying test:** `packages/signer-credo/test/sdjwt-load.spec.ts` (**T**)
  - **Acceptance:** the holder stores a PID/EHIC `dc+sd-jwt` credential whose `cnf` binds the P-256 device key. (Captured as a fixture so unit tests don't hit the network.)
  - **Depends on:** P1-T02
  - **Type:** happy-path · **Status:** 2026-06-21 · 358c88f

- [x] **P1-T04** — Holder emits a KB-JWT whose `nonce` carries the folded Solana commitment
  - **Verifying test:** `packages/signer-credo/test/nonce-carry.spec.ts` (**T**)
  - **Acceptance:** the KB-JWT `nonce` decodes to the expected commitment (from P0-T05) for given inputs.
  - **Depends on:** P1-T03
  - **Type:** happy-path · **Status:** 2026-06-21 · 13dbaee

- [x] **P1-T05** — `verify_bound_presentation`: re-derive commitment, assert == signed nonce
  - **Verifying test:** `tests/gate/tests/phase1_gate_happy.rs` (**L**)
  - **Acceptance:** tx = [secp256r1 verify ix, verify_bound_presentation ix]; the gate introspects the precompile, re-derives the commitment from the claimed pubkey + stored freshness + action + expiry, and asserts equality with the signed nonce.
  - **Depends on:** P0-T06, P1-T04
  - **Type:** happy-path · **Status:** 2026-06-21 · 4a3d8e1

- [x] **P1-T06** — Bind the actual Ed25519 tx signer to the commitment
  - **Verifying test:** `tests/gate/tests/phase1_signer_binding.rs` (**L**)
  - **Acceptance:** the bound `solana_pubkey` must equal the tx's actual Ed25519 signer; a valid presentation co-signed by that signer passes.
  - **Depends on:** P1-T05
  - **Type:** happy-path · **Status:** 2026-06-21 · 62f193f

- [x] **P1-T07** — Credo signer passes the SAME shared signer contract as the mock
  - **Verifying test:** `packages/signer-credo/test/contract.spec.ts` (**T**) via `@eudi/signer-contract`
  - **Acceptance:** `CredoSigner` satisfies `runSignerContract` with ZERO edits to the suite the mock passed (P0-T09) — proving the signer is swappable by configuration, not code.
  - **Depends on:** P1-T02
  - **Type:** happy-path · **Status:** 2026-06-21 · b204135

- [x] **P1-T08** — E2E: a genuine KB-JWT gates a Solana action on a local validator
  - **Verifying test:** `e2e/test/phase1.e2e.spec.ts` (**E**)
  - **Acceptance:** Credo signer → Solana adapter → gate on `solana-test-validator` accepts a real KB-JWT-bound transaction end-to-end.
  - **Depends on:** P1-T06, P1-T07
  - **Type:** happy-path · **Status:** 2026-06-21 · 5802f3f (scaffold 6e30504; e2e green on a real validator — accept + SignerMismatch reject)

- [x] **P1-T09** — Phase-1 acceptance gate
  - **Verifying test:** all Phase-1 specs green (L + T + E)
  - **Acceptance:** the tracer bullet runs end-to-end; reported to the user before Phase 2.
  - **Depends on:** P1-T08
  - **Type:** gate · **Status:** ✅ 2026-06-21 · _commit pending_ — full Phase-1 suite GREEN: `pnpm verify` (oxfmt/oxlint/tsc/vitest 12 files·67 tests + cargo fmt/clippy -Dwarnings/test/deny) EXIT 0; the **L** litesvm gate (phase1_gate_happy + phase1_signer_binding) re-derives the commitment and binds the signer; the **E** validator e2e passes (user-run) — a real Credo KB-JWT is accepted and a wrong-signer replay is rejected with `GateError::SignerMismatch`. Reported to the user; Phase 1 sign-off pending the user's go-ahead for Phase 2.
