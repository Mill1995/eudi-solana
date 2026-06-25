# Phase 4 — Real phone wallet + funding

<!-- VAULT-LINK: design note → "Build roadmap" / "Phase 4" and "Grants, hackathons & building in public". -->

**Goal:** swap the headless holder for a real phone wallet (**France Identité** or **Animo EasyPID**)
presenting to the self-hosted verifier, then pursue funding. Stretch: the **EVM adapter** to prove
"the moat is the binding, not the chain."

**Acceptance gate (P4-T06):** a real-phone presentation passes the hardened pipeline unchanged, and
grant scoping works. _Milestone post:_ "I connected a real government identity wallet to Solana."

> Layers: **T** vitest · **E** e2e vs validator. **P4-T01 is a guard** — if a real phone wallet can't
> produce a compatible P-256 KB-JWT, escalate before proceeding.

---

- [x] **P4-T01** — GUARD: the released EUDI reference Android wallet produces a compatible P-256 KB-JWT
  - **Verifying test:** `e2e/test/phase4-phone-wallet.e2e.spec.ts` (**E**)
  - **Acceptance:** a real phone-wallet KB-JWT (captured) verifies against the gate program (condition 4's audience now admin-configurable — ADR-0007 — to accept the EU hosted verifier's `x509_hash` client_id).
  - **Depends on:** P3-T05 · **Type:** happy-path (guard) · **Status:** ✅ 2026-06-25 · `5ff2212` — captured a real presentation from the released EUDI Android wallet via the EU hosted verifier (`bin/capture-phone-presentation.ts` → `test/fixtures/phone-presentation.json`; ES256, `x509_hash` aud, issuer `backend.issuer.eudiw.dev` chaining to `PID Issuer CA - UT 02`). **Offline guard** `phase4-phone-capture.spec.ts` 5/5 (low-S P-256 verifies, nonce re-derives from the Solana commitment, x509 aud). **Gate change (ADR-0007):** `GateConfig` PDA makes condition 4's `aud` admin-configurable; litesvm `phase4_configurable_aud.rs` 3/3 + all 7 original negatives green; `pnpm verify` clean. **Validator e2e** `phase4-phone-wallet.e2e.spec.ts` 2/2 on a live validator: the real phone proof gates the bound action; its replay reverts `NonceConsumed`. phase1.e2e re-green against the same gate (configurable aud both directions).

- [x] **P4-T02** — Real-phone presentation flows through the Phase-2 verifier pipeline unchanged
  - **Verifying test:** `e2e/test/phase4-phone-e2e.e2e.spec.ts` (**E**)
  - **Acceptance:** a phone-originated presentation passes the hardened pipeline with no gate changes.
  - **Depends on:** P4-T01 · **Type:** happy-path · **Status:** ✅ 2026-06-25 · `9ea2991` — `phase4-phone-e2e.e2e.spec.ts` 2/2 on a live validator: offline SD-JWT parity (`recomputeSdHash`, aud, nonce binding; EU hosted verifier validated at capture) then the same captured phone proof gates the bound action; replay reverts `NonceConsumed`. No further gate changes beyond P4-T01's configurable `aud`.

- [ ] **P4-T03** — (Stretch) EVM adapter: shared `ProofEnvelope` binds on an EVM L2
  - **Verifying test:** `packages/adapter-evm/test/contract.spec.ts` (**T**) via `@eudi/adapter-contract`
  - **Acceptance:** a new EVM adapter passes the SAME shared adapter contract suite as the Solana adapter (uncompressed pubkey, app-layer low-S, staticcall to `0x100`).
  - **Depends on:** P3-T05 · **Type:** happy-path · **Status:**

- [ ] **P4-T04** — (Stretch) EVM verifies the same P-256 proof on-chain
  - **Verifying test:** `e2e/test/phase4-evm.e2e.spec.ts` (**E**)
  - **Acceptance:** the same KB-JWT proof verifies via OpenZeppelin `P256.sol` / RIP-7212 / EIP-7951 on an EVM test node, with low-S enforced at the contract layer.
  - **Depends on:** P4-T03 · **Type:** happy-path · **Status:**

- [ ] **P4-T05** — Build-in-public + funding artifacts
  - **Verifying test:** n/a (deliverable checklist, not a code test)
  - **Acceptance:** public Apache-2.0 repo published with the design narrative + demo; Superteam / Colosseum submission prepared.
  - **Depends on:** P4-T02 · **Type:** infra · **Status:**

- [ ] **P4-T06** — Phase-4 acceptance gate
  - **Verifying test:** Phase-4 e2e specs green
  - **Acceptance:** real-phone e2e passes; grant scoping (if implemented) works; reported to the user.
  - **Depends on:** P4-T02 · **Type:** gate · **Status:**
