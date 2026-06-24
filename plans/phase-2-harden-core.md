# Phase 2 — Harden the core (THE reusable artifact)

<!-- VAULT-LINK: design note → "Build roadmap" / "Phase 2", "The concrete binding recipe", "The trust model". -->

**Goal:** make every failure mode provably fail, add the persistent state (nonce PDA, trusted-issuer
registry, off-chain-verified issuer attestation — Option A), and wire the full real flow (Credo holder
↔ self-hosted verifier ↔ real credential from `issuer.eudiw.dev`). This is the public, Apache-2.0,
reusable artifact.

**Acceptance gate (P2-T20) = the design note's success benchmark:** a tx passes **IFF** all 7
conditions hold, and provably **fails** on replay, wrong-signer, stale-nonce, expired, wrong-audience,
unknown-issuer (+ claim-swap, + the Phase-0 tamper/high-S re-run). The on-chain gate enforces **six**
of the seven conditions (1–4, 6, 7); condition 5 (`sd_hash`) is verified **off-chain by the verifier**,
where the SD-JWT spec places it — the gate does binding verification and never reads a disclosure
(see [`../docs/plan/adr/0006-sd-hash-verified-off-chain.md`](../docs/plan/adr/0006-sd-hash-verified-off-chain.md)).
So the on-chain must-fail set is **7 negatives**; the claim-swap negative is an off-chain/e2e check.
Hitting this de-risks ~80% of every idea in the design note.

> Each must-fail test asserts a **specific** `GateError` variant (see `programs/eudi-gate/src/error.rs`),
> never "any failure". Layers: **L** litesvm · **T** vitest · **E** e2e vs validator + verifier container.

## Prerequisite — close the Phase-1 handler-coverage gap

- [x] **P2-T00** — Load the compiled `eudi_gate` into litesvm; prove the deployed instruction, not just its parts
  - **Verifying test:** `tests/gate/tests/phase2_program_invocation.rs` (**L**, behind a `bpf-program` cargo feature)
  - **Acceptance:** litesvm loads `target/deploy/eudi_gate.so` at the declared program id and submits the real two-instruction tx `[secp256r1 verify ix, verify_bound_presentation ix]`; the **dispatched instruction** accepts a validly-bound presentation and rejects the wrong-signer twin with the SPECIFIC `GateError::SignerMismatch` (custom code 6000) — re-proving the P1-T05/T06 conditions through the actual handler (Anchor account validation, Borsh arg deserialization, index-0 Instructions-sysvar wiring), which until now only the validator e2e (P1-T08) exercised.
  - **Why it is a prerequisite:** every later on-chain condition (P2-T02–T07, P2-T10 and their must-fail twins) is added to this same handler. Routing their happy-path through this harness makes **L** the true primary gate — in-process, deterministic, no running validator — instead of leaving handler/account/serialization coverage solely to the slower e2e. Reuse the existing precompile-enabled SVM (`with_precompiles` + the mainnet feature set) from `gate_tests`.
  - **Build note:** the `.so` needs the Solana/Anchor BPF toolchain (`anchor build`), which runs OUTSIDE the CC sandbox — so this test sits behind a `bpf-program` cargo feature and CI runs it after the build (`cargo test -p gate-tests --features bpf-program`). The default `cargo test --workspace` stays toolchain-free and green; this is a separate compile target, NOT a runtime skip (mirrors the e2e being a separate vitest project). Load via litesvm's `add_program_from_file` / `add_program`.
  - **Depends on:** P1-T09 · **Type:** harness/happy-path · **Status:** ✅ 2026-06-21 · `c8609a5` — litesvm loads the BPF `.so` at `eudi_gate::ID` and submits the real `[secp256r1, verify_bound_presentation]` tx; the **dispatched** handler accepts a validly-bound, co-signed presentation and rejects the wrong-signer twin with `GateError::SignerMismatch` (Custom 6000) at ix index 1 — re-proving P1-T05/T06 through Anchor account validation + Borsh decode + index-0 sysvar wiring. Gate ix bytes are built from the program's own `instruction::VerifyBoundPresentation` (no drift). Behind the `bpf-program` feature; default `cargo test --workspace` stays toolchain-free (test compiles to 0 cases). Harness `svm_with_precompiles` switched `all_enabled()` → litesvm's **mainnet** set (`all_enabled`'s `disable_sbpf_v0_execution` blocked VM creation for the sBPF-v0 `.so`); all phase-0/1 precompile tests pass unchanged. Rust gate GREEN: fmt + clippy `-D warnings` (`--all-features`) + deny + `cargo test -p gate-tests --features bpf-program` (10 tests).

## Positive build-out

- [x] **P2-T01** — Nonce PDA: derivation scheme defined + documented
  - **Verifying test:** `tests/gate/tests/phase2_nonce_pda.rs` (**L**)
  - **Acceptance:** the nonce PDA is derived deterministically from the nonce + program id; seeds documented in `docs/protocol/`.
  - **Depends on:** P1-T09 · **Type:** happy-path · **Status:** ✅ 2026-06-21 · `747c56c` — `eudi_gate::nonce::derive_nonce_pda` = `find_program_address([b"nonce", commitment_digest_32], eudi_gate::ID)`. Seed is the 32-byte commitment digest the OpenID4VP nonce base64url-encodes (43-char string >32 B can't be a seed; the gate already re-derives the digest on-chain), exposed via the new `commitment::commitment_digest` (`derive_commitment` now base64-encodes it — behavior unchanged, KAT still green). Test pins: digest base64 == KAT nonce (bound to the signed nonce), determinism, equality with the documented `[prefix, digest]`/program-id scheme, and distinct nonces ⇒ distinct PDAs. Pure host test (default `cargo test --workspace`). Seeds documented in `docs/protocol/nonce-commitment.md`. Rust gate GREEN: fmt + clippy `-D warnings` (`--all-features`) + deny + `cargo test --workspace` (and `--features bpf-program` unaffected). Creation + atomic consumption + TS parity → P2-T02.

- [x] **P2-T02** — Nonce PDA created + marked consumed atomically within the validating ix
  - **Verifying test:** `tests/gate/tests/phase2_nonce_consume.rs` (**L**, `bpf-program`)
  - **Acceptance:** a valid proof creates AND consumes the nonce PDA in one instruction (no TOCTOU gap).
  - **Depends on:** P2-T01 · **Type:** happy-path · **Status:** ✅ 2026-06-21 · `ae35fe7`+`a3324ef` — `verify_bound_presentation` now creates + consumes the one-time nonce PDA atomically: `nonce::consume_nonce` re-derives the canonical PDA from the commitment digest, requires it match (`NoncePdaMismatch`) and be still System-owned (else `NonceConsumed`), then creates the `NonceState` marker via a System-Program CPI signed by the PDA. **L** `phase2_nonce_consume` proves the PDA is absent before and program-owned + `NonceState`-sized after ONE ix (a single Solana ix is atomic ⇒ no TOCTOU). Verified on the rebuilt `.so`: `anchor build` + `cargo test -p gate-tests --features bpf-program` GREEN (incl. P2-T00 invocation under the new `[signer, instructions, nonce, system_program]` layout). The PDA address can't be a macro `seeds` (its seed is a SHA-256 of the args, not IDL-encodable), so it's derived + validated in-handler. Shared bpf gate-tx builder extracted to `tests/gate/tests/common/`. Phase-1 e2e updated to the new accounts (validator re-run pending). Replay ⇒ `NonceConsumed` is P2-T11.

- [x] **P2-T03** — Expiry parsed from KB-JWT + enforced against the on-chain clock
  - **Verifying test:** `tests/gate/tests/phase2_expiry_ok.rs` (**L**, `bpf-program`)
  - **Acceptance:** a proof within `iat ≤ now < expiry` is accepted.
  - **Depends on:** P1-T09 · **Type:** happy-path · **Status:** ✅ 2026-06-21 · `63e6484` — `verify_bound_presentation` reads `iat` from the verified KB-JWT, takes `now` from the `Clock` sysvar, and enforces `iat ≤ now < expiry` (the commitment-bound `expiry` arg) via `binding::assert_within_validity_window` — `NotYetValid` below `iat` or on a missing/non-numeric `iat` (fail closed), `Expired` at/after `expiry`. **L** `phase2_expiry_ok` (bpf) proves the deployed handler accepts at the inclusive lower bound (`now == iat`) and just inside the upper bound (`now == expiry-1`); 6 host unit tests in `eudi_gate::binding` pin `iat` parsing + both boundaries + the fail-closed paths. `anchor build` + `cargo test -p gate-tests --features bpf-program` GREEN — the existing bpf happy tests now build their SVM via `common::gate_loaded_svm`, which sets litesvm's clock (seeded to `Clock::default()` = 0) into the window. e2e unchanged (a real validator's clock is naturally in-window: Credo sets `iat` at signing, `expiry` is 2030). Must-fail `Expired`/`NotYetValid` through the deployed handler = P2-T14.

- [x] **P2-T04** — Audience (`aud`) parsed + compared to the configured verifier client_id
  - **Verifying test:** `tests/gate/tests/phase2_aud_ok.rs` (**L**, host)
  - **Acceptance:** a proof whose `aud` equals the verifier client_id is accepted.
  - **Depends on:** P1-T09 · **Type:** happy-path · **Status:** ✅ 2026-06-21 · `d3e11e4` — `verify_bound_presentation` enforces condition 4: after the signer check it requires the verified KB-JWT's `aud` to equal the configured `binding::VERIFIER_CLIENT_ID` via `assert_audience` (exact match — surrounding quotes pin the full value; fail-closed on a malformed payload → `AudienceMismatch`). `aud` is unbound (not in the commitment), so the expected value is TRUSTED program config (compile-time for the PoC verifier; an admin-set config PDA generalizes it — cf. P2-T06/T07), never a caller argument. `contains_nonce_claim` generalized to `contains_string_claim(key, value)`, reused for both nonce + aud. **L** `phase2_aud_ok` (host) accepts the exact client_id and rejects a prefix look-alike (`…example.evil.com`). GREEN: `cargo test --workspace` + `anchor build` + `cargo test -p gate-tests --features bpf-program` (the bpf happy tests' KB-JWTs source `aud` from `VERIFIER_CLIENT_ID`, so they stay green with condition 4 wired). e2e unchanged (CredoSigner audience == the client_id). Cross-verifier mismatch through the deployed gate = P2-T15.

- [x] **P2-T05** — `sd_hash` validated off-chain by the verifier (NOT on the gate)
  - **Verifying test:** `e2e/test/phase2-verifier-flow.e2e.spec.ts` (**E**) — a valid presentation's
    `sd_hash` recomputes to the disclosure digest and the verifier accepts it.
  - **Acceptance:** the verifier confirms `sd_hash` for the shown claims as part of standard SD-JWT
    presentation validation; the on-chain gate does NOT recompute it.
  - **Resolved (2026-06-22):** `sd_hash` seals disclosure _content_, which is the verifier's hemisphere
    under Option A — the gate does binding verification and never reads a disclosure, and the 3770-byte
    preimage can't fit a 1232-byte tx anyway. Moved off-chain; resolves an inconsistency in the design
    note. See [`../docs/plan/adr/0006-sd-hash-verified-off-chain.md`](../docs/plan/adr/0006-sd-hash-verified-off-chain.md).
    Code follow-up — DONE (`728c8c2`, bpf-feature suite green): removed the now-dead
    `GateError::SdHashMismatch` and repointed the "`sd_hash` arrives later" comments in
    `programs/eudi-gate/src/{lib.rs,binding.rs}`. The off-chain verifier check itself is the open part
    of this task (awaits P2-T08).
  - **Depends on:** P2-T08 · **Type:** happy-path · **Status:** ✅ 2026-06-22 · _e2e green (user-run)_
    — off-chain check: `recomputeSdHash` (`@eudi/signer-credo/sd-hash.ts`) recomputes `sd_hash` per
    draft-ietf-oauth-selective-disclosure-jwt §4.3.1 (SHA-256 of `<issuer-jwt>~<disclosure>…~`
    base64url-nopad, KB-JWT excluded); `presentOverChallenge` gained an optional `presentationFrame`
    so the holder discloses the DCQL-requested claims (the set `sd_hash` seals).
    `phase2-verifier-flow.e2e.spec.ts` asserts the verifier accepts the presentation — its standard
    SD-JWT validation includes `sd_hash` — AND independently recomputes `sd_hash` == the KB-JWT claim.
    The gate is untouched (no `sd_hash` logic; dead `SdHashMismatch` removed in `728c8c2`).
    `sd-hash-recompute.spec.ts` proves the recompute against REAL Credo presentations (zero-disclosure
    ⇒ `<issuer-jwt>~`, two-disclosure, tamper-sensitivity). **E GREEN (user-run 2026-06-22):** the full
    e2e suite (phase0+phase1+phase2, 5 tests) passes on a real `solana-test-validator` + the verifier
    container — the verifier validates the live presentation incl. `sd_hash`.

- [x] **P2-T06** — Trusted-issuer registry PDA: add / list / remove
  - **Verifying test:** `tests/gate/tests/phase2_issuer_registry.rs` (**L**, host derivation + `bpf-program` CRUD)
  - **Acceptance:** the registry stores and looks up a trusted issuer key under admin authority.
  - **Depends on:** P1-T09 · **Type:** happy-path · **Status:** ✅ 2026-06-22 · `edbce69` · _bpf green (user-run)_ —
    `eudi_gate::issuer` adds the registry: a singleton `IssuerRegistry` PDA (`[b"issuer_registry"]`)
    storing the admin, and per-issuer `IssuerAttestation` PDAs (`[b"issuer_attestation", issuer]`)
    whose existence (program-owned) marks an issuer trusted — an O(1) lookup-by-address reused by
    P2-T07's gate check. Three admin-gated instructions: `init_issuer_registry`, `add_trusted_issuer`
    (inits the attestation), `remove_trusted_issuer` (closes it, rent to admin); the registry's
    `has_one = admin` reverts a non-admin with the new `GateError::UnauthorizedRegistryAdmin`
    (Custom 6009, appended last to preserve codes). `phase2_issuer_registry.rs` pins the PDA
    derivation scheme (5 host tests, default `cargo test --workspace`); its `crud` module (bpf) drives
    admin add → look up (deserialize the stored issuer) → remove, plus the non-admin rejection.
    **In-sandbox GREEN:** `cargo test --workspace` (5 host) + clippy `--all-targets --all-features
-D warnings` + fmt + deny. **BPF GREEN (user-run 2026-06-22):** `anchor build` +
    `cargo test -p gate-tests --features bpf-program` → the `crud` tests pass (admin add → look up →
    remove, and the non-admin add reverts with `UnauthorizedRegistryAdmin` / Custom 6009); the full
    bpf suite (incl. P2-T00/T02) stays green. (List = off-chain `getProgramAccounts` over
    `IssuerAttestation`, not an on-chain instruction.)

- [x] **P2-T07** — Off-chain-verified issuer attestation PDA (Option A) asserted on-chain
  - **Verifying test:** `tests/gate/tests/phase2_issuer_attestation.rs` (**L**, host derivation + `bpf-program` attest/gate)
  - **Acceptance:** an attested-trusted issuer (issuer sig/revocation verified off-chain, bridged by a custom PDA) passes the on-chain registry check.
  - **Depends on:** P2-T06 · **Type:** happy-path · **Status:** ✅ 2026-06-23 · `3d85d43` · _bpf green (user-run)_ —
    condition 7 wired: `verify_bound_presentation` extracts the precompile-verified holder P-256 key
    (`introspection::parse_verified_pubkey` via the combined `load_verified`) and requires a per-holder
    `HolderBinding` PDA keyed by `SHA-256(compressed pubkey)` to exist (`issuer::assert_holder_trusted`,
    checked before nonce consumption) — else `GateError::UntrustedIssuer` (6006), or
    `HolderBindingPdaMismatch` (6010) if the wrong PDA is passed. New admin-gated
    `attest_holder(holder_key_hash, issuer)` creates the bridge, requiring the issuer's
    `IssuerAttestation` (P2-T06) to EXIST (Anchor `AccountNotInitialized` otherwise), so a holder can
    only be bound to a registered issuer — the design note's "holder key X is rooted in a trusted
    issuer" (per-holder model, user decision 2026-06-22). `phase2_issuer_attestation.rs`: 4 host
    derivation tests (KAT-pinned `holder_key_hash` + the binding PDA scheme) + bpf (attest creates the
    bridge & stores issuer/hash; attest under an unregistered issuer rejects; the gate accepts an
    attested holder). The 3 bpf happy tests (program-invocation, nonce-consume, expiry) + the shared
    `gate_instructions` now register + attest the test holder via `gate_loaded_svm_with_trusted_holder`.
    **In-sandbox GREEN:** `cargo test --workspace` (host) + clippy `--all-targets --all-features
-D warnings` + fmt + deny. **BPF GREEN (user-run 2026-06-23):** `anchor build` +
    `cargo test -p gate-tests --features bpf-program` → all 3 `phase2_issuer_attestation::bpf` tests
    pass (attest creates the bridge / unregistered-issuer rejected / gate accepts an attested holder),
    and the rippled happy tests (program-invocation, nonce-consume, expiry) stay green under condition 7.
    The phase-1 validator e2e is deferred to P2-T19 ([ISSUE-0004](ISSUES.md), user decision).

- [x] **P2-T08** — Self-hosted verifier wired to the Credo holder (real protocol flow)
  - **Verifying test:** `e2e/test/phase2-verifier-flow.e2e.spec.ts` (**E**)
  - **Acceptance:** `POST /ui/presentations` with the freshness-folded nonce drives a full holder↔verifier presentation exchange against the `docker compose` verifier.
  - **Depends on:** P1-T09 · **Type:** happy-path · **Status:** ✅ 2026-06-22 · _e2e green (user-run)_ —
    implemented `@eudi/verifier-client`, a crypto-free typed wrapper over the v0.6.5 verifier's
    OpenID4VP 1.0 / DCQL REST API: initiate (`POST /ui/presentations`, commitment as `nonce`,
    `jar_mode=by_value` → decode the request object for `response_uri`/`state`/`nonce`), submit
    (`POST /wallet/direct_post/{requestId}`, DCQL `vp_token = {pid:[presentation]}`), poll
    (`GET /ui/presentations/{transactionId}` with backoff). `phase2-verifier-flow.e2e.spec.ts` drives
    the full holder↔verifier exchange and asserts the verifier echoes the nonce, emits
    `client_id == VERIFIER_CLIENT_ID` (gate condition 4), and round-trips the presentation verbatim.
    `docker-compose.yml` pinned to `v0.6.5@sha256:9068…a0f` (digest verified via `docker buildx
imagetools inspect`), client_id set to the gate constant via the `pre-registered` scheme, stale
    `AUTHORIZATIONSIGNEDRESPONSEALG` env removed. Flow + the aud/client_id design decision documented
    in `docs/protocol/verifier-flow.md`; API contract verified against the v0.6.5 source
    (InitTransaction/WalletApi/GetWalletResponse.kt). Host port defaults to 8081 (`VERIFIER_HOST_PORT`
    overridable) since host 8080 often clashes. **In-sandbox GREEN:** tsc + oxlint + oxfmt + vitest
    (14 files·80 tests, incl. 7 verifier-client units mocking `fetch`, +400/empty-body poll guards from
    the adversarial review). **E GREEN (user-run 2026-06-22):** `docker compose up -d verifier` +
    `pnpm --filter @eudi/e2e test` → the full e2e suite (5 tests) passes on a real validator + verifier.

- [x] **P2-T09** — Real credential from issuer.eudiw.dev flows through the full pipeline
  - **Verifying test:** realized as `e2e/test/phase2-real-flow.e2e.spec.ts` (**E**, shared with P2-T19 — a real PID through holder→verifier→gate; no separate `phase2-real-credential` spec, which would duplicate it)
  - **Acceptance:** a real PID/EHIC `dc+sd-jwt` credential passes the full holder→verifier→gate pipeline.
  - **⚠ Blocked by [ISSUE-0003](ISSUES.md):** Credo 0.7 rejects the EUDI test issuer (cert SAN ≠ `iss`). Before coding, **re-test the live issuer** (may be fixed); if not, receive without in-wallet verify + verify the issuer off-chain (Option-A), and report the SAN/`iss` mismatch upstream. Deferred here from Phase 1 by user decision (2026-06-21).
  - **Re-scoped to "lean T09" (user decision 2026-06-24):** off-chain issuer verification + the
    off-chain→on-chain bridge + the Option-4 upstream report; the validator full-flow + the
    condition-7 TS tx builders move to P2-T19. **In-sandbox slice DONE:** (1) off-chain issuer
    verification — `8cf626a`; (2) the bridge — `verifyIssuerTrusted` now exposes
    `trustedRootCertDerSha256` (the on-chain **issuer id** = SHA-256 of the trusted CA-root cert DER,
    keyed on the stable CA root per the user decision), `signer-credo` gains `holderBindingKey`
    (extracts the credential's `cnf` as the 33-byte compressed P-256 key), and `@eudi/agent`'s
    `credentialAttestationInputs` composes them into `{issuerId, holderKeyHash}` for
    `add_trusted_issuer`/`attest_holder` (KAT-pinned against the real captured PID; tsc + oxlint +
    oxfmt + the signer-credo specs green in-sandbox; the agent bridge spec runs after `pnpm install`
    links the new workspace deps); (3) Option-4 upstream report drafted —
    `docs/upstream/eudi-issuer-san-iss-mismatch.md`. **Real-credential pipeline DEMONSTRATED
    (2026-06-24):** P2-T19's `phase2-real-flow.e2e` runs the **real captured issuer.eudiw.dev PID**
    through the full holder→verifier→gate pipeline (verifier validates off-chain incl. `sd_hash`; the
    gate accepts on-chain after off-chain issuer verification + the Option-A bridge) — 17/17 green on a
    real validator. So the acceptance ("a real PID passes the full pipeline") holds on the captured
    credential. **Only open sub-goal:** a FRESH live receive from `issuer.eudiw.dev` (re-probe +
    Option-2 receive), still blocked by the issuer's cert SAN ≠ `iss` ([ISSUE-0003], reported upstream
    in the Option-4 draft) — a user call whether to chase it or accept the captured-PID demonstration.
  - **Depends on:** P2-T08 · **Type:** happy-path · **Status:** ✅ 2026-06-24 · _live-received PID +
    e2e green (user-run)_ — a FRESH real PID was received live from `issuer.eudiw.dev` on 2026-06-24.
    The re-probe (ISSUE-0003 mandate) confirmed the cert SAN ≠ `iss` bug PERSISTS, so it was received
    via the decided Option-A off-chain-verify path: the capture script recovers the issued, key-bound
    credential and trust is decided off-chain by `verifyIssuerTrusted`. The fresh credential flows
    through the full holder→verifier→gate pipeline — `pnpm --filter @eudi/e2e test` 17/17 (the
    P2-T19 real flow) + the off-chain bridge KATs (issuerId/holderKeyHash) unchanged (same CA root +
    device key), in-sandbox vitest 98/98. The SAN/`iss` mismatch reproduces on this offer flow and is
    documented in `docs/upstream/eudi-issuer-san-iss-mismatch.md`; it is **already tracked upstream** as
    `eudi-srv-web-issuing-eudiw-py` #161 (maintainer-confirmed 2026-05-20 — `iss` should be
    `https://issuer.eudiw.dev`, fix pending), so no separate filing is needed (Option-4 CLOSED).
    [ISSUE-0003] RESOLVED (the PoC's receive blocker is — via off-chain verify — independent of the
    upstream fix).

- [x] **P2-T10** — Full happy-path: all 6 on-chain conditions true ⇒ tx accepted (the IFF-positive)
  - **Verifying test:** `tests/gate/tests/phase2_happy_full.rs` (**L**)
  - **Acceptance:** with valid sig + matching commitment + bound signer + fresh nonce + valid window + correct aud + attested issuer, the gate accepts. (`sd_hash` is validated off-chain by the verifier — P2-T05 — not here.)
  - **Depends on:** P2-T02, P2-T03, P2-T04, P2-T07 · **Type:** happy-path · **Status:** ✅ 2026-06-23 · `1649c69` · _bpf green_ — `phase2_happy_full.rs` drives the real two-instruction tx against the deployed `eudi_gate.so`; the handler ACCEPTS a presentation satisfying all six on-chain conditions (1 precompile · 2 commitment · 3 signer · 4 aud · 6 window + fresh nonce · 7 attested issuer; condition 5 `sd_hash` is off-chain per ADR-0006) — the IFF-positive paired with the seven must-fail twins. Verified in-sandbox (litesvm vs the existing `.so`): `cargo test -p gate-tests --features bpf-program` → all 29 bpf cases green.

## Must-fail cases (the headline gate)

- [x] **P2-T11** — Replay of a consumed nonce must fail → `GateError::NonceConsumed`
  - **Verifying test:** `tests/gate/tests/phase2_replay.rs` (**L**)
  - **Acceptance:** 1st valid proof succeeds + consumes the nonce PDA; an identical 2nd proof reverts with the specific `NonceConsumed`.
  - **Depends on:** P2-T10 · **Type:** must-fail · **Status:** ✅ 2026-06-23 · `48743a2` · _bpf green_ — `phase2_replay.rs`: a replay of the same commitment re-derives the consumed nonce PDA and reverts with the specific `GateError::NonceConsumed` (Custom 6003) at the gate ix (index 1). The replay expires the blockhash so it is a distinct tx that reaches the handler (litesvm sigverify would otherwise drop a byte-identical tx as `AlreadyProcessed`). Also extends the shared bpf harness with the must-fail error-code consts + the `GateTxSpec` single-condition builder (`gate_instructions` delegates, byte-for-byte identical).

- [x] **P2-T12** — Wrong signer must fail → `GateError::SignerMismatch`
  - **Verifying test:** `tests/gate/tests/phase2_wrong_signer.rs` (**L**)
  - **Acceptance:** a valid presentation submitted by a different Ed25519 signer reverts with `SignerMismatch`.
  - **Depends on:** P2-T10 · **Type:** must-fail · **Status:** ✅ 2026-06-23 · `db27da9` · _bpf green_ — `phase2_wrong_signer.rs`: a presentation bound to one account but co-signed by another reverts with the specific `GateError::SignerMismatch` (Custom 6000) at the gate ix, before the nonce is consumed (conditions 1–2 still hold).

- [x] **P2-T13** — Stale nonce (re-derives wrong) must fail → `GateError::CommitmentMismatch`
  - **Verifying test:** `tests/gate/tests/phase2_stale_nonce.rs` (**L**)
  - **Acceptance:** altered freshness/action so the re-derived commitment ≠ signed nonce reverts with `CommitmentMismatch`.
  - **Depends on:** P2-T10 · **Type:** must-fail · **Status:** ✅ 2026-06-23 · `3700f84` · _bpf green_ — `phase2_stale_nonce.rs`: the signed KB-JWT nonce commits to one freshness while the gate args carry another, so the re-derived commitment ≠ the signed nonce → specific `GateError::CommitmentMismatch` (Custom 6001) at the gate ix. Every other condition holds, isolating the commitment binding.

- [x] **P2-T14** — Expired / not-yet-valid must fail → `GateError::Expired` / `NotYetValid`
  - **Verifying test:** `tests/gate/tests/phase2_expired.rs` (**L**)
  - **Acceptance:** warping the clock past `expiry` (and `now < iat`) reverts with the specific error.
  - **Depends on:** P2-T10 · **Type:** must-fail · **Status:** ✅ 2026-06-23 · `1f2d2ec` · _bpf green_ — `phase2_expired.rs`: warping the on-chain clock to `expiry` reverts with `GateError::Expired` (Custom 6004); below `iat` reverts with `GateError::NotYetValid` (Custom 6005), both at the gate ix (conditions 1–4 hold first). The happy boundaries are P2-T03.

- [x] **P2-T15** — Wrong audience must fail → `GateError::AudienceMismatch`
  - **Verifying test:** `tests/gate/tests/phase2_wrong_audience.rs` (**L**)
  - **Acceptance:** `aud` ≠ configured verifier reverts with `AudienceMismatch` (stops cross-verifier replay).
  - **Depends on:** P2-T10 · **Type:** must-fail · **Status:** ✅ 2026-06-23 · `3d5fb64` · _bpf green_ — `phase2_wrong_audience.rs`: a KB-JWT addressed to another verifier (nonce still correct) reverts with the specific `GateError::AudienceMismatch` (Custom 6002) at the gate ix (conditions 1–3 hold), stopping cross-verifier replay.

- [x] **P2-T16** — Unknown issuer must fail → `GateError::UntrustedIssuer`
  - **Verifying test:** `tests/gate/tests/phase2_unknown_issuer.rs` (**L**)
  - **Acceptance:** a holder key with no `IssuerAttestation`/registry entry reverts with `UntrustedIssuer`.
  - **Depends on:** P2-T10 · **Type:** must-fail · **Status:** ✅ 2026-06-23 · `8426dc9` · _bpf green_ — `phase2_unknown_issuer.rs`: a valid presentation from a holder with no `HolderBinding` PDA reverts with the specific `GateError::UntrustedIssuer` (Custom 6006) at the gate ix; the test also asserts the nonce PDA is left unconsumed, pinning that condition 7 precedes nonce consumption.

- [x] **P2-T17** — Claim-swap (`sd_hash` mismatch) must fail at the verifier (off-chain)
  - **Verifying test:** `e2e/test/phase2.e2e.spec.ts` (**E**) — a presentation with a disclosure tampered
    under a valid KB-JWT signature is rejected by the verifier.
  - **Acceptance:** the off-chain verifier rejects the tampered presentation (`sd_hash` no longer matches),
    so no valid gate tx is ever assembled. NOT a `GateError` — the gate never reads disclosures (ADR-0006).
  - **Depends on:** P2-T08, P2-T10 · **Type:** must-fail · **Status:** ✅ 2026-06-23 · `4e1673a` · _e2e green (user-run)_ — `phase2.e2e.spec.ts`: a real PID presentation is built over a binding nonce, then one disclosure's value is swapped while the KB-JWT (its signature + `sd_hash` claim) is left byte-identical — a claim-swap under a valid signature. Asserted locally: the genuine presentation's `sd_hash` matches, but `recomputeSdHash(tampered)` no longer does (the forged disclosure's digest is also absent from the issuer JWT's `_sd`). The verifier then REJECTS it at the `direct_post` stage with a non-2xx `VerifierError` — `sd_hash` is the verifier's off-chain check (ADR-0006), the gate never reads disclosures. In-sandbox green: tsc + oxlint + oxfmt + vitest (e2e excluded, 80 tests); the claim-swap rejection itself runs against the docker verifier (`pnpm --filter @eudi/e2e exec vitest run phase2.e2e`).

- [x] **P2-T18** — Phase-0 tamper + high-S re-run under the full gate (parity)
  - **Verifying test:** `tests/gate/tests/phase2_tamper_high_s_parity.rs` (**L**)
  - **Acceptance:** tampered-sig and high-S still fail when run through the complete gate, not just the bare precompile.
  - **Depends on:** P2-T10 · **Type:** must-fail · **Status:** ✅ 2026-06-23 · `e797987` · _bpf green_ — `phase2_tamper_high_s_parity.rs`: high-S (malleable) and tampered signatures are rejected by the secp256r1 precompile at ix 0 (`PrecompileError::InvalidSignature`) before the gate handler runs — the Phase-0 P0-T07/P0-T08 guarantees re-proven under the complete two-instruction gate tx.

- [x] **P2-T19** — Full real-flow e2e + negatives parity on the validator
  - **Verifying test:** `e2e/test/phase2-real-flow.e2e.spec.ts` (**E**, split from `phase2.e2e.spec.ts` for the 300-line lint)
  - **Acceptance:** the real flow (Credo ↔ verifier ↔ issuer.eudiw.dev ↔ gate) passes on a real validator, and replay/expired negatives fail there too — matching litesvm.
  - **Depends on:** P2-T09, P2-T11, P2-T14 · **Type:** must-fail/e2e · **Status:** ✅ 2026-06-24 ·
    `f09c0d4` (wiring) + `f6fbc7a` (clock-skew/cleanup fix) · _e2e GREEN (user-run)_ — `pnpm --filter @eudi/e2e
test` → **17/17 pass** on a real `solana-test-validator` + the docker verifier: `phase2-real-flow`
    drives the full flow (verifier validates the real PID off-chain → the SAME commitment gates the
    KB-JWT on-chain through the 6-account condition-7 tx) and the validator negatives **replay →
    `NonceConsumed` (6003)** and **expired → `Expired` (6004)**, plus `phase1` (happy + wrong-signer →
    `SignerMismatch` 6000). The tx is assembled by `@eudi/adapter-solana`
    `build{InitIssuerRegistry,AddTrustedIssuer,AttestHolder}Data` (discriminators pinned to the IDL) +
    `e2e/src/gate-tx.ts` (`buildGateInstructions` = the 6-account tx, the five PDA derivations, the
    three bootstrap ixs; pinned by `e2e/test/gate-tx.spec.ts`); the trust anchor is bootstrapped via
    `e2e/src/registry-setup.ts` (admin = the program upgrade authority, F1) over the `@eudi/agent`
    off-chain bridge. **Gotchas resolved in the live bring-up:** the `anchor deploy` upgrade failed
    ("ProgramData not large enough") → a `--reset` fresh deploy; and `solana-test-validator`'s `Clock`
    lags wall-time, so the gate proof's `iat` is now derived from the on-chain `Clock` sysvar
    (`gateIssuedAt`), not `Date.now()`, else condition 6 reverts `NotYetValid`. Closes [ISSUE-0004].

- [x] **P2-T20** — Phase-2 acceptance gate (= the success benchmark)
  - **Verifying test:** all `tests/gate/tests/phase2_*` + `phase0` negatives + `phase2.e2e` green
  - **Acceptance:** the IFF holds — positive passes AND all negatives provably fail: 7 on-chain (litesvm) plus the off-chain claim-swap rejection at the verifier (P2-T17). Recorded verbatim in the Status note; reported to the user before Phase 3.
  - **Depends on:** P2-T11, P2-T12, P2-T13, P2-T14, P2-T15, P2-T16, P2-T17, P2-T18, P2-T19
  - **Type:** gate · **Status:** ✅ 2026-06-24 — **the IFF holds.** Verbatim run (2026-06-24): - **litesvm primary gate** (`cargo test -p gate-tests --features bpf-program`): **59 passed, 0
    failed** across 26 binaries — the IFF-positive `phase2_happy_full` plus the **7 on-chain
    must-fail**, each asserting a SPECIFIC `GateError`: `phase2_replay`→`NonceConsumed` (6003),
    `phase2_wrong_signer`→`SignerMismatch` (6000), `phase2_stale_nonce`→`CommitmentMismatch` (6001),
    `phase2_expired`→`Expired` (6004) / `NotYetValid` (6005), `phase2_wrong_audience`→
    `AudienceMismatch` (6002), `phase2_unknown_issuer`→`UntrustedIssuer` (6006),
    `phase2_tamper_high_s_parity` (tamper + high-S rejected at the precompile); plus the phase0
    negatives and the F6/F5/F3 guards (PDA-substitution, prefund, revocation-cascade). - **host** `cargo test --workspace`: all green; `cargo clippy --all-targets --all-features -D
warnings`: clean. - **e2e** (`pnpm --filter @eudi/e2e test`, user-run on a real validator + docker verifier):
    **17/17** — the validator full flow (verifier validates the real PID off-chain → the gate accepts
    on-chain over the same commitment) + replay/expired parity, AND the **8th, off-chain** negative:
    the **claim-swap** rejected at the verifier (P2-T17, ADR-0006). - **TS unit/contract** (`vitest`): 98 passed.
    The headline gate is met (the 7 on-chain + the off-chain claim-swap all provably fail; the positive
    passes). **Phase 2 = 21/21** — P2-T09 closed 2026-06-24 (fresh live PID received + full pipeline
    e2e green; [ISSUE-0003] RESOLVED). The upstream SAN/`iss` defect is already tracked upstream
    (`eudi-srv-web-issuing-eudiw-py` #161, maintainer-confirmed) — no filing needed, and it does not
    gate Phase 2. Reported to the user; Phase 3 awaits their go.
