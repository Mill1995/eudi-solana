# Gate condition 4's expected audience is admin-configurable on-chain

## Context

Gate condition 4 pins a presentation's KB-JWT `aud` to the verifier the deployment trusts, so a proof
made for one verifier cannot be replayed at another. Through Phase 3 this value was the compile-time
constant `binding::VERIFIER_CLIENT_ID` (`https://verifier.eudi.example`), matching the PoC's single
self-hosted verifier.

Phase 4 swaps the headless Credo holder for a **real EUDI wallet** (the released reference Android
wallet) presenting through the EU's **hosted** verifier. That verifier's OpenID4VP `client_id` is an
`x509_san_dns` / `x509_hash:<base64url SHA-256>` value — for the captured presentation,
`x509_hash:LTHlBmrN6Wc9oE3TxFZp47fET6iFBQIiwMJiu3BLcqw` — which the deployer cannot know at compile
time and which differs per verifier instance. A hardcoded `aud` therefore cannot gate a real-wallet
presentation. `binding.rs` already foreshadowed an "admin-set config/registry PDA … would later make
it deployment-configurable" (cf. the issuer registry, security audit F1).

## Decision

The expected `aud` becomes **admin-configurable on-chain**, stored in a singleton `GateConfig` PDA
(`[b"gate_config"]`, `programs/eudi-gate/src/config.rs`) alongside the admin authority. Condition 4
reads `gate_config.expected_aud` instead of the constant. Two instructions manage it, mirroring the
issuer registry's authority model:

- `init_gate_config(expected_aud)` — gated to the program's **upgrade authority** (the deployer),
  closing the same deploy→init front-run the registry closes (F1). Seeded with `VERIFIER_CLIENT_ID`
  as the default.
- `set_expected_aud(expected_aud)` — admin-only (`has_one = admin`), to retarget condition 4 at a
  deployment-chosen verifier without a redeploy.

`VERIFIER_CLIENT_ID` remains the self-hosted default and the value the litesvm happy-path KB-JWTs
source their `aud` from, so the host tests and the gate cannot drift.

## Consequences

- `verify_bound_presentation` gains a read-only `gate_config` account (the gate is now a 7-account
  instruction: `[signer, instructions, gate_config, nonce, holder_binding, issuer_attestation,
system_program]`). The off-chain mirror (`@eudi/adapter-solana` encoders, `e2e/src/gate-tx.ts`,
  `registry-setup.ts`) and the litesvm test harness (`tests/gate/tests/common`) are updated in lock-
  step (the ISSUE-0004 drift guard); every e2e file points the singleton config at the audience it
  needs in `beforeAll` via `ensureGateConfig`.
- Two new appended `GateError` variants — `UnauthorizedGateAdmin`, `AudienceTooLong` — keep the
  existing Anchor custom-error codes (6000–6011) stable.
- New negatives pinned in litesvm (`tests/gate/tests/phase4_configurable_aud.rs`): a presentation for
  the admin-configured audience is accepted; the same presentation under the default config reverts
  `AudienceMismatch`; a non-admin `set_expected_aud` reverts `UnauthorizedGateAdmin`. All seven
  original must-fail negatives stay green.
- This widens the verifier the gate trusts to be a deployment choice; it does **not** weaken
  condition 4 — the match stays exact, and only the upgrade-authority/admin can set it.
