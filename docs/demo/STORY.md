# Demo story — EUDI Wallet × Solana

The narrative for the proof of concept: what it does, why it matters, how it works, and how to
reproduce it. The technical spec lives in [`docs/design/`](../design/EUDI-Wallet-and-Solana.md) and
[`docs/protocol/`](../protocol/nonce-commitment.md).

**Status (2026-07-01):** the core path runs end-to-end and is verified — the released EUDI
**reference** wallet on an Android phone gates a Solana action on a live validator, presenting through
the EU's hosted **reference (test)** verifier
([`plans/phase-4-real-phone-wallet.md`](../../plans/phase-4-real-phone-wallet.md), commits `5ff2212` /
`9ea2991`; 48/52 tasks done — the remaining four are the phase acceptance gate, the stretch EVM
adapter, and funding/build-in-public artifacts). It is an **independent proof of concept** on public
reference/test infrastructure, not a production system.

---

## The idea in one breath

> Europe's digital identity wallet and Solana already speak the same cryptographic language. So a
> **real EUDI wallet can approve one exact on-chain action**, and the **Solana program verifies that
> approval itself** — in the same transaction, no middleman at execution, and **no identity attribute
> ever touching the chain.**

**The one surprising fact the whole story rests on:** the EUDI wallet signs with **P-256** (a.k.a.
secp256r1) — the exact elliptic curve Solana's **SIMD-0075** precompile verifies (it was added for
passkeys, which use the same curve). Two worlds that were never built to interoperate both bet on the
same standard curve. Everything else follows from that.

---

## The story (four beats)

Told for a smart reader who is *not* a cryptographer. One idea per beat, minimal jargon.

**1. Two worlds with no private, trustless way to talk.**
Under eIDAS 2.0, every EU member state must *offer* its citizens a digital identity wallet — a
government-rooted credential available, in time, to the EU's ~450M residents. Meanwhile, more and more
consequential actions — payments, treasury moves, autonomous agents — happen on public blockchains.
Connecting a regulated identity to an on-chain action has always forced a bad trade: trust an oracle
or a bridge, roll your own cryptography, or leak personal data onto a public ledger.

**2. The turn: they already share a key.**
The EUDI wallet signs with P-256. Solana has a native precompile (SIMD-0075, live on mainnet since
2025) that verifies exactly that curve. No adapter, no re-signing, no new trust assumption — the chain
can check a real EUDI wallet signature *directly*.

**3. What that unlocks.**
The holder's wallet signs a short authorization *bound to one specific Solana action* — this account,
this action, once. A standard EUDI verifier validates the presentation once, off-chain, at capture;
then the chain re-checks the signature and its binding *inside the transaction*, refusing to proceed
unless it is valid, fresh, and for exactly this action — no server in the loop at execution. The chain
sees only a signature from a key attested as rooted in a trusted EUDI issuer — **never the disclosed
attributes**, which stay off-chain between wallet and verifier. (Accountability flows from eIDAS due
process off-chain; the chain itself doesn't prove personhood.)

**4. Make it concrete — and prove it's real.**
The flagship demo: an autonomous agent about to make a high-value move must carry a human sign-off it
cannot forge, replay, or skip — enforced by the chain, not by a policy server it could route around.
We ran it with the **released EUDI reference wallet on a real phone**, presenting through the EU's
hosted **reference (test)** verifier, gating a transaction on a **live Solana validator**. It's open
source; the 7 on-chain must-fail negatives and the live-validator e2e all pass.

---

## What this is — and, just as important, what it is not

Say these out loud early. They are what make the story land as serious rather than hype.

- **No personal attribute disclosed — and nothing on-chain.** The demo requests only the credential's
  `issuing_country` (metadata, not personal data), so the SD-JWT's selective disclosure keeps name,
  birthdate, and the rest inside the wallet — and no attribute reaches the chain either way
  ([ADR-0006](../plan/adr/0006-sd-hash-verified-off-chain.md)).
- **It does not replace or "fix" eIDAS.** The wallet is unchanged. This simply adds a new kind of
  relying-party backend — a Solana program — that consumes a presentation a standard verifier checked.
- **Trust is honest about where it lives.** The holder's *signature and its binding to the action* are
  verified on-chain, atomically. The *issuer's* trust and revocation are verified off-chain — in this
  PoC against the EUDI **reference** trust anchor (the eIDAS Trusted List in production) — and bridged
  on-chain via an attestation (the "Option A" model): a party at setup time, never a middleman in the
  transaction.
- **One privacy limit we don't hide:** a holder key reused across gated actions is a persistent
  on-chain correlator. Per-action unlinkability (nullifiers) is a V2 concern, flagged in the design.
- **It is an independent proof of concept**, built on the public reference wallet and hosted test
  verifier — not an official EU project and not production-hardened.

On the AI-agent framing, stated honestly:

> If an agent holds an unconstrained key, an off-chain identity check is theater. **This PoC models the
> other case:** high-value paths are **gated on-chain** — the agent key signs, but the program requires
> a valid, government-rooted proof bound to that specific transaction.
> **Identity authorization ≠ payment authorization.**

---

## Under the hood (for the curious)

Three actors, two keys, one binding.

| Actor              | Key                 | Role                                                       |
| ------------------ | ------------------- | ---------------------------------------------------------- |
| **Agent / caller** | Ed25519 (Solana)    | Proposes and co-signs the on-chain transaction             |
| **Human holder**   | P-256 (EUDI wallet) | Holds the EUDI credential; signs the authorization only    |
| **Gate program**   | —                   | Refuses the action unless a valid, bound proof is present  |

The agent never holds the identity key; the human never holds the agent key. They meet only in a
**commitment**: a 43-character hash of *(this Solana account ‖ this action ‖ a fresh random ‖ an
expiry)* that becomes the `nonce` the phone signs. Bind the action into what the wallet signs, and the
signature can only ever authorize that one action.

```mermaid
flowchart LR
  subgraph agentLane [Agent / client]
    A[Proposes action]
    ASM[Assembles tx: precompile ix + gate ix]
  end
  subgraph identityLane [Identity]
    C[Commitment nonce]
    Q[QR / OpenID4VP]
    P[EUDI wallet signs]
    V[EU reference verifier]
  end
  subgraph chainLane [Solana]
    PRE[secp256r1 precompile]
    GATE[eudi_gate program]
    TX[Transaction lands]
  end
  A --> C
  C --> Q --> P --> V
  V --> ASM
  A --> ASM
  ASM --> PRE --> GATE --> TX
```

The phone never touches the chain: its signature is captured off-chain, and the agent/client assembles
the transaction (precompile instruction + gate instruction) from it.

The chain-side trick: precompiles can't be *called* by a program, so the gate **introspects** the
sibling precompile instruction (via the Instructions sysvar) to confirm the P-256 signature verified,
re-derives the commitment from the claimed action, and checks the signed `nonce` matches — then binds
the transaction's actual signer, the audience, freshness, and issuer trust. Six checks, one atomic
transaction. Full layout: [`nonce-commitment.md`](../protocol/nonce-commitment.md) and the design
note.

**Configurable audience ([ADR-0007](../plan/adr/0007-configurable-audience.md)):** the real phone
wallet presents to the EU hosted reference verifier, whose `client_id` isn't knowable at compile time.
The gate admin sets the expected audience on-chain, so the same program works across verifiers without
a redeploy.

---

## How to check it's real (three independent layers)

Skeptics get three layers they can verify themselves — point them at the repo, not your laptop.

| Layer              | Claim                                                                               | How to check                                                                 |
| ------------------ | ----------------------------------------------------------------------------------- | ---------------------------------------------------------------------------- |
| **Cryptography**   | The real phone signature is a valid P-256 signature; the nonce re-derives from the Solana binding inputs | `pnpm --filter @eudi/e2e exec vitest run phase4-phone-capture`               |
| **Pipeline**       | The same proof gates on a live validator; replay reverts `NonceConsumed`            | `pnpm --filter @eudi/e2e exec vitest run phase4-phone-e2e` (fresh validator) |
| **Gate hardening** | Six on-chain conditions + seven must-fail negatives; claim-swap fails at the verifier | `pnpm verify` · `cargo test --workspace` · Phase-2 e2es                       |

**Captured artifact:** `e2e/test/fixtures/phone-presentation.json` — a real signed presentation from
the released EUDI Android wallet (issuer `backend.issuer.eudiw.dev`, PID chaining to `PID Issuer CA -
UT 02`, the same trust anchor as the headless-wallet fixture).

**Security note:** the fixture embeds a demo agent secret key for e2e co-signing. It is test data only
— never reuse those keys on a public cluster.

---

## Reproduce the demo

```bash
pnpm install
anchor build && anchor keys sync

# Terminal 1 — fresh chain (one capture = one consumable nonce)
solana-test-validator --reset

# Terminal 2
anchor deploy
pnpm --filter @eudi/e2e exec tsx bin/capture-phone-presentation.ts
# Scan the QR with the EUDI wallet (PID loaded; phone + laptop need internet)

pnpm --filter @eudi/e2e exec vitest run phase4-phone-e2e
```

Requirements: Solana 4.0.3 + Anchor 1.0.2 (see root `README.md`), the EUDI reference Android wallet, a
PID credential on the device, and internet for `verifier-backend.eudiw.dev` (not `dev.*` — wrong trust
list). Each captured presentation carries one one-time nonce: re-running the happy-path gate against
the same validator will (correctly) revert `NonceConsumed` — reset the validator or re-capture.

---

## Component map (for a slide or architecture panel)

| Component               | Path                                             | Demo role                            |
| ----------------------- | ------------------------------------------------ | ------------------------------------ |
| Binding core            | `packages/proof-core/`                           | Commitment derivation                |
| Phone capture           | `e2e/bin/capture-phone-presentation.ts`          | QR + EU verifier session             |
| Presentation → envelope | `packages/signer-credo/`                         | Wallet signature → `ProofEnvelope`   |
| Policy agent            | `packages/agent/`                                | Threshold / accept-reject story      |
| Web viz                 | `apps/web-viz/`                                  | Autonomous vs human-authorized cards |
| Gate tx builder         | `packages/adapter-solana/`, `e2e/src/gate-tx.ts` | Precompile + gate instructions       |
| On-chain gate           | `programs/eudi-gate/`                            | Six conditions, typed errors         |
| Trust bootstrap         | `e2e/src/registry-setup.ts`                      | Issuer registry + holder attestation |

---

## What this demo is not building

- A public testnet deploy or a live QR website (a possible future upgrade).
- A full backend or on-chain policy engine beyond the gate (out of PoC scope).
- The stretch EVM adapter (deferred) — the point that "the moat is the binding, not the chain" is made
  in the narrative, not yet in code.

---

## Further reading

- Design (full rationale): [`docs/design/EUDI-Wallet-and-Solana.md`](../design/EUDI-Wallet-and-Solana.md)
- Nonce/commitment layout: [`docs/protocol/nonce-commitment.md`](../protocol/nonce-commitment.md)
- Proof envelope: [`docs/protocol/proof-envelope.md`](../protocol/proof-envelope.md)
- Verifier flow: [`docs/protocol/verifier-flow.md`](../protocol/verifier-flow.md)
- Execution status: [`plans/ROADMAP.md`](../../plans/ROADMAP.md)
