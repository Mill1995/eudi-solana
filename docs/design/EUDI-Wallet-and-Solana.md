---
title: EUDI Wallet and Solana
created: 2026-06-19
updated: 2026-06-20
tags:
  - identity/eudi
  - identity/eidas
  - identity/openid4vp
  - blockchain/solana
  - blockchain/secp256r1
  - cryptography/p256
  - cryptography/zero-knowledge
  - level/intermediate
  - level/advanced
aliases:
  - EUDI x Solana
  - eIDAS Solana
  - Verified identity on Solana
  - EUDI Solana build plan
status: planning
---

> **Design snapshot — not the source of truth.**
> This is a point-in-time copy of the canonical design note, kept here so the repo is
> self-contained and readable on GitHub. The canonical, continuously-updated version lives in
> the author's Obsidian vault.
>
> - Snapshot taken: **2026-06-20**
> - Canonical source: see `DESIGN.local.md` (gitignored) for the local vault path + an `obsidian://` link.
> - Execution status is tracked in [`../../plans/ROADMAP.md`](../../plans/ROADMAP.md), not here.
> - `[[wikilinks]]` below are breadcrumbs from the source vault and will not resolve in this repo.

# EUDI Wallet and Solana

> [!abstract] TL;DR
> The **EUDI Wallet** (Europe's government-issued digital identity) and **Solana** are _complementary layers_: EUDI proves **who you are** with legal, government-grade assurance; Solana provides **programmable value and self-custody**. They interlock because both sign with the ==P-256== elliptic curve, and since Solana's ==SIMD-0075== upgrade (June 2025) a Solana program can verify a P-256 signature _on-chain_ — letting a verified real-world identity bind to an on-chain action with **no trusted middleman**.
> 
> This note has two halves. The **first** (concept → architecture → use cases) is the learning reference. The **second** (shared core layer → implementation deep-dive → build roadmap) is a concrete plan for building a proof of concept.

## 🎯 Why this matters

On-chain identity today is stuck between two bad options: fully anonymous (a wallet address is just a random public key with no link to a real person) or weak proof-of-personhood (iris scans, social-graph scoring). The [[EU Digital Identity Wallet]] is a third thing — a government-rooted credential at ==Level of Assurance High== that every EU member state must offer, and that very large online platforms must accept under defined conditions (only where they already require strong user authentication, on the user's request — eIDAS Art. 5f; regulated private relying parties follow by ~2027).

Bolt that onto Solana and you can build things _neither system can do alone_: Sybil-resistant governance and fair airdrops, legally-binding on-chain agreements, privacy-preserving compliance for self-custodial finance, and human-authorization proofs for the emerging agent economy. The EU market context is real too — Solana Mobile is explicitly targeting European stablecoin and bank-connectivity use cases.

> [!note] A note on terminology
> Throughout this note, **"Solana wallet"** means _any_ standards-compliant wallet that can hold a Solana key and sign transactions — Seed Vault, Phantom, Backpack, or a passkey-controlled smart wallet. None of these ideas require the Solana Seeker's Seed Vault specifically; the Seeker is just one premium hardware option. The binding works at the **chain + credential layer**, not in any one piece of custody hardware.

## 📖 Core concepts

### The EUDI Wallet

> The **EUDI Wallet** is a user-controlled app, mandated under [[eIDAS Regulation|eIDAS 2.0]], that lets EU citizens store and selectively present government-verified identity data and attestations.

It holds **PID** (Person Identification Data — your core identity), plus attestations like a mobile driving licence ([[mDL]]), age proofs, or professional qualifications. Think of it as a digital wallet whose "cards" are cryptographically signed by trusted government issuers.

### Level of Assurance High & the WSCD

> **Level of Assurance High** is the strongest eIDAS identity-assurance tier, and it requires identity keys to live in a certified secure device called a **WSCD** (Wallet Secure Cryptographic Device).

On a phone, the WSCD is the OS-level secure hardware — [[Android Keystore]] backed by **StrongBox**, or an equivalent secure element. ==The EUDI identity key lives here, never in the Solana wallet.== Certification — not raw security — is the gate: "it uses a secure element" is _not_ the same as "certified for LoA High."

### Qualified Electronic Signature (QES)

> A **QES** is an electronic signature that is _legally equivalent to a handwritten signature_ across the entire EU.

This is a primitive unique to eIDAS — no crypto-native signer offers it. It's what makes "legally-binding on-chain agreement" possible. (Engineering caveat on QES curves in [[#QES as a layer on top]].)

### Selective disclosure & pseudonyms

> **Selective disclosure** lets you reveal only a single fact (e.g. "over 18") without exposing the underlying data (your birthdate). A **pseudonym** lets a service recognise you across sessions _without_ learning your identity.

EUDI pseudonyms can be made **scope-specific** — unique per (person, context) and unlinkable across contexts. Selective disclosure is what lets the human authorizer in the [[#🛠️ Concrete walkthrough: Human-authorization for agents|agent walkthrough]] prove only "a verified adult." (Note: _uniqueness_ — telling one verified person from another — is a **separate** property that requires a [[Nullifiers|nullifier]], _not_ selective disclosure.) Scope-specific pseudonyms seed the Sybil-resistance idea via that nullifier.

### Solana & the Solana wallet

> **Solana** is a fast, low-cost Layer-1 blockchain; a **Solana wallet** holds the Ed25519 key that signs transactions and self-custodies assets.

Solana brings programmable [[Solana Programs|on-chain programs]], cheap settlement, and self-custody — but on its own has no notion of a verified real-world identity.

### Two curves: Ed25519 vs P-256

> Solana transactions are signed with **Ed25519** (EdDSA); EUDI credentials are signed with **P-256** (ECDSA, a.k.a. secp256r1 / prime256v1).

These are _different, incompatible_ curves doing _different jobs_: Ed25519 for fast deterministic transaction signing, P-256 because it's the universal curve for hardware secure elements, passkeys/[[WebAuthn and Passkeys|WebAuthn]], and — crucially — EUDI.

### SIMD-0075: the secp256r1 precompile

> **SIMD-0075** (live on mainnet June 2025) added a Solana precompile that verifies P-256 signatures _on-chain_, at address `Secp256r1SigVerify1111111111111111111111111`.

==This is the hinge of the whole integration.== Before it, Solana couldn't "read" a P-256 signature; after it, a program can verify an EUDI-side signature directly on-chain. (It was originally built for passkeys — same curve.) The engineering specifics — instruction layout, cost, gotchas — are in [[#The SIMD-0075 precompile in practice]].

### The bridge isn't Solana-specific: RIP-7212 on Ethereum L2s

> [[RIP-7212]] is Ethereum's analogue of SIMD-0075 — a secp256r1 precompile (at address `0x100`) that verifies P-256 signatures on-chain, deployed across multiple Ethereum L2s.

Worth internalising: ==the entire EUDI half of this design is chain-agnostic.== The wallet, the mdoc/SD-JWT credentials, the P-256 signatures, and the [[OpenID4VP]] flow don't know or care what chain is on the other side. So the only requirement is "can this chain verify P-256 cheaply on-chain," and **both Solana (SIMD-0075) and Ethereum L2s (RIP-7212) qualify**. Mainnet Ethereum now does too, via [[EIP-7951]] — shipped in the **Fusaka** upgrade (mainnet Dec 2025, _not_ Pectra) — which keeps full interface compatibility with RIP-7212.

Two consequences:

- **The moat is the binding know-how, not the chain.** Choosing Solana vs an Ethereum L2 should be a _downstream_ decision from the chosen use case, not a premise.
- **On EVM, account abstraction (ERC-4337) makes a P-256 key a _native_ account signer** (the passkey-wallet pattern), which is arguably a cleaner fit for some ideas than Solana's model. Counterweight: regulated stablecoins/RWAs mostly live on Ethereum L2s today, while Solana's edge is the mobile/Seeker hardware-custody story and single-chain simplicity.

> [!warning] One concrete EVM difference
> SIMD-0075 enforces **low-S** at the precompile (rejects malleable high-S signatures). RIP-7212/EIP-7951 do **not** — the spec explicitly says non-malleability must be enforced at the application layer. If you ever port, add that check yourself in the contract.

## 🏗️ Architecture: how the layers fit

### Two complementary layers

```mermaid
flowchart TB
    subgraph EUDI["EUDI Wallet — identity and trust"]
        E1["Verified identity and attributes"]
        E2["Legally recognised QES"]
        E3["Signs with ECDSA P-256"]
    end
    subgraph SOL["Solana — value and settlement"]
        S1["Programmable on-chain logic"]
        S2["Self-custodied assets"]
        S3["Signs with Ed25519"]
    end
    BRIDGE["Shared curve: P-256<br/>Verified on-chain via SIMD-0075"]
    EUDI --> BRIDGE
    SOL --> BRIDGE
```

EUDI knows _who you are_ but can't move value; Solana moves value but doesn't know _who_ you are. Each fills the other's blank, and the shared P-256 curve is where they meet.

### Where the keys live on the device

```mermaid
flowchart TB
    subgraph PHONE["User's phone — any modern device"]
        APP["Wallet app — orchestrator"]
        WSCD["Certified WSCD<br/>Keystore / StrongBox<br/>EUDI key — P-256"]
        WALLET["Solana wallet<br/>Seed Vault / Phantom / smart wallet<br/>Solana key — Ed25519"]
        APP --> WSCD
        APP --> WALLET
    end
```

Two secure compartments, two curves, two jobs. The app never sees either private key — it asks each store to sign and stitches the results together. Neither store needs to know the other exists.

> [!important] The core insight
> The two halves are linked by **one shared curve (P-256)** plus **on-chain verification (SIMD-0075)**. EUDI supplies the trust and legal weight, Solana supplies the programmable settlement, and the precompile lets them verify each other with no trusted intermediary in between.

## 🔍 How it works: binding identity to an on-chain action

The trick is to make the identity proof valid for _exactly one_ Solana account and one action, so it can't be replayed. You do this by putting the Solana public key _inside_ the challenge the EUDI wallet signs.

```mermaid
sequenceDiagram
    participant App as Wallet app
    participant EUDI as EUDI wallet (WSCD)
    participant Wallet as Solana wallet
    participant Chain as Solana program
    App->>App: Build challenge (nonce + Solana pubkey)
    App->>EUDI: Request presentation (selective disclosure)
    EUDI-->>App: P-256 signature over challenge
    App->>Wallet: Assemble tx (precompile instr + program call)
    Wallet-->>App: Ed25519 signature over the whole tx
    App->>Chain: Submit transaction
    Chain->>Chain: Precompile verifies the P-256 signature
    Chain->>Chain: Check trusted issuer + key binding + fresh nonce
    Chain-->>App: Gated action executes (atomic)
```

The transaction carries **both halves at once**: a precompile instruction (the P-256 identity proof) and the actual program call, all wrapped in one Ed25519 signature. Either both succeed or neither does. The concrete challenge formula and transaction shape are in [[#The binding / challenge construction (concretely)]].

> [!note] On-chain vs off-chain
> You do **not** put the whole credential on-chain — full credential parsing, issuer-chain validation, and revocation are heavy and would leak personal data. They stay off-chain (in the wallet, or a verifier). What gets verified on-chain is a **compact proof**: a P-256 signature, or for privacy a [[Zero-Knowledge Proofs|zero-knowledge proof]]. The program just needs to know which issuer keys to trust.

## 🛠️ Concrete walkthrough: Human-authorization for agents

**The use case:** as autonomous agents start transacting on Solana, attach a verifiable proof that ==a specific, verified, accountable human sanctioned this== to an agent's high-stakes actions — giving a clean, on-chain distinction between **human-authorized** and **purely autonomous** transactions.

### The problem

An agent's Solana key can sign anything the agent decides to do. On-chain, there's no way to tell _"the agent acted on its own"_ from _"a real human approved this."_ That gap is where the hard questions live: **liability** (who's responsible for a bad trade?), **spending control** (which actions should need a human?), and **counterparty trust** (would you accept a high-value deal from a bot with nobody behind it?). Existing agent stacks answer this with API keys or multisig — neither proves a _specific, verified, real person_ was in the loop.

### The key idea: the sanction proof

> A **sanction proof** is a [[#SIMD-0075: the secp256r1 precompile|P-256]] signature from a human's EUDI wallet over a challenge that binds _this exact agent action_ — the agent's Solana key + the action + a fresh nonce. Verified on-chain, it proves a real, eIDAS-verified human authorized precisely that transaction, and nothing else.

This is the [[#🔍 How it works: binding identity to an on-chain action|generic binding flow]] above, instantiated with **two roles**: the human's ==EUDI key sanctions==, the agent's ==Solana key executes==. The human never custodies the agent; the agent never holds the human's identity key. They're linked only by the data they co-sign.

### The flow

```mermaid
sequenceDiagram
    participant Agent as Agent (Solana key)
    participant Human as Human's EUDI wallet
    participant Chain as Solana program
    Agent->>Agent: Prepare high-value action
    Agent->>Human: Request sanction (action + agent key + nonce)
    Human->>Human: Review and approve in EUDI wallet
    Human-->>Agent: P-256 sanction over the challenge
    Agent->>Chain: Submit tx (precompile + program call), agent-signed
    Chain->>Chain: Precompile verifies the human's P-256 sanction
    Chain->>Chain: Check trusted issuer + action binding + nonce + policy
    Chain-->>Agent: Action executes (atomic) — flagged human-authorized
```

**Setup:** the program holds a list of _trusted government issuers_, a per-agent _policy_ (e.g. "transfers over 1,000 USDC need a human sanction; a [[#QES as a layer on top|QES]] over 100,000"), and a nonce/freshness check. Low-value actions stay fully autonomous; only actions crossing a policy threshold demand a sanction.

1. **Agent proposes.** The agent assembles a high-value action and builds the challenge binding it to its own Solana key + a fresh nonce.
2. **Human sanctions.** Their EUDI wallet produces a P-256 proof over the challenge — selectively disclosing only what's needed (e.g. "a verified adult", or for org actions a _representation/mandate attestation_ that they may act for the company). For the top tier, a QES makes the sanction legally binding EU-wide.
3. **Chain verifies & executes.** The precompile verifies the sanction; the program checks the issuer is trusted, the binding matches _this_ action, the nonce is fresh, and the policy is satisfied. Pass ⇒ the action executes and is on-chain-distinguishable as human-authorized.

### Why it works (properties & benefits)

- **A clean human-vs-autonomous line, on-chain.** A counterparty, an auditor, or the program itself can tell which agent actions a real person stood behind. ==A government-grade human-in-the-loop primitive that no other wallet stack offers.==
- **Liability & accountability.** A sanctioned action ties back — through eIDAS due process, not public doxxing — to an accountable, identified person. Crucial for high-value or regulated agent activity.
- **Policy-gated autonomy.** Spending limits and risk thresholds become enforceable on-chain: routine actions autonomous, consequential ones human-gated, the riskiest QES-gated.
- **Privacy-preserving by default.** The sanction can prove "a verified human" or "an authorized company representative" without exposing identity on-chain (uniqueness/dedup is a separate, [[Nullifiers|nullifier]]-based property — **V2**).
- **Self-custodial throughout.** The agent keeps its operational key; the human keeps their EUDI key in the certified WSCD. No intermediary custodies either.

### Use cases

- **Agent treasury & DeFi** — autonomous trading/yield agents where transfers above a threshold require a human (or QES) sign-off.
- **Agent-to-agent commerce** — counterparties demand proof a real, accountable human backs a high-value deal before settling.
- **AI shopping / booking / payment agents** — a human authorizes the actual spend, bound to the exact purchase.
- **Delegated mandates** — an EUDI _representation attestation_ proves the human may act for an organization, scoping the agent's authority to that mandate.
- **Regulated agent transfers** — stack with [[#💡 Other ideas in this space|compliance-at-transfer]] so an agent moving a regulated asset carries _both_ an eligibility proof and a human sanction.

> [!note] Why this fits the Solana & EUDI ecosystem right now
> **Solana** is explicitly positioning for the agent economy (dedicated agent hackathons — e.g. the Feb 2026 Colosseum AI-agent hackathon with a $100K pool) and its speed and low fees suit agent transaction volume. Solana Mobile / Seeker can hold both halves on the human's device — the EUDI key in the WSCD, the approval UX in-app. **EUDI** supplies exactly what agents lack: a government root-of-trust for the human, _mandate/representation_ attestations for org-acting agents, and the eIDAS **QES** for legally-binding high-value sign-offs. Agent economy × government identity is a genuinely novel combination — and it's the recommended first showcase in the [[#🗺️ Build roadmap: concept → proof of concept|build roadmap]].

## 💡 Other ideas in this space

A broader menu of EUDI × Solana concepts, all built on the same binding primitive (so the [[#🧱 The shared core layer]] serves all of them):

- **Legally-binding on-chain agreements** — pair an on-chain action with a [[#Qualified Electronic Signature (QES)|QES]] over the same hash (on-chain enforceable _and_ court-admissible EU-wide).
- **Compliance-at-transfer** — a regulated stablecoin/RWA requires a selective-disclosure eligibility proof at transfer time, while assets stay self-custodied. Self-sovereign, privacy-preserving, [[MiCA]]-shaped.
- **Pseudonymous-but-accountable reputation** — verified-human-only marketplaces and anti-bot social, with accountability recoverable through due process.
- **Sybil-resistant governance & fair distribution** — one-person-one-vote/share for DAOs, quadratic funding, or airdrops, gated by a scope-specific [[Nullifiers|nullifier]] (a one-way per-context tag from your verified identity, so one person ⇒ one tag per scope ⇒ one vote). The privacy-preserving version needs ZK and is **V2** — the EUDI ZKP track (TS4 / Use Case C) isn't off-the-shelf yet; a non-private uniqueness tag is buildable today.
- **Credential-gated real-world ↔ on-chain hybrids** — present an mDL to legally rent a car, settle instantly on-chain, no intermediary.
- **Human-authorization for agents** — attach a "a verified accountable human sanctioned this" proof to autonomous-agent transactions. _(Detailed in the [[#🛠️ Concrete walkthrough: Human-authorization for agents|walkthrough above]] — the recommended first showcase.)_
- **Identity-anchored recovery/inheritance** _(speculative)_ — government identity or representation attestations as recovery factors (tension with EUDI device-binding).

---

# 🧱 The shared core layer

> [!important] Build the binding primitive first, not a product
> Every idea above reduces to **one substrate**. The differences between ideas are mostly _policy bolted on top_. So the highest-leverage thing to build — especially for a prototype/portfolio/grant project — is the reusable core, once.

### What the core layer must do

1. **Request an EUDI presentation** (selective disclosure or pseudonym) → the wallet produces a ==P-256 signature over a challenge==.
2. **Embed the Solana pubkey + a fresh nonce in that challenge** → the anti-replay / key-binding mechanism, identical across all ideas.
3. **Verify the P-256 signature on-chain** via the SIMD-0075 precompile, co-signed inside one atomic Ed25519 transaction.
4. **Check on-chain state**: a trusted-issuer key registry, nonce freshness, and (for uniqueness use cases) a nullifier registry.
5. **Gate an action** on all of the above passing atomically.

### What actually varies per idea (the narrow surface)

|Idea|What it adds on top of the core|
|---|---|
|Compliance-at-transfer|a boolean eligibility predicate + reusability|
|Credential-gated hybrids|an mDL/attestation type|
|Human-authorization for agents|an agent-key + "human sanctioned" distinction|
|Legally-binding agreements|a [[#QES as a layer on top\|QES]] + hash-commitment|
|Sybil governance / reputation|a nullifier + uniqueness registry (ZK = V2)|

Five of six are the **same machine with a different gate**. Only QES and ZK-nullifiers introduce genuinely new cryptographic surface — and both can be deferred.

> [!tip] Why build-first is right _here_ specifically
> For a venture, "build the substrate and hope demand shows up" is a trap. For a **solo dev building prototypes in public**, it's the correct call: being early to a real, EU-mandated technology is exactly what makes a showcase compelling, the core is the most reusable artifact, and it's the most natural thing to get a Solana ecosystem grant for. The timing risk that would sink a startup is, for a portfolio project, an _advantage_.

# 🔩 Implementation deep-dive

## The SIMD-0075 precompile in practice

**Status (2026):** the implementation shipped in **Agave v2.2.0** (~Feb 2025); mainnet feature-gate activation followed and is attested as **June 2025 by secondary sources** (Helius/Blueshift) — the exact activation slot isn't published in any primary feature-gate source, so treat the month as reliable-but-not-slot-verified. Documented in the `solana-secp256r1-program` Rust crate (docs.rs) and at `solana.com/docs/core/programs/precompiles`. Marked _Implemented_ in the SIMD metadata. Feature gate `srremy31J5Y25FrAApwVb9kZcfXbusYMMsvTK9aWv5q`.

**Capabilities:** verifies up to ==8 signatures per instruction==, accepts **SEC1 compressed 33-byte public keys**, requires ==low-S signatures== (rejects high-S to block malleability/replay), runs as native code outside the sBPF VM.

**Instruction-data layout** (from the crate; all seven offset fields are `u16` LE — _do not_ blindly reuse the secp256k1 parser: its struct is named `SecpSignatureOffsets` and uses `u8` only for its three _instruction-index_ fields, `u16` for the byte-offset/size fields):

```
byte 0:        num_signatures (u8)
byte 1:        padding (0x00)
bytes 2..16:   Secp256r1SignatureOffsets  (7 × u16 LE = 14 bytes)
bytes 16..:    appended data (helper packs: pubkey[16..49], sig[49..113], message[113..])
```

`Secp256r1SignatureOffsets { signature_offset, signature_instruction_index, public_key_offset, public_key_instruction_index, message_data_offset, message_data_size, message_instruction_index }`. An instruction-index of `0xFFFF` means "this instruction." The helper `new_secp256r1_instruction_with_signature(message, &signature, &pubkey)` builds it for a single signature.

> [!important] The introspection pattern (this is the key mechanic)
> Precompiles are **not CPI-callable** and return no value to your program — verification pass/fail is enforced at the _transaction_ level. So your gating program must **introspect** the precompile instruction via the Instructions sysvar (`Sysvar1nstructions1111111111111111111111111`) — `load_instruction_at_checked` in Anchor, `get_instruction_relative(1)` in Pinocchio — confirm `program_id == Secp256r1SigVerify…`, then parse its data to confirm the **message that was verified contains the bytes you expect** (the bound Solana pubkey + nonce). Precompile passed **AND** message content matches ⇒ authorized.

**Cost:** ==4,800 CU== per signature — this is the canonical Agave cost-model constant `SECP256R1_VERIFY_COST = COMPUTE_UNIT_TO_US_RATIO * 160` (30 × 160), confirmed verbatim in `agave/cost-model/src/block_cost_limits.rs`, **not** merely a third-party estimate (the SIMD spec itself states no CU number; for comparison `SECP256K1_VERIFY_COST` = 6,690 and Ed25519 = 2,400 via `ED25519_VERIFY_STRICT_COST` = 30 × 80 — there is no constant named `ED25519_VERIFY_COST`). The same check in pure sBPF would cost ≈42M CU, which is the whole reason the precompile exists. Each precompile signature is also charged the 5,000-lamport base fee.

**Gotchas to design around:**

- Low-S mandatory → the signer must normalise `s = min(s, n−s)`.
- A signed message is valid **forever** → replay protection comes from message _content_ (nonce/expiry/slot-hash), never from the signature.
- Read offsets **unaligned** (an April 2025 alignment bug assumed 2-byte alignment; fixed via `read_unaligned`).
- The **1,232-byte transaction packet limit** constrains what you can pack — feed the precompile only minimal bytes (see [[#❗ Blockers & open design decisions]]). _(An active proposal, SIMD-0296, would raise this to 4,096 bytes over QUIC — still the live limit as of 2026.)_

## The binding / challenge construction (concretely)

Make the proof valid for exactly one account and one action:

```
challenge = H( domain_separator || solana_pubkey || action_id || nonce || expiry )
```

`solana_pubkey` is the Ed25519 key that co-signs the transaction; `nonce` is fresh; `expiry` bounds validity. In the real EUDI flow the **whole `challenge` becomes the [[OpenID4VP]] `nonce`** — encode it as base64url-nopad of the 32-byte hash (43 chars, charset-legal) — which the wallet copies verbatim into the **SD-JWT VC Key Binding JWT** it signs (alongside `aud`/`client_id` + `sd_hash`). (For mdoc the nonce is instead buried in the `SessionTranscript` CBOR — harder to read back; this is one reason v1 uses SD-JWT VC.)

> [!warning] Freshness is the #1 binding trap
> A bare `solana_pubkey` (or its hash) as the nonce is **constant per agent and fully replayable**. OpenID4VP §5.2 _mandates_ a fresh cryptographically-random nonce per request, so you **must** fold a per-request `freshness_random` + `expiry` into the hashed commitment (as in the formula above). That single 32-byte hash then carries _both_ the Solana binding _and_ freshness. Store `{freshness_random, solana_pubkey, action, expiry}` server-side keyed by transaction, and one-time-consume it on the chain side.

**Transaction shape (atomic):**

```
tx = [
  secp256r1_precompile_ix(pubkey, signature, message = challenge_bytes),
  gating_ix(expected_nonce, issuer_ref, action_args)
]
```

The gating instruction: introspects ix #0, recomputes/extracts the expected `challenge` and asserts equality, asserts the embedded `solana_pubkey` == the tx's actual Ed25519 signer, checks nonce freshness, checks the issuer registry, performs the action. Whole tx fails if the precompile fails; the program fails if the message doesn't match ⇒ all-or-nothing.

> [!tip] Freshness patterns (corrected 2026)
> Current [[LazorKit]] V2 uses `Clock::get()` for a ~150-slot freshness window **plus a monotonic `u32` "odometer" counter** for replay — _not_ the SlotHashes sysvar (that described an earlier design). Three viable patterns: a **nonce PDA** (exactly-once, simplest to reason about), a **`Clock` 150-slot window** (cheap, no persistent write, but only _bounds_ the window), or a **monotonic counter** (strict exactly-once). ==v1 uses **nonce PDA + expiry**== — the cleanest way to make replay _and_ stale-nonce provably fail.

## Prior art & reference repos

- **[[LazorKit]]** (`lazor-kit/program-v2`) — mainnet passkey smart-wallet (program id `LazorjRFNavitUaBu5m3WaNPjU1maipvSW2rZfAFAKi`); PDA-per-**authority** (seeds `['authority', wallet, id_hash]`, roles Owner/Admin/Spender, plus separate Session PDAs — _not_ literally one PDA per passkey), `Clock::get()` 150-slot freshness **+ a monotonic `u32` odometer counter** for replay (not SlotHashes), explicit program-id + offset introspection checks; audited by Accretion (README self-reports "17/17 issues resolved" covering signature-binding + replay — the audit PDF is in the repo's `audits/`). ==Strongest reference for the gating + replay design.== (Track the **2.x** SDK line — npm latest `@lazorkit/wallet` 2.0.1, Dec 2025; the old "do not use in production" warning was tied to the obsolete v1.4.8.)
- **Blueshift "Secp256r1 on Solana" course** (Anchor + Pinocchio) and the **Pinocchio Secp256r1 Vault** challenge — full introspection patterns with an **authority check** (bind recipient into the message to stop front-running) and **expiry check** (timestamp in the message).
- **`GuidoDipietro/solana-ed25519-secp256k1-sig-verification`** — canonical Anchor introspection example; the technique transfers directly.
- **`@auth0/mdl`** (TypeScript, ISO 18013-5) — generate genuinely-shaped mdoc artifacts for a realistic mock. walt.id `waltid-identity` (Kotlin) is an alternative.
- _Contrast:_ **Para / Turnkey / Privy / Dynamic** use passkeys to unlock an MPC/HSM Ed25519 signer — _not_ on-chain P-256 verification. Only LazorKit does true on-chain secp256r1.

## Mocking the EUDI side (the swappable signer)

For the POC, simulate the wallet with a plain P-256 signer that emits a 64-byte low-S signature shaped like an mdoc `DeviceAuth` / SD-JWT-VC key-binding signature:

```rust
// Rust: RustCrypto p256, or the crate's own sign_message (OpenSSL, low-S enforced)
let signing_key = p256::ecdsa::SigningKey::random(&mut rng);
let sig = signing_key.sign(&challenge);      // normalise to low-S
let pubkey = signing_key.verifying_key().to_encoded_point(true); // 33-byte compressed
```

```ts
// TS/Node: WebCrypto returns raw r||s (64 bytes); normalise low-S yourself
const key = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign","verify"]);
const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key.privateKey, challenge);
```

==Design the signer behind one interface from day one== so the real wallet drops in later:

```
produceProof(challenge) -> { pubkey: bytes[33], signature: bytes[64], envelope }
```

`envelope` mimics an mdoc `DeviceResponse` or an SD-JWT + Key Binding JWT, so the mock _looks_ like a real EUDI presentation.

## The real EUDI stack (swap path) & maturity

Reference implementations live in the **`eu-digital-identity-wallet`** GitHub org (all explicitly **pre-production** — demo trust anchors):

- **Wallet core:** `eudi-lib-android-wallet-core` (exposes `useStrongBoxForKeys`), `eudi-lib-ios-wallet-kit` — support `mso_mdoc` and `sd_jwt`.
- **Protocols:** `eudi-lib-jvm-openid4vp-kt` (OpenID4VP), `eudi-lib-jvm-openid4vci-kt` (issuance), `eudi-lib-ios-iso18013-security` (mdoc DeviceAuth).
- **Services:** `eudi-srv-pid-issuer` (issuance) and `eudi-srv-web-verifier-endpoint-23220-4-kt` (verifier — its `POST /ui/presentations` accepts a **caller-supplied `nonce`** field, the confirmed injection point for the Solana binding; **self-host** it to control/bind the nonce server-side and because the public dev instance has no access protection and is explicitly a dev tool).
- **Live test issuer (usable now):** ==`https://issuer.eudiw.dev`== is up and serves **PID** and **EHIC** in _both_ SD-JWT VC (format id `dc+sd-jwt`) and mdoc, but **mDL is mdoc-only** (no SD-JWT variant) — so for the SD-JWT-VC-first v1 use **PID**, not mDL, or you're forced onto the mdoc/CBOR path you deferred. (Keys are inline in `/.well-known/openid-credential-issuer`, _not_ a root `/.well-known/jwks.json` — that path returns HTTP 400; the P-256 signing key is regenerated **per boot** by default, so run your own instance or pin the key for stability.)
- **Real test wallets to verify against (later):** France Identité (live playground; lets you register your own IACA), the German SPRIND sandbox (gated). _Note: the German **national** wallet repo (`gitlab.opencode.de/bmi/eudi-wallet`) is **documentation only** — the runnable German FUNKE prototypes are the four challenge winners: **Animo Easy-PID** (`animo/paradym-wallet`, built on Credo), **wwWallet** (Sunet/GUnet/Yubico), **HEIDI** (Ubique), and **Lissi**. (Google's `google/funke-eudi-wallet-prototype` exists but is archived/non-winning; Sphereon supplied the OpenID4VC libraries Animo builds on, not a standalone wallet.)_

**Curve confirmation:** the OpenID4VC High-Assurance Interop Profile _mandates_ P-256/ES256; mdoc DeviceAuth uses COSE alg −7 (ES256). So the holder/device-binding signature is **directly precompile-verifiable** once you extract the raw `(r,s)` and signed bytes.

**Maturity (2026):** mdoc + SD-JWT VC + OpenID4VP + selective disclosure = mature, in the reference stack. The **ZKP track** (ARF Topic G; TS4/TS13/TS14) and unlinkable "qualified anonymous" credentials are **in progress, not off-the-shelf** — the EC's own TS4 states verbatim that "no existing ZKP approach can be deemed fully suitable or mature enough for direct integration." Even baseline batch-issued credentials give only _verifier_-unlinkability; the Token Status List revocation index and issuer signature that get revealed break full multi-show unlinkability (ETSI TR 119 476). Hence privacy-preserving Sybil resistance = **V2**.

## QES as a layer on top

A [[#Qualified Electronic Signature (QES)|QES]] is realised via ETSI AdES formats (CAdES/XAdES/PAdES/JAdES); the underlying algorithm can be **RSA or ECDSA**.

- **Can it sign an arbitrary hash?** Yes — CAdES/JAdES can sign a pre-computed digest (the EC's DSS library supports detached `DigestDocument`). So a QES over the same agreement hash a Solana action commits to is feasible.
- **Is the QES signature precompile-verifiable?** _Only if_ the qualified cert is **ECDSA-P-256**. Many QES deployments are RSA → the precompile can't verify them. So: ECDSA-P-256 QES ⇒ verify on-chain; RSA QES ⇒ verify off-chain (DSS) and anchor the validated hash. This is exactly why QES sits _on top of_ the core, not inside it.

# ✅ v1 resolved decisions & design rationale

> [!abstract] Resolved in a design review (2026-06-20)
> Everything above is the open-ended exploration. This section records the **resolved decisions for the first build** plus the reasoning behind each — it _supersedes_ the open framing above wherever they differ. **Goal: a solo portfolio / build-in-public proof of concept** (depth + novelty + a working demo), not a startup and not a product. That goal is what tips most of the calls below.

## The decisions at a glance

| # | Decision | Choice | Why (one line) |
|---|---|---|---|
| 1 | **Goal** | Portfolio + credibility | Depth & novelty over completeness; the timing risk that would sink a startup is an _advantage_ for a portfolio piece |
| 2 | **Chain** | Chain-agnostic off-chain core → **Solana first** adapter | The on-chain verifier can't be written once; one deep chain out-credibilizes two shallow; Solana = LazorKit reference + agent narrative + accessible solo grants |
| 3 | **Fidelity** | Reconstruct the **real signed bytes** from Phase 1 | The real message shape is the #1 risk _and_ the credibility moat — hit it against reality early |
| 4 | **Credential format** | **SD-JWT VC first** (mdoc fast-follow) | KB-JWT signing input is plain ASCII with the nonce as a direct claim — **no on-chain CBOR** |
| 5 | **Privacy** | **Tier 1** — fresh, unlinkable, predicate-only | Strong privacy with no immature ZK; a perfect fit for the agent showcase |
| 6 | **Showcase** | **Human-authorization for agents** | Solo-buildable, genuine on-chain necessity, rides Solana's agent push; claim scoped to _"a verified accountable human"_ |
| 7 | **Trust root** | **Option A** | Chain enforces holder-sig + binding + freshness; government-rooting checked off-chain + bridged by a lightweight on-chain attestation |
| 8 | **Replay** | **nonce PDA + expiry**; `nonce = b64url(SHA-256(domain‖pubkey‖action‖freshness‖expiry))` | Exactly-once + freshness, both provably failing on replay/stale |
| 9 | **Build order** | **Tracer bullet through the core, real bytes early** | De-risks the #1 risk first; yields a visible build-in-public win early |
| 10 | **Holder** | **Real wallet _library_, headless, software P-256** + real issuer `issuer.eudiw.dev` | A real wallet at mock velocity; key control isn't needed — the binding rides in the verifier-supplied nonce |
| 11 | **Off-chain stack** | **TypeScript/Node (Credo + `oid4vc-ts`)** + `@solana/web3.js` | One language; Credo is the German FUNKE/EasyPID engine; aligns with Solana tooling |
| 12 | **Showcase shape** | **Scripted policy-agent + CLI + minimal web viz** | Keeps the novel crypto the star; no LLM scaffolding competing for time |

**Defaulted (easily reversible):** Anchor (v1; Pinocchio later for CU savings) · custom-PDA attestation (v1; [[Solana Attestation Service]] later) · Apache-2.0 monorepo.

## Why Solana first (and how "chain-agnostic" survives)

"Chain-agnostic, then wire up any chain" is **half-right and half-trap**, because it splits into two halves that behave very differently:

- **The EUDI side + binding logic is _genuinely_ chain-agnostic and free** — the presentation request, the `produceProof` interface, embedding the pubkey in the nonce, the **signed-bytes reconstruction**, `(r,s)` extraction, low-S normalization, the trusted-issuer list. None of it knows a blockchain exists. Factoring it behind a clean port costs nothing.
- **The on-chain verifier _cannot_ be written once** — a Solana program (Rust/Anchor, **sysvar introspection** because the precompile isn't CPI-callable, low-S free, 1232-byte limit) and an EVM contract (Solidity, a `staticcall` to `0x100`, low-S you add yourself, keccak/raw-digest quirks) are separate implementations. An "agnostic" layer here abstracts the easy 10% and leaves the irreducible 90% per-chain.

So the architecture is **ports & adapters**: a chain-agnostic off-chain core behind a single `ChainAdapter.bind(envelope) → txArtifact` port (it's "produce the artifact that makes the bound verification happen," _not_ `verify() → bool`, since verification is a callable pure function on neither chain). **Solana ships first**; the EVM adapter is a **later ~1-weekend port** because the hard, valuable artifact (message reconstruction) is shared verbatim — "the moat is the binding know-how, not the chain" becomes a true, cheap, advertisable claim.

> [!note] Leaky abstractions to design the envelope around (for the eventual EVM port)
> The canonical `ProofEnvelope` must carry **both** the raw message bytes **and** the SHA-256 digest (Solana's precompile hashes the raw message internally; EVM's wants the pre-computed digest), **both** pubkey encodings (33-byte compressed for Solana, 64-byte uncompressed for EVM), and an `expiry`. And — surprisingly — the chain's **address shape leaks back into how you stuff the pubkey into the OpenID4VP nonce**. Low-S is free on Solana but mandatory at the contract layer on EVM.

## The message-shape problem, and why SD-JWT VC makes it tractable

A wallet **never signs your bare 32-byte challenge** — it signs a rigid structure and your value rides in _one field_ of it. A signature is only valid over the **exact bytes signed**, so the on-chain verifier must check against the _whole_ structure, not your challenge alone. That reconstruction (the `SignedBytesReconstructor`) is the #1 integration risk.

**SD-JWT VC defuses it.** Its KB-JWT signing input is `base64url(header).base64url(payload)` — plain ASCII — and the verifier-supplied value is a **direct `nonce` JSON claim** the wallet copies verbatim. So the Solana program re-derives the expected `nonce` and compares it directly: **no on-chain CBOR**. The KB-JWT _in isolation_ (~320–400 bytes) fits the 1,232-byte limit easily — but 1,232 is the budget for the **whole transaction**, and a full SD-JWT VC _presentation_ (issuer JWT + disclosures + KB-JWT) plus tx overhead can exceed it, so feed the precompile **only the KB-JWT signed bytes**, never the whole presentation. (Two layering caveats: `aud == client_id` and "copy the `nonce` verbatim" are OpenID4VP/HAIP binding conventions layered on top of SD-JWT, not guarantees of the SD-JWT spec itself; and `sd_hash`'s input — the US-ASCII issuer-JWT + tilde-separated disclosures — is a _different_ byte string from the JWS signing input you verify on-chain.) (mdoc is the hard path: the nonce is hashed into a `SessionTranscript` CBOR you'd have to reconstruct byte-exactly — hence mdoc is a _fast-follow_, not v1.)

## The trust model: verification ≠ trust

The instinct "doesn't off-chain verification reintroduce a trusted middleman?" is the right question, and the answer is **no**, for a precise reason: **verifying the government's signature is a deterministic check anyone can reproduce against the government's _published_ key.** It isn't a judgment call you delegate. The trust anchor is the **eIDAS Trusted List** — the government's own signed, published list of legitimate issuers — which you already trust the moment "government identity" means anything.

So **Option A** splits the work honestly:

- **On-chain (the part only the chain can give you):** verify the holder's KB-JWT signature via the precompile, assert it binds the actual Solana signer + a fresh, unconsumed, unexpired nonce. This is what makes the sanction **atomic with the action and replay-proof**.
- **Off-chain (reproducible by anyone):** verify the issuer signature + revocation + expiry against `issuer.eudiw.dev` / the Trusted List. A lightweight **on-chain attestation** (your orchestrator writes it; custom PDA in v1, [[Solana Attestation Service]] later) bridges "holder key X is rooted in a trusted issuer" so the program can still _gate_ on government-rooting without parsing credentials on-chain.

> [!warning] The one irreducible off-chain bit: revocation
> "Is this credential still valid _right now_?" is live, mutable, external data — a chain can't fetch it unprompted. Every honest design is therefore a hybrid. This is also why **"verify both signatures on-chain" (Option B) is a false economy**: it looks more trustless but _still_ can't check revocation, at much higher on-chain cost.

## Privacy: why Tier 1 is enough (and why "unique" was the wrong word)

We are **not putting identity on-chain** — blockchains are pseudonymous and _permanent_, so leaking a name would retroactively de-anonymize an address forever (and violate GDPR's right-to-erasure). The off-chain/on-chain split means only a **compact proof** of a _fact_ goes on-chain.

For the agent showcase, **Tier 1** (fresh, unlinkable, predicate-only) gives strong privacy with no ZK: disclose only a predicate ("a verified adult"), bind per-transaction, don't reuse the key → an observer sees _"a government-verified human sanctioned tx X,"_ no name, no cross-tx link. The residual link-to-a-real-person via due process is a **feature** here (accountability), not a leak.

> [!important] Terminology: "a verified human" ≠ "a unique human"
> Tier 1 proves _**a** verified accountable human_, **not** a _unique_ one. Uniqueness/dedup ("one person = one vote") requires a stable per-context **nullifier**, which only ZK makes private — that's the **V2** Sybil-resistance track. Human-_authorization_ never needs uniqueness, so dropping the word costs nothing.

## Using a REAL wallet as the holder (no phone app needed)

The binding rides in the **verifier-supplied OpenID4VP `nonce`**, so you never need to control or extract the holder's key — any compliant wallet signs your nonce into its KB-JWT. That means a **cloned reference-wallet _library_, run headless with software P-256 keys**, is a _real_ wallet at mock velocity. The `produceProof()` ladder:

1. **Phase 0** — hand-rolled ES256 mock (prove the Solana precompile path).
2. **Phase 1 (tracer)** — real wallet _library_: `eudi-lib-jvm-sdjwt-kt`'s `KeyBindingTest` path, or **Credo (`credo-ts`) + `oid4vc-ts`** in TS (the engine behind Animo's German FUNKE wallet **EasyPID**), software P-256 via Askar.
3. **Phase 2** — + self-hosted verifier (`eudi-srv-web-verifier-endpoint-23220-4-kt`, whose `POST /ui/presentations` accepts your nonce) + real credential from `issuer.eudiw.dev`.
4. **Phase 3/4** — a real phone wallet (**France Identité** / **EasyPID**) presenting to your verifier.

> [!note] The German national wallet is docs-only
> `gitlab.opencode.de/bmi/eudi-wallet` is **architecture/blueprint documentation** ("no code… released at a later stage"). The runnable German FUNKE code lives in the challenge-winner repos — **Animo Easy-PID** (`animo/paradym-wallet`, Credo-based) is the cleanest, alongside **wwWallet**, **HEIDI**, and **Lissi**. (Sphereon = library provider, not a standalone wallet; Google's prototype is archived.)

## The concrete binding recipe

```
nonce_string = base64url_nopad( SHA-256(
    domain_separator ||   // e.g. "SOLANA-EUDI-BIND-v1"
    solana_pubkey_32 ||   // the agent's Ed25519 account pubkey (raw)
    action_tag ||         // identifies the on-chain action
    freshness_random ||   // per-request CSPRNG value  ← supplies OpenID4VP freshness
    expiry                // unix-time bound
) )                       // = 43 chars, charset-legal for the OID4VP nonce
```

Store `{freshness_random, solana_pubkey, action, expiry}` server-side keyed by transaction; pass `nonce_string` as the verifier's OpenID4VP `nonce`. The wallet signs a KB-JWT `{ nonce: nonce_string, aud: <your client_id>, iat, sd_hash }`. **The system gates iff all hold — six enforced on-chain, plus `sd_hash` (➎) off-chain at the verifier (see Blocker #8 / ADR-0006):**

1. precompile verifies the KB-JWT P-256 signature (ES256 — _not_ Ed25519);
2. recompute the commitment from the _claimed_ Solana pubkey + stored `freshness_random` + action + expiry, and assert it equals the signed `nonce`;
3. the bound `solana_pubkey` == the transaction's actual Ed25519 signer;
4. `aud` == your verifier `client_id` (stops cross-verifier replay);
5. **(off-chain — the verifier)** `sd_hash` matches the disclosures shown (stops claim-swapping under a valid signature) — this is credential-content validation, which Option A keeps off-chain; the gate does binding verification and never reads a disclosure (Blocker #8 / ADR-0006);
6. nonce PDA unconsumed + `iat ≤ now < expiry`;
7. the holder key is attested as rooted in a trusted issuer (Option A).

---

# 🗺️ Build roadmap: concept → proof of concept

```mermaid
flowchart TB
    P0["Phase 0 · Hello world<br/>hand-rolled ES256 verified on a local validator"]
    P1["Phase 1 · Tracer bullet<br/>REAL KB-JWT (cloned wallet lib) bound to a Solana action"]
    P2["Phase 2 · Harden the core<br/>replay / wrong-signer / stale / unknown-issuer all fail + real wire flow"]
    P3["Phase 3 · Showcase<br/>scripted agent + CLI + minimal web viz"]
    P4["Phase 4 · Real phone wallet + funding<br/>France Identité / EasyPID"]
    P0 --> P1 --> P2 --> P3 --> P4
```

> [!note] This roadmap reflects the [[#✅ v1 resolved decisions & design rationale|resolved v1 decisions]] — tracer-bullet first, real bytes early, SD-JWT VC, TypeScript/Credo off-chain.

**Phase 0 — Hello world (a weekend).** Rust + Anchor + `solana-test-validator` + a TS client. Hand-roll an ES256/P-256 keypair, sign a fixed message, build the precompile instruction, submit, confirm it passes and that a tampered/high-S sig fails. _Build-in-public:_ "Solana verifying the same curve your phone's secure enclave uses."

**Phase 1 — Tracer bullet: real bytes early (1–2 weekends — the heart).** The thinnest end-to-end slice through the _real_ core: clone a real wallet **library** (`eudi-lib-jvm-sdjwt-kt`'s `KeyBindingTest` path, or **Credo** in TS) to emit a genuine **SD-JWT VC KB-JWT** over a `nonce` carrying the freshness-folded Solana commitment; build the gating program that introspects the precompile, re-derives the commitment, and binds the actual Ed25519 signer; verify end-to-end on a local validator. Shallow at first (one hardcoded issuer key, no policy nuance). _This kills the #1 risk against reality._ _Build-in-public:_ "a real EU-shaped credential just gated a Solana transaction."

**Phase 2 — Harden the core + real wire flow (1–2 weekends — THE reusable artifact).** Make replay, wrong-signer, stale-nonce, expired, wrong-audience, and unknown-issuer all **provably fail**. Add **nonce PDA + expiry**, the **trusted-issuer registry**, and the **off-chain-verified issuer attestation** (custom PDA; SAS later). Wire the full real flow: Credo holder ↔ self-hosted `eudi-srv-web-verifier-endpoint-23220-4-kt` ↔ a real credential from `issuer.eudiw.dev`. ==This is THE reusable artifact== — public repo, Apache-2.0, README with the diagrams from this note.

**Phase 3 — Showcase: human-authorization for agents (1–2 weekends — the centerpiece).** A scripted policy-agent that, before a high-value Solana action over its threshold, requires a "a verified accountable human sanctioned this" P-256 proof bound to that exact transaction — a clean on-chain human-authorized vs autonomous distinction (detailed at [[#🛠️ Concrete walkthrough: Human-authorization for agents]]). Demo = a CLI run showing the gated tx pass/fail + a minimal web viz of "autonomous vs human-authorized." _Chosen because:_ Solana is actively pushing the agent narrative, it's solo-buildable with no regulated counterparty, and on-chain necessity is genuine.

**Phase 4 — Real phone wallet + funding (ongoing).** Swap the headless holder for a real phone wallet — **France Identité** or **Animo EasyPID** — presenting to your self-hosted verifier. "I connected a real government identity wallet to Solana" is the milestone post; pursue Superteam / Colosseum from here. _Stretch:_ the **EVM adapter** (~1 weekend — import OpenZeppelin `P256.sol`/Daimo, swap sysvar-introspection for a `staticcall` to `0x100`, re-add low-S) to demonstrate "the moat is the binding, not the chain."

> [!tip] Success benchmark for the core (end of Phase 2)
> A transaction that passes **iff** (KB-JWT P-256 sig valid AND its `nonce` re-derives to the bound Solana signer + action AND nonce fresh/unconsumed AND not expired AND `aud` == your verifier AND `sd_hash` matches *(off-chain, at the verifier — Blocker #8 / ADR-0006)* AND issuer attested-trusted), and provably **fails** on replay, wrong-signer, stale-nonce, expired, wrong-audience, and unknown-issuer. Hitting this de-risks ~80% of every idea in this note.

# 🎓 Grants, hackathons & building in public

- **Superteam / Superteam Earn** — Solana's builder network; explicitly serves developers building useful tools (not just founders) whose projects are grant candidates. ==The realistic, accessible funding path for a solo dev.==
- **Colosseum hackathons** (recurring, online) — a deadline + judges + visibility + accelerator pipeline. The AI-agent-themed events make Phase 3 a natural submission. _Check for the current/next cohort._
- **Superteam Europe** — the EU + Solana overlap, a natural community for an EUDI-flavoured project.
- **The EU angle is _narrative_, not a solo grant.** EU funding is largely consortium/institutional (Large Scale Pilots). Use "built on the EU's mandated identity tech" for visibility and positioning, not as a funding target.

# ⚠️ Common pitfalls

> [!warning] Don't route EUDI keys through the Solana wallet
> The EUDI identity key must live in the certified WSCD (Keystore/StrongBox). The Solana wallet only ever holds the Ed25519 key. They're linked by _data they co-sign_, not by shared custody.

> [!warning] Don't try to verify the whole credential on-chain
> Full mdoc/SD-JWT parsing on-chain is heavy and leaks data. Verify a compact P-256 signature or a ZK proof instead — and feed the precompile only minimal bytes (tx size limit).

> [!warning] "Secure element" ≠ "certified"
> A device can be very secure and still not be _certified_ for eIDAS LoA High. EUDI is fundamentally a certification regime.

> [!danger] The #1 integration risk: message shape
> The real wallet signs a **CBOR (mdoc) or JOSE (SD-JWT) structure**, _not_ your bare 32-byte challenge — and the precompile must verify the signature over the **exact bytes the wallet signed**. ==Choosing **SD-JWT VC** largely defuses this==: the KB-JWT signing input is `base64url(header).base64url(payload)` (plain ASCII) and your value rides as a **direct `nonce` JSON claim** the wallet copies verbatim — so the Solana program re-derives and compares it directly, with **no on-chain CBOR**. (mdoc is the hard path: the nonce is hashed into a `SessionTranscript` CBOR you'd have to reconstruct byte-exactly.) Design the `produceProof` interface to keep the signer swappable from Phase 1 regardless — and prefer a **cloned reference-wallet _library_** (real KB-JWT bytes) over a hand-rolled mock from the tracer bullet onward.

# 🧩 Quick reference

> [!tip] Key takeaways
> 
> - EUDI = ==identity + legal trust==; Solana = ==value + settlement==. Complementary, not competing.
> - The bridge is **P-256 + on-chain verification** (SIMD-0075 on Solana, [[RIP-7212]] on EVM L2s). ==The EUDI half is chain-agnostic.==
> - Bind identity to an action by putting the **Solana pubkey inside the signed challenge**; verify it on-chain via the **introspection pattern**.
> - ==Build the shared core layer first== — it serves all six ideas; only QES and ZK-nullifiers are genuinely extra.
> - Verify _compact proofs_ on-chain; keep credential parsing and privacy logic off-chain (ZK = V2).

|Layer|EUDI Wallet|Solana|
|---|---|---|
|Role|Identity & legal trust|Value & settlement|
|Trust model|Government-rooted, top-down|Decentralized, permissionless|
|Proves|Who you are / attributes|Ownership & on-chain state|
|Signature curve|ECDSA **P-256**|**Ed25519**|
|Key lives in|Certified WSCD (Keystore/StrongBox)|Solana wallet|
|Main gap|No value or programmability|No native legal identity|

**Dev stack at a glance (v1):** Rust + **Anchor** 0.30+ (Pinocchio later for CU savings) · `solana-secp256r1-program` crate · `solana-test-validator` · **TypeScript/Node** off-chain side with **Credo (`credo-ts`) + `oid4vc-ts`** as the headless holder (software P-256) and `@solana/web3.js` as the client · real credentials from `issuer.eudiw.dev` · self-hosted `eudi-srv-web-verifier-endpoint-23220-4-kt`. (`@auth0/mdl` only if/when you add the mdoc format.)

# ❗ Blockers & open design decisions

1. **Issuer signature vs holder signature.** The precompile verifies _one_ `(r,s)` over _one_ message. mdoc has two signatures (issuer over the MSO; device over the SessionTranscript). The precompile most naturally verifies the **holder/device-binding** signature. **Recommended:** verify the holder signature on-chain + bind to the Solana key; verify the issuer signature/credential validity **off-chain** (or via a separate attestation, e.g. [[Solana Attestation Service]]), and put the trusted key in the on-chain registry. ✅ **Resolved (v1): Option A** — exactly this; see [[#✅ v1 resolved decisions & design rationale]].
2. **Message shape (the #1 risk)** — see the danger callout above.
3. **Transaction size.** Real mdoc `DeviceResponse`s are multi-KB and won't fit in 1,232 bytes → pass only minimal bytes to the precompile.
4. **Certification boundary.** The Solana key, program, and binding logic sit **outside** the certified WSCD boundary. That's fine for the proof's validity, but the Solana-side binding is only as strong as the orchestrator's correctness — the certified guarantee ends at the wallet's signature.
5. **Revocation & key rotation.** On-chain registries need a feed/oracle to learn about off-chain revocation; proofs need a freshness/expiry window.
6. **Privacy.** A non-private uniqueness tag leaks a stable per-context identifier — fine for a POC and for accountable-not-anonymous cases, but _not_ the privacy of the ZK version (V2).
7. ✅ **Resolved: CU cost.** 4,800 CU is the agave cost-model constant `SECP256R1_VERIFY_COST = COMPUTE_UNIT_TO_US_RATIO * 160` (30 × 160), confirmed verbatim in `cost-model/src/block_cost_limits.rs` — not a third-party estimate.
8. ✅ **Resolved (2026-06-22): `sd_hash` is verified off-chain, not by the gate.** Condition 5 seals disclosure *content*, which Option A already keeps off-chain (alongside issuer signature + revocation) and bridges via the issuer attestation. The gate does **binding verification** and never reads a disclosure, so an on-chain `sd_hash` recompute would seal data the gate discards — and the preimage (`issuer-JWT ~ disclosure… ~`, **3770 bytes** in the captured PID fixture) cannot fit a 1232-byte tx regardless. So the on-chain gate enforces six conditions (1–4, 6, 7); the verifier checks `sd_hash` as standard SD-JWT presentation validation. No use case here gates on a disclosed attribute on-chain (all bridge via the attestation), and the privacy-preserving way to do so is the V2 ZK track, which replaces `sd_hash` with a predicate proof. This resolves an internal inconsistency between this note's "feed the precompile only the KB-JWT bytes" architecture and its earlier condition-5 framing. _(Applied to this snapshot ahead of the canonical vault sync.)_

## 🔗 Related topics

- [[2026-06-16 - European Digital Identity Wallet Ideas]] — the parent idea exploration this concept feeds into
- [[eIDAS Regulation]] — the legal framework behind the EUDI Wallet
- [[Zero-Knowledge Proofs]] — what makes the privacy-preserving variant work
- [[Nullifiers]] — the Sybil-resistance primitive in depth
- [[WebAuthn and Passkeys]] — same P-256 curve; SIMD-0075's original motivation
- [[Solana Programs]] — where on-chain verification logic lives
- [[OpenID4VP]] — the protocol a verifier uses to request a presentation
- [[LazorKit]] — the reference passkey/secp256r1 wallet to crib the binding design from
- [[RIP-7212]] / [[EIP-7951]] — the EVM equivalents of SIMD-0075
- [[Solana Attestation Service]] — a place to put off-chain-verified issuer attestations
- [[ISO 18013-5 mdoc]] / [[SD-JWT VC]] — the EUDI attestation formats
- [[Android Keystore]] / [[StrongBox]] — the on-device WSCD
- [[Quadratic Voting]] — a mechanism that _requires_ Sybil resistance

## 📚 Further reading

**Specs & primary sources**

- EUDI Architecture and Reference Framework — [https://eudi.dev/latest/architecture-and-reference-framework-main/](https://eudi.dev/latest/architecture-and-reference-framework-main/)
- SIMD-0075 (secp256r1 precompile) — [https://github.com/solana-foundation/solana-improvement-documents/blob/main/proposals/0075-precompile-for-secp256r1-sigverify.md](https://github.com/solana-foundation/solana-improvement-documents/blob/main/proposals/0075-precompile-for-secp256r1-sigverify.md)
- RIP-7212 — [https://github.com/ethereum/RIPs/blob/master/RIPS/rip-7212.md](https://github.com/ethereum/RIPs/blob/master/RIPS/rip-7212.md) · EIP-7951 (mainnet) — [https://eips.ethereum.org/EIPS/eip-7951](https://eips.ethereum.org/EIPS/eip-7951)
- Solana precompiles docs — [https://solana.com/docs/core/programs/precompiles](https://solana.com/docs/core/programs/precompiles)
- Agave cost-model constants (4,800 / 6,690 / 2,400 CU) — [https://github.com/anza-xyz/agave/blob/master/cost-model/src/block_cost_limits.rs](https://github.com/anza-xyz/agave/blob/master/cost-model/src/block_cost_limits.rs)
- Anza precompile alignment-bug RCA (Apr 2025) — [https://www.anza.xyz/blog/precompile-alignment-bug-root-cause-analysis](https://www.anza.xyz/blog/precompile-alignment-bug-root-cause-analysis)
- SIMD-0296 (larger transactions; status: Review) — [https://github.com/solana-foundation/solana-improvement-documents/blob/main/proposals/0296-larger-transactions.md](https://github.com/solana-foundation/solana-improvement-documents/blob/main/proposals/0296-larger-transactions.md)
- EIP-7951 in Fusaka (mainnet 3 Dec 2025, slot 13,164,544) — [https://blog.ethereum.org/2025/11/06/fusaka-mainnet-announcement](https://blog.ethereum.org/2025/11/06/fusaka-mainnet-announcement)
- OpenID4VP 1.0 (§5.2 fresh-nonce mandate) — [https://openid.net/specs/openid-4-verifiable-presentations-1_0.html](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html)
- OpenID4VC HAIP 1.0 final (§7 mandates P-256/ES256) — [https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0-final.html](https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0-final.html)
- SD-JWT VC (draft-ietf-oauth-sd-jwt-22; KB-JWT + `sd_hash`) — [https://www.ietf.org/archive/id/draft-ietf-oauth-selective-disclosure-jwt-22.html](https://www.ietf.org/archive/id/draft-ietf-oauth-selective-disclosure-jwt-22.html)
- EUDI TS4 (ZKP maturity statement) — [https://github.com/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications/blob/main/docs/technical-specifications/ts4-zkp.md](https://github.com/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications/blob/main/docs/technical-specifications/ts4-zkp.md)
- eIDAS Reg (EU) 2024/1183 (Art. 5a / 5f / 25(2)) — [https://eur-lex.europa.eu/eli/reg/2024/1183/oj](https://eur-lex.europa.eu/eli/reg/2024/1183/oj)

**Build references**

- `solana-secp256r1-program` crate — docs.rs
- LazorKit — `lazor-kit/program-v2` · Blueshift "Secp256r1 on Solana" course
- `GuidoDipietro/solana-ed25519-secp256k1-sig-verification` (introspection example)
- `@auth0/mdl` (TypeScript mdoc) · `eu-digital-identity-wallet` GitHub org (reference wallet/issuer/verifier)
- Solana Mobile docs — [https://docs.solanamobile.com/](https://docs.solanamobile.com/) · Seed Vault SDK — [https://github.com/solana-mobile/seed-vault-sdk](https://github.com/solana-mobile/seed-vault-sdk)

**Ecosystem / funding**

- Superteam — [https://superteam.fun/](https://superteam.fun/) · Colosseum — [https://colosseum.com/](https://colosseum.com/)

## ❓ Open questions

- **[V2]** How exactly should the nullifier be derived from the PID, and does it require the issuer's cooperation? _(Deferred — v1 is Tier 1, no nullifier.)_
- **[V2]** Which ZK proof system is most cost-effective to verify on Solana (`alt_bn128` / Groth16 vs alternatives)?
- **[out of scope for the POC]** What's the certification path for a Solana-integrated EUDI wallet — does the Solana side fall inside or outside the certified boundary?
- ✅ **Resolved:** Can the precompile verify the _issuer's_ signature directly, or only the holder's? — Yes (it's also P-256), but **v1 verifies only the holder signature on-chain** (Option A); the issuer signature is checked off-chain and bridged by an attestation.
- **[V2]** How do revocation and key rotation interact with an already-registered on-chain nullifier?
- ✅ **Resolved:** Solana vs Ethereum L2 — **Solana first**, behind a chain-agnostic off-chain core; EVM is a later ~1-weekend adapter. The switch trigger would be a use case anchored in regulated EVM-native assets.
- ✅ **Largely resolved:** Can the message-shape problem be solved cheaply? — **Yes, by choosing SD-JWT VC** (nonce is a direct KB-JWT claim, no on-chain CBOR). A thin on-chain CBOR/COSE reader is only needed for the mdoc fast-follow.