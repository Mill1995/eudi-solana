# ProofEnvelope (the chain-agnostic carrier)

`ProofEnvelope` is the single output of any `ProofSigner` and the single input of any
`ChainAdapter`. It deliberately carries the union of what the different chains need, so the SAME
envelope binds on Solana today and on an EVM L2 later without re-signing. See
`packages/proof-core/src/domain/proof-envelope.ts`.

| field | type | why |
|-------|------|-----|
| `rawMessage` | `Uint8Array` | the exact bytes signed — the KB-JWT signing input `base64url(header).base64url(payload)`. Solana's secp256r1 precompile hashes the raw message internally. |
| `digest` | `Uint8Array` | `SHA-256(rawMessage)`. EVM's P-256 precompile (RIP-7212 / EIP-7951) wants the pre-computed digest. |
| `pubkeyCompressed` | `Uint8Array(33)` | SEC1 compressed point — the Solana precompile input. |
| `pubkeyUncompressed` | `Uint8Array(64)` | uncompressed point without `0x04` prefix — the EVM input. |
| `signature` | `Uint8Array(64)` | raw `r \|\| s`, low-S normalized. |
| `expiry` | `number` | unix seconds after which the proof must be rejected. |

## Leaky abstractions to design around (for the eventual EVM port)

- Solana's precompile hashes the raw message internally; EVM wants the pre-computed digest →
  carry **both** `rawMessage` and `digest`.
- Solana wants the **33-byte compressed** pubkey; EVM wants the **64-byte uncompressed** →
  carry **both**.
- **Low-S** is free on Solana (the precompile rejects high-S); on EVM (RIP-7212/EIP-7951) it is
  **not** enforced — the contract must re-check it. The envelope is always low-S so either chain is safe.
- The chain's address shape leaks back into how the pubkey is stuffed into the OpenID4VP nonce;
  the commitment uses the raw 32-byte Ed25519 key for Solana.

## Two fields the signer contract treats specially

- **`rawMessage` is opaque, not `utf8(challenge)`.** The Phase-0 mock signs the challenge string
  directly, so for it `rawMessage == utf8(challenge)`. A real wallet signs the KB-JWT input
  `base64url(header).base64url(payload)`, where the challenge is only the `nonce` *claim* inside the
  payload. So `@eudi/signer-contract` proves binding via an injected per-signer predicate
  (`bindsChallenge`), never by assuming `rawMessage == utf8(challenge)`.
- **`expiry` is advisory at the signer layer.** The authoritative expiry is the one folded into the
  commitment (`SHA-256(… ‖ expiry_u64_be)`) and re-derived + enforced **on-chain** (the gate's
  freshness check). A signer can only report a sane future bound — it cannot recover the committed
  expiry from the opaque challenge — so the contract sanity-checks `expiry` is in the future and
  leaves consistency to the chain.

## The swappable seam

Every `ProofSigner` (mock ES256 → Credo → phone wallet) is held to a SHARED contract suite
(`@eudi/signer-contract`), so swapping a holder is a configuration change, not a test rewrite — the
suite depends only on `@eudi/proof-core` types and injects implementations as factories. The parallel
`@eudi/adapter-contract` for every `ChainAdapter` (Solana → EVM) is currently a scaffold; it gains its
`describeAdapter` suite when the second adapter (EVM) lands in Phase 4 — the point at which a shared
adapter contract first earns its abstraction. Until then `SolanaAdapter` is pinned by its
byte-for-byte known-answer test (`packages/adapter-solana/test/secp256r1.spec.ts`).
