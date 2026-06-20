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

## The swappable seam

Every `ProofSigner` (mock ES256 → Credo → phone wallet) and every `ChainAdapter` (Solana → EVM)
is held to a SHARED contract suite (`@eudi/signer-contract`, `@eudi/adapter-contract`). Swapping an
implementation is a configuration change, not a test rewrite — the contract suites depend only on
`@eudi/proof-core` types and inject implementations as factories.
