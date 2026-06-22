# Binding commitment (the OpenID4VP nonce)

The commitment makes an identity proof valid for **exactly one** Solana account + action and
**fresh**, so it cannot be replayed. It is folded into the OpenID4VP `nonce` the wallet copies
verbatim into its SD-JWT VC Key-Binding JWT.

## Construction

```
nonce_string = base64url_nopad( SHA-256(
    domain_separator ||   // ASCII "SOLANA-EUDI-BIND-v1"
    solana_pubkey_32  ||  // the agent's Ed25519 account pubkey, raw 32 bytes
    action_tag        ||  // identifies the on-chain action
    freshness_random  ||  // per-request CSPRNG value (supplies OpenID4VP freshness)
    expiry                // unix-seconds bound, fixed-width big-endian
) )                       // = 43 chars, charset-legal for the OID4VP nonce
```

- `||` is byte concatenation. Field widths are fixed (see the Rust/TS implementations) so the
  pre-image is unambiguous — this is enforced by shared known-answer vectors (task **P0-T05**).
- The 32-byte SHA-256 digest encodes to exactly **43** base64url-nopad characters, all in the
  OpenID4VP-legal charset.

## Storage & verification

The verifier stores `{freshness_random, solana_pubkey, action, expiry}` server-side keyed by
transaction, and passes `nonce_string` as the OpenID4VP `nonce`. The wallet signs a KB-JWT
`{ nonce: nonce_string, aud, iat, sd_hash }` (ES256 / P-256).

The system accepts **iff all 7** hold (the Phase-2 benchmark). The on-chain gate enforces six of
them (1–4, 6, 7); condition 5 (`sd_hash`) is verified **off-chain by the verifier** — the gate does
binding verification and never reads a disclosure (see
[`../plan/adr/0006-sd-hash-verified-off-chain.md`](../plan/adr/0006-sd-hash-verified-off-chain.md)):

1. the precompile verified the KB-JWT P-256 signature (ES256, not Ed25519);
2. the commitment re-derived from the *claimed* `solana_pubkey` + stored `freshness_random` +
   `action` + `expiry` equals the signed `nonce`;
3. the bound `solana_pubkey` equals the tx's actual Ed25519 signer;
4. `aud` equals the verifier `client_id` (stops cross-verifier replay);
5. **(off-chain, verifier)** `sd_hash` matches the disclosures shown (stops claim-swapping under a
   valid signature) — standard SD-JWT presentation validation, not an on-chain gate condition;
6. the nonce PDA is unconsumed and `iat ≤ now < expiry`;
7. the holder key is attested as rooted in a trusted issuer (Option A).

> **Freshness trap:** a bare `solana_pubkey` (or its hash) as the nonce is constant per agent and
> fully replayable. OpenID4VP §5.2 mandates a fresh random nonce per request — hence
> `freshness_random` + `expiry` are folded into the hashed commitment, and the nonce PDA is
> one-time-consumed on-chain.

## Nonce PDA (one-time consumption)

Condition 6's anti-replay account is a program-derived address whose seed is the **32-byte
commitment digest** — the SHA-256 above, *before* base64url encoding — namespaced by a static
prefix:

```
nonce_pda, bump = find_program_address(
    [ "nonce",            // ASCII namespace prefix (NONCE_SEED_PREFIX)
      commitment_digest ],// the 32-byte SHA-256 (what nonce_string base64url-encodes)
    eudi_gate_program_id )
```

- The 43-char `nonce_string` is >32 bytes, so it cannot be a PDA seed; the raw digest is exactly
  32 and is what the gate already re-derives on-chain (condition 2), so the address needs no extra
  base64 work in the program.
- `bump` is the canonical (highest off-curve) bump from `find_program_address`, matching Anchor's
  `#[account(seeds = ["nonce", commitment_digest], bump)]` default.
- The address is a deterministic function of the commitment, so the off-chain caller (which passes
  the PDA as an account) and the on-chain `seeds` constraint derive the identical address. A replay
  re-derives the same PDA; creating it a second time fails — that is the one-time consumption.

Canonical derivation: `eudi_gate::nonce::derive_nonce_pda`. Creation + atomic consumption (P2-T02):
`eudi_gate::nonce::consume_nonce`, called by `verify_bound_presentation` after the precompile +
commitment + signer checks — it requires the PDA still System-owned (else `NonceConsumed`), then
creates the marker account signed by the PDA. TS-side parity: the e2e derives the same address via
`PublicKey.findProgramAddressSync([Buffer.from("nonce"), commitmentDigest], programId)`.
