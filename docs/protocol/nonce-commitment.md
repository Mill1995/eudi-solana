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

On-chain the gate accepts **iff all** hold (the Phase-2 benchmark):

1. the precompile verified the KB-JWT P-256 signature (ES256, not Ed25519);
2. the commitment re-derived from the *claimed* `solana_pubkey` + stored `freshness_random` +
   `action` + `expiry` equals the signed `nonce`;
3. the bound `solana_pubkey` equals the tx's actual Ed25519 signer;
4. `aud` equals the verifier `client_id` (stops cross-verifier replay);
5. `sd_hash` matches the disclosures shown (stops claim-swapping under a valid signature);
6. the nonce PDA is unconsumed and `iat ≤ now < expiry`;
7. the holder key is attested as rooted in a trusted issuer (Option A).

> **Freshness trap:** a bare `solana_pubkey` (or its hash) as the nonce is constant per agent and
> fully replayable. OpenID4VP §5.2 mandates a fresh random nonce per request — hence
> `freshness_random` + `expiry` are folded into the hashed commitment, and the nonce PDA is
> one-time-consumed on-chain.
