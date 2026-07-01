# Verifier flow (the self-hosted OpenID4VP relying party)

Phase 2 wires the real protocol flow: a self-hosted EUDI verifier drives an OpenID4VP presentation
whose `nonce` is the Solana binding commitment, the Credo holder presents a real PID SD-JWT VC, and
the verifier validates it — including `sd_hash`, the off-chain half of the gate's seven conditions
([ADR-0006](../plan/adr/0006-sd-hash-verified-off-chain.md)).

- **Verifier:** `eudi-srv-web-verifier-endpoint-23220-4-kt`, pinned by digest in
  [`../../docker-compose.yml`](../../docker-compose.yml) (tag `v0.6.5`). OpenID4VP 1.0 / DCQL.
- **Client:** [`@eudi/verifier-client`](../../packages/verifier-client/src/index.ts) — a crypto-free
  typed wrapper over the verifier REST API. The contract is verified against the v0.6.5 source
  (`InitTransaction.kt` / `WalletApi.kt` / `GetWalletResponse.kt`).
- **Holder:** [`@eudi/signer-credo`](../../packages/signer-credo/src/present.ts) `presentOverChallenge`.
- **e2e:** [`phase2-verifier-flow.e2e.spec.ts`](../../e2e/test/phase2-verifier-flow.e2e.spec.ts)
  (P2-T08 + P2-T05).

## The three relying-party stages

```
1. INITIATE   POST /ui/presentations
   body  { dcql_query, nonce: <commitment>, response_mode: "direct_post", jar_mode: "by_value" }
   200   { transaction_id, client_id, request: <signed request object JWT> }
                                         │            │
   client_id == the KB-JWT `aud` ────────┘            └── carries response_uri + nonce (+ state)

2. SUBMIT     POST <response_uri>            (== /wallet/direct_post/{requestId})
   form  state=<state?>&vp_token={"<query_id>":["<issuer-jwt>~<disclosure>…~<kb-jwt>"]}
   2xx   accepted — the verifier has validated issuer sig, KB-JWT sig, nonce, aud AND sd_hash

3. POLL       GET /ui/presentations/{transaction_id}
   400/404  not submitted yet (InvalidState) / not yet known (NotFound) — retry with backoff
   200   { vp_token: { "<query_id>": ["<presentation>"] } }   — the verified result, verbatim
         (or { error: … } if the wallet posted an OAuth error — surfaced as a VerifierError)
```

The `nonce` is the 43-char base64url-nopad binding commitment
(`@eudi/proof-core` `deriveCommitment`, see [`nonce-commitment.md`](nonce-commitment.md)); the
verifier echoes it into the request object and the holder copies it verbatim into the KB-JWT
`nonce`, so the on-chain gate re-derives and binds it (condition 2). The DCQL query selects the PID
by `vct` and lists the claims to disclose; the holder discloses those. (v0.6.5 validates the
credential's issuer signature, KB-JWT signature, `nonce`, `aud` and `sd_hash`, and that a
presentation is supplied for each query id — it does **not** enforce the per-claim `claims` array,
which is a request hint, not an acceptance gate.)

`sd_hash` (condition 5) is the verifier's: a 200 at stage 2/3 means it recomputed `sd_hash` over the
disclosures shown and accepted them. The on-chain gate never recomputes it (ADR-0006). The e2e
additionally recomputes `sd_hash` itself (`recomputeSdHash`) to prove the property independently.

## `client_id` == `aud` == the gate's configured `expected_aud`

The on-chain gate (condition 4) accepts only a KB-JWT whose `aud` equals the verifier `client_id`
stored in its singleton `GateConfig` PDA (`programs/eudi-gate/src/config.rs`), seeded at deploy with
the `VERIFIER_CLIENT_ID` default (`https://verifier.eudi.example`, `binding.rs`) and updatable by the
admin via `set_expected_aud` (ADR-0007). The holder sets `aud` to the verifier's `client_id`. So all
three must agree. The self-hosted verifier is configured with the **`pre-registered`** client-id scheme
(`VERIFIER_CLIENTIDPREFIX=pre-registered`, `VERIFIER_ORIGINALCLIENTID=https://verifier.eudi.example`),
which emits the original id verbatim with no `scheme:` prefix — the only scheme that yields a bare
URL.

> **Cross-verifier coupling (now configurable on-chain — ADR-0007).** A production EUDI deployment
> uses the `x509_san_dns` scheme, whose `client_id` is `x509_san_dns:<dnsname>` — *not* a bare URL,
> and not a valid SAN for an `https://` value — and the EU hosted verifier uses `x509_hash:<hash>`.
> Because `expected_aud` lives in the `GateConfig` PDA (rather than a compile-time constant), a
> deployment retargets condition 4 to any of these with an admin `set_expected_aud` call — no
> redeploy. Phase 4 (P4-T01) exercises this against the EU hosted verifier's `x509_hash` client_id;
> P2-T15 (wrong-audience must-fail) exercises the rejection path.

## Running it

```bash
docker compose up -d verifier      # pulls the pinned image; serves http://localhost:8081
pnpm --filter @eudi/e2e test       # runs phase2-verifier-flow.e2e.spec.ts against it
docker compose down                # when done
```

The host port defaults to **8081** (host 8080 commonly clashes). To use another free port, set
`VERIFIER_HOST_PORT` for the container and the matching `VERIFIER_BASE_URL` for the e2e — they must
agree, because the verifier embeds `VERIFIER_PUBLICURL` (derived from the host port) as the
`response_uri` the wallet posts back to:

```bash
VERIFIER_HOST_PORT=9000 docker compose up -d verifier
VERIFIER_BASE_URL=http://localhost:9000 pnpm --filter @eudi/e2e test
```

The e2e's `beforeAll` guard throws a pointed message if the verifier is unreachable, so the suite is
self-documenting.
