# Upstream report: EUDI PID issuer — DS cert SAN does not match the credential `iss`

> **Status: ALREADY TRACKED UPSTREAM — no filing needed (2026-06-24).** This exact defect is
> [`eudi-srv-web-issuing-eudiw-py` #161](https://github.com/eu-digital-identity-wallet/eudi-srv-web-issuing-eudiw-py/issues/161)
> (opened 2026-05-11). A maintainer **confirmed it on 2026-05-20**: _"You are correct in your
> assessment. The `iss` value should be `https://issuer.eudiw.dev`. This will be fixed with a future
> PR."_ That matches this report's reconciliation exactly — the repo is the Python/Flask issuer
> (confirming the prediction below), and the chosen fix is **Option 1** (set `iss` to match the existing
> `DNS:issuer.eudiw.dev` SAN, the lower-friction config change). The Option-4 (file upstream) action is
> therefore **CLOSED** — this document now stands as our internal record, not a draft to file. The PoC
> is unaffected either way (off-chain trust never checks `iss`-vs-SAN). Tracked as
> [ISSUE-0003](../../plans/ISSUES.md) / P2-T09.
>
> ---
>
> _Original reconciliation (probe 2026-06-24), retained for the audit trail:_ A
> `.well-known` probe (`packages/signer-credo/scripts/probe-eudi-issuer.ts`) settled it: the canonical
> SD-JWT VC issuer `**issuer-backend.eudiw.dev`** (leaf `CN=PID DS - 04`) is fully consistent — `iss = https://issuer-backend.eudiw.dev` matches its `DNS:issuer-backend.eudiw.dev` SAN. But the documented
> user-facing **offer flow at `issuer.eudiw.dev`** issues credentials whose `iss = https://backend.issuer.eudiw.dev` is absent from their DS cert's only SAN (`DNS:issuer.eudiw.dev`,
> leaf `CN=PID DS - 01`) — a fresh-credential-reproducible mismatch a conformant wallet rejects.
> Notably the leaf SAN matches the *front-end* host (`issuer.eudiw.dev`); it is the `**iss` claim**
(`backend.issuer.eudiw.dev`) that is the odd one out — a reverse-proxy hostname leak (the public
`issuer.eudiw.dev`front-end proxies to an internal`backend.issuer.eudiw.dev`, which stamps its own
hostname into `iss`while the DS cert was provisioned for the public name; the two were never kept in
sync). DS-01 and DS-04 share the same CA and the same validity window, so this is not a stale cert.
So this is a real, narrowly-scoped, low-urgency defect on the`issuer.eudiw.dev`/`backend.issuer.eudiw.dev`(PID DS-01) path; the canonical`issuer-backend.eudiw.dev`is fine.
**Filing is optional** — if filed, scope it precisely to that path (do NOT claim the whole issuer is
broken). The PoC is unaffected either way (off-chain trust never checks`iss`-vs-SAN). See below.
> Tracked as [ISSUE-0003](../../plans/ISSUES.md) / P2-T09 (Option 4).

## Summary

The EUDI reference PID issuer (`issuer.eudiw.dev`) issues SD-JWT VCs (`vct: urn:eudi:pid:1`,
`dc+sd-jwt`) whose **document-signer (DS) certificate's only Subject Alternative Name is
`DNS:issuer.eudiw.dev*`\*, while the credential's `**iss`claim is`https://backend.issuer.eudiw.dev**`.
The host in `iss` (`backend.issuer.eudiw.dev`) is not present in the DS cert's SANs.

SD-JWT VC x5c issuer validation requires the `iss` host to match a SAN (SAN-URI or SAN-DNS) of the
leaf x5c certificate. Conformant wallets/verifiers that perform this check therefore **reject an
otherwise-valid credential**.

## Evidence (captured credential)

| Field                       | Value                                                                    |
| --------------------------- | ------------------------------------------------------------------------ |
| `vct`                       | `urn:eudi:pid:1`                                                         |
| credential configuration id | `eu.europa.ec.eudi.pid_vc_sd_jwt`                                        |
| `iss`                       | `https://backend.issuer.eudiw.dev`                                       |
| DS cert subject             | `CN=PID DS - 01, O=EUDI Wallet Reference Implementation, C=UT`           |
| DS cert issuer (CA)         | `CN=PID Issuer CA - UT 02, O=EUDI Wallet Reference Implementation, C=UT` |
| DS cert SAN                 | `DNS:issuer.eudiw.dev` (only)                                            |
| DS cert validity            | `2025-04-10 … 2026-07-04`                                                |

The DS cert's ECDSA P-256 signature over the issuer JWT verifies correctly, and the DS cert chains to
the published "PID Issuer CA - UT 02" root — so the credential is internally consistent. The **only**
defect is the SAN/`iss` host mismatch.

## Reconciliation (probe, 2026-06-24)

`packages/signer-credo/scripts/probe-eudi-issuer.ts` fetched `.well-known/jwt-vc-issuer` and
`.well-known/openid-credential-issuer` from the three candidate hosts:

| host                                                              | `.well-known/jwt-vc-issuer`                                                                         | `credential_issuer`                | iss-vs-SAN                    |
| ----------------------------------------------------------------- | --------------------------------------------------------------------------------------------------- | ---------------------------------- | ----------------------------- |
| `issuer.eudiw.dev` (offer-flow front-end)                         | **HTTP 400** — no SD-JWT VC issuer-key metadata                                                     | `https://issuer.eudiw.dev`         | n/a (see captured credential) |
| `issuer-backend.eudiw.dev` (canonical)                            | `iss = https://issuer-backend.eudiw.dev`, leaf `CN=PID DS - 04`, SAN `DNS:issuer-backend.eudiw.dev` | `https://issuer-backend.eudiw.dev` | **MATCH**                     |
| `backend.issuer.eudiw.dev` (the captured credential's `iss` host) | **HTTP 400**                                                                                        | `https://backend.issuer.eudiw.dev` | n/a                           |

> The HTTP 400 on `backend.issuer.eudiw.dev`'s `.well-known/jwt-vc-issuer` is **corroborating**: that
> host deliberately does not publish SD-JWT VC issuer metadata, i.e. it is an internal service never
> meant to be resolved by wallets. Its hostname leaking into `iss` is therefore an unintentional
> implementation detail, not a design choice.

Putting it together with the captured credential (signed by `PID DS - 01`, `iss = https://backend.issuer.eudiw.dev`, SAN `DNS:issuer.eudiw.dev`):

- The **canonical** SD-JWT VC issuer `issuer-backend.eudiw.dev` (`PID DS - 04`) is internally
  consistent — `iss` host == leaf dNSName SAN. **No bug there.**
- The **documented user-facing offer flow at `issuer.eudiw.dev`** nevertheless issues credentials whose
  `iss` (`backend.issuer.eudiw.dev`) is in **no** SAN of its `PID DS - 01` leaf (whose only SAN,
  `issuer.eudiw.dev`, matches the _front-end_ host, not the `iss`). So the `iss` **claim** is the odd
  one out — a **reverse-proxy hostname leak**, not a stale cert: `PID DS - 01` and the canonical
  `PID DS - 04` share the same CA (`PID Issuer CA - UT 02`) and the same validity window
  (`2025-04-10 … 2026-07-04`), i.e. they were provisioned together. The public `issuer.eudiw.dev`
  front-end proxies to an internal `backend.issuer.eudiw.dev` service, which stamps **its own** hostname
  into `iss` without regard for the DS cert (provisioned for the public front-end name) — the cert SAN
  and the `iss` claim were simply never kept in sync.

**Conclusion:** the mismatch is real and fresh-reproducible, but **scoped to the `issuer.eudiw.dev` /
`backend.issuer.eudiw.dev` (PID DS-01) path** — the canonical `issuer-backend.eudiw.dev` is fine. This
is **already tracked upstream** as
[`eudi-srv-web-issuing-eudiw-py` #161](https://github.com/eu-digital-identity-wallet/eudi-srv-web-issuing-eudiw-py/issues/161)
(maintainer-confirmed 2026-05-20, fix pending: set the offer-flow `iss` to `https://issuer.eudiw.dev`),
so no separate filing is needed. The PoC does not need it either (trust is off-chain; `iss`-vs-SAN is
never checked).

Spec/profile nuance, as relevant to the upstream issue:

- The explicit SAN-match rule lives in `draft-ietf-oauth-sd-jwt-vc` **-04 … -09 §3.5** (an OR — a
  `uniformResourceIdentifier` SAN equal to `iss`, **or** a `dNSName` SAN equal to the `iss` host) and is
  **mandated by OpenID4VC HAIP 1.0** (the binding EUDI profile) in the **dNSName** form. The current
  **draft-16 dropped** the explicit SAN-match text (keeping only the generic "reject if the key cannot
  be validated against `iss`"). Cite the draft/profile the rejecting verifier targets. Since
  `issuer.eudiw.dev` is the reference wallet demo and **explicitly targets HAIP compliance**, HAIP 1.0's
  **dNSName** requirement is the most directly applicable normative citation (not the base draft).
- Either way, the PoC-flow credential (`iss` host `backend.issuer.eudiw.dev` ∉ any leaf SAN) fails — so
  Credo's rejection is spec-correct; if there is a bug, it is in that issuer deployment, not the wallet.

## Impact

A wallet/verifier that strict-validates the x5c issuer (the SD-JWT VC requirement) fails closed. For
example, Credo 0.7 (`SdJwtVcService.assertValidX5cJwtIssuer`) throws on `requestCredentials`:

> The 'iss' claim … does not match a 'SAN-URI' name …

This blocks a conformant holder from storing the credential through the normal verified-receive path.

## Suggested fix (either is conformant — lead with the first)

1. **Set `iss` to match the existing SAN (lower friction — and the maintainer-chosen fix).** Issue with
   `iss: https://issuer.eudiw.dev` so it matches the DS cert's `DNS:issuer.eudiw.dev`. This is a single
   **config change** (no CA involvement, no cert rotation) — almost certainly an issuer public-URL /
   `iss` env-var (see _References_). Confirmed in upstream [#161](https://github.com/eu-digital-identity-wallet/eudi-srv-web-issuing-eudiw-py/issues/161):
   _"The `iss` value should be `https://issuer.eudiw.dev`. This will be fixed with a future PR."_
2. **Add the `iss` host as a SAN on the DS cert.** e.g. `DNS:backend.issuer.eudiw.dev` (or the
   `URI:https://backend.issuer.eudiw.dev` form), alongside the existing `DNS:issuer.eudiw.dev`. Keeps
   the existing `backend.issuer.eudiw.dev` issuer identity but requires re-issuing the cert (touches the
   CA).

For a reference deployment, fix 1 is the lower-friction choice. Either makes the `iss` host resolvable
to a DS-cert SAN.

## References

- SD-JWT VC (`draft-ietf-oauth-sd-jwt-vc`): x5c issuer-key resolution requires `iss` to correspond to
  a SAN of the leaf certificate.
- RFC 5280 §4.2.1.6 (Subject Alternative Name).
- **Upstream issue (already tracked):**
  [`eudi-srv-web-issuing-eudiw-py` #161](https://github.com/eu-digital-identity-wallet/eudi-srv-web-issuing-eudiw-py/issues/161)
  — "PID SD-JWT VC x5c issuer identifier/SAN mismatch for hosted issuer" (opened 2026-05-11,
  maintainer-confirmed 2026-05-20, fix pending). This **confirms** the repo: the user-facing
  `issuer.eudiw.dev` demo offer flow is served by the Python/Flask issuer
  **`eudi-srv-web-issuing-eudiw-py`**, **not** `eudi-srv-pid-issuer` (the JVM/Kotlin one). The upstream
  report observed the same mismatch on a sibling DS leaf (`CN=PID DS - 011`, same `PID Issuer CA - UT
02`), i.e. it reproduces across the DS certs of this issuer instance.
- EUDI reference implementation org: `https://github.com/eu-digital-identity-wallet`.

## Workaround in this project (Option A)

Not blocking here: this PoC verifies the issuer **off-chain** (Option A) — signature pinned to P-256,
DS cert chained to a Trusted-List anchor, validity window — independently of any wallet's in-wallet
verification (`packages/signer-credo/src/issuer-trust.ts`). The credential is received without relying
on the strict x5c check, and "this holder is rooted in a trusted issuer" is then attested on-chain
(`packages/agent/src/bridge.ts` → `add_trusted_issuer` / `attest_holder`).
