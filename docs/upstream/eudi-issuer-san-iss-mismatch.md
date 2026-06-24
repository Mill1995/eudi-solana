# Upstream report (draft): EUDI PID issuer — DS cert SAN does not match the credential `iss`

> **Status: DO NOT FILE YET — needs reconciliation (updated 2026-06-24).** A fresh credential from the
> `issuer.eudiw.dev` credential-offer flow (2026-06-24) DOES reproduce the mismatch — `iss =
> https://backend.issuer.eudiw.dev`, leaf SAN `DNS:issuer.eudiw.dev` only (`CN=PID DS - 01`), which
> Credo 0.7 correctly rejects. BUT an independent check of the canonical metadata host
> `issuer-backend.eudiw.dev` (a DIFFERENT backend, leaf `CN=PID DS - 04`) found `iss =
> https://issuer-backend.eudiw.dev` matching its `DNS:issuer-backend.eudiw.dev` SAN — no mismatch there.
> So the defect is real on the `issuer.eudiw.dev → backend.issuer.eudiw.dev` (PID DS-01) path the PoC
> hits, but a parallel/newer deployment is consistent. **Reconcile which backend is canonical (and
> whether `backend.issuer.eudiw.dev` is stale/deprecated) before filing** — a flat "iss≠SAN" report
> would be closed as non-reproducible against `issuer-backend.eudiw.dev`. See "Reconciliation" below.
> Tracked as [ISSUE-0003](../../plans/ISSUES.md) / P2-T09 (Option 4).

## Summary

The EUDI reference PID issuer (`issuer.eudiw.dev`) issues SD-JWT VCs (`vct: urn:eudi:pid:1`,
`dc+sd-jwt`) whose **document-signer (DS) certificate's only Subject Alternative Name is
`DNS:issuer.eudiw.dev`**, while the credential's **`iss` claim is `https://backend.issuer.eudiw.dev`**.
The host in `iss` (`backend.issuer.eudiw.dev`) is not present in the DS cert's SANs.

SD-JWT VC x5c issuer validation requires the `iss` host to match a SAN (SAN-URI or SAN-DNS) of the
leaf x5c certificate. Conformant wallets/verifiers that perform this check therefore **reject an
otherwise-valid credential**.

## Evidence (captured credential)

| Field | Value |
|-------|-------|
| `vct` | `urn:eudi:pid:1` |
| credential configuration id | `eu.europa.ec.eudi.pid_vc_sd_jwt` |
| `iss` | `https://backend.issuer.eudiw.dev` |
| DS cert subject | `CN=PID DS - 01, O=EUDI Wallet Reference Implementation, C=UT` |
| DS cert issuer (CA) | `CN=PID Issuer CA - UT 02, O=EUDI Wallet Reference Implementation, C=UT` |
| DS cert SAN | `DNS:issuer.eudiw.dev` (only) |
| DS cert validity | `2025-04-10 … 2026-07-04` |

The DS cert's ECDSA P-256 signature over the issuer JWT verifies correctly, and the DS cert chains to
the published "PID Issuer CA - UT 02" root — so the credential is internally consistent. The **only**
defect is the SAN/`iss` host mismatch.

## Reconciliation needed before filing (validation, 2026-06-24)

An independent check of the live deployment surfaced a discrepancy that must be resolved first:

- **The credential the PoC's offer flow receives** (offer built at `issuer.eudiw.dev/credential_offer`)
  is signed by `CN=PID DS - 01` with `iss = https://backend.issuer.eudiw.dev` and a single leaf SAN
  `DNS:issuer.eudiw.dev` — the host in `iss` is absent from the SAN, so x5c resolution fails. Confirmed
  both by decoding a fresh 2026-06-24 credential and by Credo 0.7 rejecting it on receive.
- **The canonical issuer-metadata host `issuer-backend.eudiw.dev`** (note: `issuer-backend`, *not*
  `backend.issuer`) was found to publish `iss = https://issuer-backend.eudiw.dev` with a leaf
  (`CN=PID DS - 04`) whose `DNS:issuer-backend.eudiw.dev` SAN matches — *no* mismatch.

Different hosts, different DS certs — the likely explanation is that `backend.issuer.eudiw.dev` /
`PID DS - 01` is a stale or secondary backend behind the `issuer.eudiw.dev` front-end, while
`issuer-backend.eudiw.dev` / `PID DS - 04` is the corrected canonical one. **Before filing:** (1) fetch
`https://issuer.eudiw.dev/.well-known/jwt-vc-issuer` (and `.../openid-credential-issuer`) to see which
backend that front-end's offers route to and what `iss` it advertises; (2) confirm whether
`backend.issuer.eudiw.dev` is deprecated. If the canonical issuer is consistent, this is a stale-deploy
artifact, not a fileable issuer bug.

Spec/profile nuance to state precisely in any filing:
- The explicit SAN-match rule lives in `draft-ietf-oauth-sd-jwt-vc` **-04 … -09 §3.5** (an OR — a
  `uniformResourceIdentifier` SAN equal to `iss`, **or** a `dNSName` SAN equal to the `iss` host) and is
  **mandated by OpenID4VC HAIP 1.0** (the binding EUDI profile) in the **dNSName** form. The current
  **draft-16 dropped** the explicit SAN-match text (keeping only the generic "reject if the key cannot
  be validated against `iss`"). Cite the draft/profile the rejecting verifier targets.
- Either way, the PoC-flow credential (`iss` host `backend.issuer.eudiw.dev` ∉ any leaf SAN) fails — so
  Credo's rejection is spec-correct; if there is a bug, it is in that issuer deployment, not the wallet.

## Impact

A wallet/verifier that strict-validates the x5c issuer (the SD-JWT VC requirement) fails closed. For
example, Credo 0.7 (`SdJwtVcService.assertValidX5cJwtIssuer`) throws on `requestCredentials`:

> The 'iss' claim … does not match a 'SAN-URI' name …

This blocks a conformant holder from storing the credential through the normal verified-receive path.

## Suggested fix (either is conformant — pick one)

1. **Add the `iss` host as a SAN on the DS cert** — e.g. `DNS:backend.issuer.eudiw.dev` (or the
   `URI:https://backend.issuer.eudiw.dev` form), alongside the existing `DNS:issuer.eudiw.dev`.
2. **Set `iss` to match the existing SAN** — issue with `iss: https://issuer.eudiw.dev` so it matches
   the DS cert's `DNS:issuer.eudiw.dev`.

Option 1 keeps the existing `backend.issuer.eudiw.dev` issuer identity; option 2 keeps the existing
cert. Either makes the `iss` host resolvable to a DS-cert SAN.

## References

- SD-JWT VC (`draft-ietf-oauth-sd-jwt-vc`): x5c issuer-key resolution requires `iss` to correspond to
  a SAN of the leaf certificate.
- RFC 5280 §4.2.1.6 (Subject Alternative Name).
- EUDI reference implementation: `https://github.com/eu-digital-identity-wallet` (file against the PID
  issuer service repo — confirm the exact repo when filing).

## Workaround in this project (Option A)

Not blocking here: this PoC verifies the issuer **off-chain** (Option A) — signature pinned to P-256,
DS cert chained to a Trusted-List anchor, validity window — independently of any wallet's in-wallet
verification (`packages/signer-credo/src/issuer-trust.ts`). The credential is received without relying
on the strict x5c check, and "this holder is rooted in a trusted issuer" is then attested on-chain
(`packages/agent/src/bridge.ts` → `add_trusted_issuer` / `attest_holder`).
