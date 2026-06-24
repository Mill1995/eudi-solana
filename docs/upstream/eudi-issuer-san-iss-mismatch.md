# Upstream report (draft): EUDI PID issuer — DS cert SAN does not match the credential `iss`

> **Status: RECONCILED (probe 2026-06-24) — real but narrowly scoped; filing OPTIONAL.** A
> `.well-known` probe (`packages/signer-credo/scripts/probe-eudi-issuer.ts`) settled it: the canonical
> SD-JWT VC issuer **`issuer-backend.eudiw.dev`** (leaf `CN=PID DS - 04`) is fully consistent — `iss =
> https://issuer-backend.eudiw.dev` matches its `DNS:issuer-backend.eudiw.dev` SAN. But the documented
> user-facing **offer flow at `issuer.eudiw.dev`** issues credentials whose `iss =
> https://backend.issuer.eudiw.dev` is absent from their DS cert's only SAN (`DNS:issuer.eudiw.dev`,
> leaf `CN=PID DS - 01`) — a fresh-credential-reproducible mismatch a conformant wallet rejects.
> Notably the leaf SAN matches the *front-end* host (`issuer.eudiw.dev`); it is the **`iss` claim**
> (`backend.issuer.eudiw.dev`) that is the odd one out — likely a stale signer behind `issuer.eudiw.dev`.
> So this is a real, narrowly-scoped, low-urgency defect on the `issuer.eudiw.dev` /
> `backend.issuer.eudiw.dev` (PID DS-01) path; the canonical `issuer-backend.eudiw.dev` is fine.
> **Filing is optional** — if filed, scope it precisely to that path (do NOT claim the whole issuer is
> broken). The PoC is unaffected either way (off-chain trust never checks `iss`-vs-SAN). See below.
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

## Reconciliation (probe, 2026-06-24)

`packages/signer-credo/scripts/probe-eudi-issuer.ts` fetched `.well-known/jwt-vc-issuer` and
`.well-known/openid-credential-issuer` from the three candidate hosts:

| host | `.well-known/jwt-vc-issuer` | `credential_issuer` | iss-vs-SAN |
|------|----------------------------|---------------------|------------|
| `issuer.eudiw.dev` (offer-flow front-end) | **HTTP 400** — no SD-JWT VC issuer-key metadata | `https://issuer.eudiw.dev` | n/a (see captured credential) |
| `issuer-backend.eudiw.dev` (canonical) | `iss = https://issuer-backend.eudiw.dev`, leaf `CN=PID DS - 04`, SAN `DNS:issuer-backend.eudiw.dev` | `https://issuer-backend.eudiw.dev` | **MATCH** |
| `backend.issuer.eudiw.dev` (the captured credential's `iss` host) | **HTTP 400** | `https://backend.issuer.eudiw.dev` | n/a |

Putting it together with the captured credential (signed by `PID DS - 01`, `iss =
https://backend.issuer.eudiw.dev`, SAN `DNS:issuer.eudiw.dev`):

- The **canonical** SD-JWT VC issuer `issuer-backend.eudiw.dev` (`PID DS - 04`) is internally
  consistent — `iss` host == leaf dNSName SAN. **No bug there.**
- The **documented user-facing offer flow at `issuer.eudiw.dev`** nevertheless issues credentials whose
  `iss` (`backend.issuer.eudiw.dev`) is in **no** SAN of its `PID DS - 01` leaf (whose only SAN,
  `issuer.eudiw.dev`, matches the *front-end* host, not the `iss`). So the `iss` **claim** is the odd
  one out — most likely a stale signer behind `issuer.eudiw.dev`.

**Conclusion:** the mismatch is real and fresh-reproducible, but **scoped to the `issuer.eudiw.dev` /
`backend.issuer.eudiw.dev` (PID DS-01) path** — the canonical `issuer-backend.eudiw.dev` is fine.
Filing is therefore **optional / low-urgency**; if filed, scope it to that path and recommend either
setting the offer-flow `iss` to a host in its DS cert SAN (e.g. `issuer.eudiw.dev`) or
migrating/redirecting it to the consistent `issuer-backend.eudiw.dev`. The PoC does not need it (trust
is off-chain; `iss`-vs-SAN is never checked).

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
