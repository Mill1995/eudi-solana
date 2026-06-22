# EUDI ↔ Solana binding

The shared core layer that binds an EUDI Wallet holder's P-256 signature to exactly one Solana
account + action, atomically and replay-proof. This file pins the domain language so "verify",
"on-chain", and "the gate" mean one thing.

## Language

**The binding**:
The cryptographic tie between a holder's signature and one Solana account + action + freshness.
_Avoid_: linkage, association

**The gate**:
The on-chain program (`eudi-gate`) that enforces the binding by introspecting the precompile.
_Avoid_: contract, validator, verifier (the verifier is a different, off-chain thing)

**The verifier**:
The off-chain OpenID4VP relying party that requests a presentation and validates its content.
_Avoid_: validator, checker

**The holder**:
The EUDI wallet (or its headless library) that signs the KB-JWT with the device-bound P-256 key.
_Avoid_: signer (that's the implementation port), user, wallet (ambiguous with the Solana wallet)

**The commitment**:
`SHA-256(domain ‖ solana_pubkey ‖ action ‖ freshness ‖ expiry)`, carried verbatim as the OpenID4VP `nonce`.
_Avoid_: challenge, hash

**KB-JWT**:
The holder-signed Key-Binding JWT carrying `nonce`, `aud`, `iat`, `sd_hash`; the precompile verifies it.
_Avoid_: token, proof

**Disclosure**:
One selectively-revealed claim, encoded `base64url([salt, claim_name, value])`.
_Avoid_: attribute, claim (the JSON term), field

**sd_hash**:
The KB-JWT claim `base64url(SHA-256(issuer-JWT ~ disclosure… ~))` that seals the presented disclosure set.
_Avoid_: disclosure digest, claim hash

**Issuer attestation (Option A)**:
The on-chain PDA bridging "this holder key is rooted in a trusted issuer", after off-chain issuer verification.
_Avoid_: registry entry, trust record

**Binding verification**:
Confirming the binding — the part only the chain can give you. The gate's whole job.
_Avoid_: presentation verification

**Credential-content verification**:
Confirming the credential's content — issuer signature, revocation, validity, and disclosure integrity (`sd_hash`).
_Avoid_: full verification

## Relationships

- **The gate** does **binding verification** only; **the verifier** does **credential-content verification**.
- A **KB-JWT** carries **the commitment** (as its `nonce`) and the **sd_hash**.
- **sd_hash** seals the **disclosures**; it is checked by **the verifier**, never by **the gate**.
- **Issuer attestation** is how government-rooting reaches **the gate** without the credential going on-chain.
- The system passes IFF all seven conditions hold: six enforced on-chain by **the gate**, condition 5
  (**sd_hash**) enforced off-chain by **the verifier**.

## Example dialogue

> **Dev:** "Doesn't the **gate** need to recompute **sd_hash** to be sure the **disclosures** weren't swapped?"
> **Domain expert:** "No — the **gate** does **binding verification**. It never reads a **disclosure**, so
> disclosure integrity isn't its decision. That's **credential-content verification**, which **the verifier**
> does off-chain, exactly where the SD-JWT spec puts the **sd_hash** check. Putting it on the **gate** would
> seal data the **gate** discards."

## Flagged ambiguities

- "verification" / "on-chain verification" was used to mean both **binding verification** (only the chain
  can give it, so it must be on-chain) and **credential-content verification** (reproducible by anyone, so
  Option A puts it off-chain). Resolved: these are distinct. The gate does the former; **sd_hash** and all
  other content checks are the latter and belong to the verifier. See `docs/plan/adr/0006-sd-hash-verified-off-chain.md`.
