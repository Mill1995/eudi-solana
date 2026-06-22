# sd_hash is verified off-chain by the verifier, not by the gate

## Context

The design note's success benchmark lists `sd_hash` (disclosure integrity) as on-chain gate
condition 5. But `sd_hash`'s preimage is the whole presented SD-JWT (`issuer-JWT ~ disclosure… ~`)
— **3770 bytes** in the captured PID fixture, dominated by the 2619-byte issuer JWT (`x5c` chain).
A Solana transaction (legacy or v0) caps at 1232 bytes total, and address lookup tables do not
raise that ceiling. So the preimage cannot ride in instruction data; the only on-chain mechanism is
a side-loaded preimage account the handler hashes. More fundamentally: the gate does **binding
verification** and never reads a disclosure, so an on-chain `sd_hash` recompute would seal data the
gate discards. This contradicted the note's own architecture ("feed the precompile only the KB-JWT
signed bytes, never the whole presentation") and its Option A trust split, which already verifies all
other credential content (issuer signature, revocation, validity) off-chain and bridges it.

## Decision

`sd_hash` is verified **off-chain by the verifier**, as part of standard SD-JWT presentation
validation (where the spec places it). The on-chain gate enforces six of the seven conditions
(1–4, 6, 7); condition 5 is the verifier's. The end-to-end success benchmark still names all seven
— only condition 5's enforcement locus moves. No use case in the design note gates on a disclosed
attribute on-chain (all bridge content via the issuer attestation), and the privacy-preserving way
to gate on an attribute on-chain is the V2 ZK track, which replaces `sd_hash` with a predicate proof.

## Consequences

- P2-T05 becomes an off-chain/verifier check; P2-T17 (claim-swap must-fail) becomes an off-chain/e2e
  negative asserting the verifier rejects a tampered presentation — not `GateError::SdHashMismatch`.
- On-chain must-fail coverage drops from 8 to 7 negatives; the claim-swap negative lives at the e2e layer.
- `GateError::SdHashMismatch` becomes dead and should be removed (a follow-up code commit; mind the
  Anchor custom-error-code ordering). The "`sd_hash` arrives in a later Phase-2 task" comments in
  `programs/eudi-gate/src/{lib.rs,binding.rs}` should be corrected in the same commit.
- This resolves an internal inconsistency in the design note rather than introducing a limitation.
