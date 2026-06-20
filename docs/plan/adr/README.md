# Architecture Decision Records

Lightweight log of the load-bearing decisions. The full rationale for most lives in the design
snapshot ([`../../design/EUDI-Wallet-and-Solana.md`](../../design/EUDI-Wallet-and-Solana.md),
"v1 resolved decisions") — this log records the build-time engineering decisions made on top of it.

| # | Decision | Why (one line) |
|---|----------|----------------|
| 0001 | **litesvm is the PRIMARY on-chain test layer** | It runs the secp256r1 precompile in-process (`precompiles` feature + `FeatureSet::all_enabled()`), so all 7 gate conditions + 8 must-fail cases are fast pure-Rust tests; one TS-vs-validator e2e per phase checks parity. |
| 0002 | **Ports & adapters with a swappable signer** | One `ProofSigner`/`ChainAdapter` seam + shared contract suites means mock→Credo→phone and Solana→EVM are config changes, not test rewrites. |
| 0003 | **Option A trust model** | Verify the holder KB-JWT signature on-chain; verify issuer signature/revocation off-chain and bridge via an on-chain issuer attestation PDA. Revocation is irreducibly off-chain. |
| 0004 | **The honesty gate** | Negative tests assert a specific `GateError`; a commit-msg hook blocks same-commit test+source edits without a `TEST-CHANGE-JUSTIFIED:` trailer. Tests are never weakened to pass. |
| 0005 | **Pin the on-chain matrix to anchor-lang 1.0.2 / litesvm 0.13 / solana 4.0.0** | Latest stable that mutually resolves (`Cargo.lock` committed). Fallback if a future bump breaks: Anchor 0.31.1 + Solana 2.1.x — as a P0 issue, never a silent downgrade. |

New significant decisions get a numbered file here (`000N-title.md`) following the standard
Context / Decision / Consequences shape.
