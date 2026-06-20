//! Shared fixtures for the litesvm gate tests.
//!
//! The gate's correctness is proven primarily here, in fast in-process Rust tests that
//! run the real secp256r1 precompile (litesvm `precompiles` feature +
//! `FeatureSet::all_enabled()`). A single TS-vs-`solana-test-validator` e2e per phase
//! checks real-runtime parity. See plans/PROCESS.md.
//!
//! This crate is intentionally a thin library; the executable assertions live under
//! `tests/`. Helpers are added test-first as each phase needs them.
