import type { ProofEnvelope } from "@eudi/proof-core/domain/proof-envelope";

/**
 * Per-chain output of binding a proof to an on-chain action. The shape is chain-specific
 * (a Solana transaction, an EVM calldata blob, ...), so it is intentionally opaque here.
 */
export interface TxArtifact {
  readonly chain: string;
  readonly payload: Uint8Array;
}

/**
 * The single port that abstracts the chain. Verification itself is a callable pure
 * function on neither chain (Solana's precompile is enforced at the transaction level,
 * not CPI-callable), so the port is "produce the artifact that makes the bound
 * verification happen", NOT `verify() -> bool`.
 *
 * Solana ships first (`@eudi/adapter-solana`); an EVM adapter is a later port that
 * reuses the SAME `@eudi/adapter-contract` suite.
 */
export interface ChainAdapter {
  /**
   * Bind a proof envelope to a concrete on-chain action.
   *
   * @param envelope - the chain-agnostic proof.
   * @returns the chain-specific transaction artifact.
   */
  bind(envelope: ProofEnvelope): Promise<TxArtifact>;
}
