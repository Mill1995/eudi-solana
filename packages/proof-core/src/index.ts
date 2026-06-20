export type { ProofEnvelope } from "./domain/proof-envelope";
export type { ChallengeInput } from "./domain/commitment";
export { DOMAIN_SEPARATOR, deriveCommitment } from "./domain/commitment";
export type { ProofSigner } from "./ports/signer";
export type { ChainAdapter, TxArtifact } from "./ports/chain-adapter";
