/**
 * The canonical, chain-agnostic proof envelope produced by any {@link ProofSigner}
 * and consumed by any {@link ChainAdapter}.
 *
 * It deliberately carries BOTH representations the different chains need, so that the
 * same envelope binds on Solana today and on an EVM L2 later without re-signing:
 *
 * - `rawMessage` — the exact bytes that were signed (the KB-JWT signing input
 *   `base64url(header).base64url(payload)`). Solana's secp256r1 precompile hashes the
 *   raw message internally.
 * - `digest` — the SHA-256 of `rawMessage`. EVM's P-256 precompile (RIP-7212 / EIP-7951)
 *   wants the pre-computed digest.
 * - `pubkeyCompressed` — 33-byte SEC1 compressed point (Solana precompile input).
 * - `pubkeyUncompressed` — 64-byte uncompressed point without the 0x04 prefix (EVM input).
 * - `signature` — 64-byte raw `r || s`, low-S normalized.
 * - `expiry` — unix seconds after which the proof must be rejected.
 */
export interface ProofEnvelope {
  readonly rawMessage: Uint8Array;
  readonly digest: Uint8Array;
  readonly pubkeyCompressed: Uint8Array;
  readonly pubkeyUncompressed: Uint8Array;
  readonly signature: Uint8Array;
  readonly expiry: number;
}
