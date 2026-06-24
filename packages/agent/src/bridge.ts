import { holderKeyHash } from "@eudi/adapter-solana";
import { holderBindingKey, verifyIssuerTrusted } from "@eudi/signer-credo";
import type { IssuerTrustOptions } from "@eudi/signer-credo";

/**
 * The off-chain→on-chain bridge (Option A): turn a received EUDI SD-JWT VC into the two 32-byte ids
 * the Solana gate's trust anchor needs (`add_trusted_issuer` + `attest_holder`, P2-T06/T07).
 *
 * Trust is established OFF-chain and reproducibly: {@link verifyIssuerTrusted} checks the issuer
 * signature (pinned to P-256), chains the document signer to a Trusted-List anchor, and enforces the
 * cert validity window. Only then are the on-chain ids derived — so a holder is bridged on-chain
 * solely when its issuer is trusted off-chain. This is why ISSUE-0003 (Credo rejecting
 * issuer.eudiw.dev's cert SAN ≠ `iss`) does not block the flow: the credential is received without
 * relying on in-wallet verification, and trust is decided here.
 */

/** The two 32-byte ids the orchestrator feeds to the gate's `add_trusted_issuer` + `attest_holder`. */
export interface AttestationInputs {
  /**
   * The on-chain **issuer id**: SHA-256 of the trusted CA-root certificate's DER. `add_trusted_issuer`
   * registers it and the F3 revocation cascade keys on it; keyed on the CA root (not the rotating
   * document signer) so the attestation survives DS-cert rotation.
   */
  readonly issuerId: Uint8Array;
  /**
   * The **holder-binding PDA seed**: SHA-256 of the credential's `cnf` compressed P-256 key —
   * identical to what the on-chain gate re-derives over the precompile-verified KB-JWT signing key
   * (`eudi_gate::issuer::holder_key_hash`), so `attest_holder` binds exactly that holder.
   */
  readonly holderKeyHash: Uint8Array;
}

/**
 * Verify a received SD-JWT VC's issuer off-chain and derive the gate's attestation inputs.
 *
 * @param compactSdJwtVc - a compact `<issuer-jwt>~<disclosure>…~` SD-JWT VC received from the issuer.
 * @param options - the eIDAS Trusted-List anchors and the validity-window instant.
 * @returns the `issuerId` (CA-root DER hash) and `holderKeyHash` (compressed `cnf` key hash).
 * @throws {import("@eudi/signer-credo").IssuerTrustError} when the issuer is untrusted, not P-256,
 *   outside its validity window, or the credential / `cnf` is malformed — nothing is attested then.
 */
export function credentialAttestationInputs(
  compactSdJwtVc: string,
  options: IssuerTrustOptions,
): AttestationInputs {
  const trust = verifyIssuerTrusted(compactSdJwtVc, options);
  return {
    issuerId: trust.trustedRootCertDerSha256,
    // Normalize to a plain Uint8Array: adapter-solana's holderKeyHash returns a Node Buffer (a
    // Uint8Array subtype), so both fields are the same predictable byte-array type for consumers.
    holderKeyHash: Uint8Array.from(holderKeyHash(holderBindingKey(compactSdJwtVc))),
  };
}
