// Register the native Askar backend before @credo-ts/askar is evaluated by the re-exports below
// (see register-askar.ts) — this side-effect import MUST stay first.
import "./register-askar";

export { createCredoHolder } from "./credo-holder";
export type { CredoHolder } from "./credo-holder";
export { extractKbJwt } from "./kb-jwt";
export type { KbJwt, KbJwtHeader, KbJwtPayload } from "./kb-jwt";
export { recomputeSdHash } from "./sd-hash";
export { presentOverChallenge } from "./present";
export type { PresentOverChallengeOptions } from "./present";
export { CredoSigner, normalizeLowS } from "./credo-signer";
export type { CredoSignerOptions } from "./credo-signer";
export { holderBindingKey, holderBindingKeyUncompressed } from "./holder-binding";
export { presentationToEnvelope } from "./presentation-envelope";
export type { PresentationToEnvelopeOptions } from "./presentation-envelope";
export { IssuerTrustError, verifyIssuerSignature, verifyIssuerTrusted } from "./issuer-trust";
export type {
  DocumentSigner,
  IssuerSignatureResult,
  IssuerTrustOptions,
  IssuerTrustResult,
} from "./issuer-trust";
