import { createHash } from "node:crypto";

import { deriveCommitment, type ProofEnvelope } from "@eudi/proof-core";
import { p256 } from "@noble/curves/nist.js";

/** A Solana action the policy agent may execute. */
export interface AgentAction {
  readonly id: string;
  readonly valueLamports: number;
  readonly recipient: string;
}

/** A human-sanction proof bound to a specific agent action. */
export interface HumanSanction {
  readonly envelope: ProofEnvelope;
  readonly freshnessRandom: Uint8Array;
  readonly expiry: number;
}

/** Why a high-value action was refused. */
export type SanctionRejection =
  | "missing-sanction"
  | "signature-invalid"
  | "commitment-mismatch"
  | "expired";

/** The policy agent's decision for one action. */
export type PolicyDecision =
  | { readonly outcome: "proceed"; readonly mode: "autonomous" | "human-authorized" }
  | { readonly outcome: "refuse"; readonly reason: SanctionRejection };

/** Inputs to {@link evaluate}. */
export interface PolicyContext {
  readonly agentPubkey: Uint8Array;
  readonly thresholdLamports: number;
  readonly now: number;
}

const FIELD_BYTES = 32;

/**
 * Derive the 32-byte action tag fed into the binding commitment.
 *
 * @param action - the agent action to tag.
 * @returns a 32-byte SHA-256 digest of the canonical action encoding.
 */
export function actionTag(action: AgentAction): Uint8Array {
  const canonical = `${action.id}|${action.valueLamports}|${action.recipient}`;
  return Uint8Array.from(createHash("sha256").update(canonical).digest());
}

function requireFixed(name: string, bytes: Uint8Array): void {
  if (bytes.length !== FIELD_BYTES) {
    throw new RangeError(`${name} must be ${FIELD_BYTES} bytes, got ${bytes.length}`);
  }
}

function extractSignedNonce(rawMessage: Uint8Array): string | null {
  const text = new TextDecoder().decode(rawMessage);
  if (!text.includes(".")) {
    return text;
  }
  const payloadB64 = text.split(".")[1];
  if (payloadB64 === undefined) {
    return null;
  }
  try {
    const payload = JSON.parse(Buffer.from(payloadB64, "base64url").toString("utf8")) as {
      nonce?: string;
    };
    return payload.nonce ?? null;
  } catch {
    return null;
  }
}

function messageNonceMatches(rawMessage: Uint8Array, commitment: string): boolean {
  return extractSignedNonce(rawMessage) === commitment;
}

function verifySanctionBinding(
  action: AgentAction,
  sanction: HumanSanction,
  ctx: PolicyContext,
): SanctionRejection | null {
  requireFixed("agentPubkey", ctx.agentPubkey);
  requireFixed("freshnessRandom", sanction.freshnessRandom);

  if (ctx.now >= sanction.expiry) {
    return "expired";
  }

  const commitment = deriveCommitment({
    solanaPubkey: ctx.agentPubkey,
    actionTag: actionTag(action),
    freshnessRandom: sanction.freshnessRandom,
    expiry: sanction.expiry,
  });

  const { envelope } = sanction;
  if (
    !p256.verify(envelope.signature, envelope.rawMessage, envelope.pubkeyCompressed, {
      prehash: true,
      lowS: true,
      format: "compact",
    })
  ) {
    return "signature-invalid";
  }

  if (!messageNonceMatches(envelope.rawMessage, commitment)) {
    return "commitment-mismatch";
  }

  return null;
}

/**
 * Decide whether an agent action may proceed: below-threshold actions run autonomously;
 * above-threshold actions require a valid bound human-sanction proof.
 *
 * @param action - the proposed action.
 * @param sanction - an optional human-sanction proof.
 * @param ctx - the agent pubkey, value threshold, and evaluation clock.
 * @returns a proceed/refuse decision with mode or a specific rejection reason.
 */
export function evaluate(
  action: AgentAction,
  sanction: HumanSanction | undefined,
  ctx: PolicyContext,
): PolicyDecision {
  if (action.valueLamports <= ctx.thresholdLamports) {
    return { outcome: "proceed", mode: "autonomous" };
  }

  if (sanction === undefined) {
    return { outcome: "refuse", reason: "missing-sanction" };
  }

  const rejection = verifySanctionBinding(action, sanction, ctx);
  if (rejection !== null) {
    return { outcome: "refuse", reason: rejection };
  }

  return { outcome: "proceed", mode: "human-authorized" };
}
