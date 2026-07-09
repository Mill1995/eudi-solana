/**
 * The shape and matrix of the EUDI Inspector SD-JWT VC test vectors, kept separate from the Credo
 * minting logic in `gen-inspector-fixtures.ts`. `buildSpecs` turns the minted compact artifacts into
 * the committed fixture objects (id, kind, description, compact, context, expected check outcomes).
 */

export type Jwk = Record<string, unknown>;
export type CheckOutcome = "pass" | "fail" | "skip";

export interface VerifyExpectation {
  readonly issuerSignature: CheckOutcome;
  readonly keyBindingSignature: CheckOutcome;
  readonly sdHash: CheckOutcome;
  readonly temporal: CheckOutcome;
  readonly audience: CheckOutcome;
  readonly nonce: CheckOutcome;
}

export interface Temporal {
  readonly iat: number;
  readonly nbf: number;
  readonly exp: number;
}

export interface FixtureContext {
  readonly verificationTimeSeconds: number;
  readonly issuerPublicJwk: Jwk;
  readonly holderPublicJwk: Jwk;
  readonly expectedAudience?: string;
  readonly expectedNonce?: string;
}

export interface SdJwtSpec {
  readonly id: string;
  readonly kind: "sd-jwt-vc-issuance" | "sd-jwt-vc-presentation";
  readonly description: string;
  readonly compact: string;
  readonly context: FixtureContext;
  readonly expect: VerifyExpectation;
}

/** The minted compact artifacts plus the contexts a verifier reproduces the checks against. */
export interface Artifacts {
  readonly goodIssuance: string;
  readonly tamperedIssuance: string;
  readonly expiredIssuance: string;
  readonly goodPresentation: string;
  readonly sdHashMismatch: string;
  readonly wrongAud: string;
  readonly wrongNonce: string;
  readonly context: FixtureContext;
  readonly presContext: FixtureContext;
}

const SKIP_KB = {
  keyBindingSignature: "skip",
  sdHash: "skip",
  audience: "skip",
  nonce: "skip",
} as const;
const PRESENT_ALL_PASS = {
  issuerSignature: "pass",
  keyBindingSignature: "pass",
  sdHash: "pass",
  temporal: "pass",
  audience: "pass",
  nonce: "pass",
} as const;

function issuanceExpect(issuerSignature: CheckOutcome, temporal: CheckOutcome): VerifyExpectation {
  return { issuerSignature, temporal, ...SKIP_KB };
}

function presentationExpect(overrides: Partial<VerifyExpectation> = {}): VerifyExpectation {
  return { ...PRESENT_ALL_PASS, ...overrides };
}

export function buildSpecs(a: Artifacts): readonly SdJwtSpec[] {
  return [
    {
      id: "good-issuance",
      kind: "sd-jwt-vc-issuance",
      description:
        "Valid issuer-signed PID SD-JWT VC with all disclosures; decodes cleanly and passes issuer signature + temporal.",
      compact: a.goodIssuance,
      context: a.context,
      expect: issuanceExpect("pass", "pass"),
    },
    {
      id: "bad-tampered-issuer-sig",
      kind: "sd-jwt-vc-issuance",
      description:
        "Good issuance with one byte flipped in the issuer JWT signature — issuer signature check fails, nothing else.",
      compact: a.tamperedIssuance,
      context: a.context,
      expect: issuanceExpect("fail", "pass"),
    },
    {
      id: "bad-expired",
      kind: "sd-jwt-vc-issuance",
      description:
        "Issuer-signed PID whose exp is one hour before the verification time — temporal check fails, signature valid.",
      compact: a.expiredIssuance,
      context: a.context,
      expect: issuanceExpect("pass", "fail"),
    },
    {
      id: "good-presentation",
      kind: "sd-jwt-vc-presentation",
      description:
        "Full presentation with KB-JWT over the good issuance, bound to the expected aud + nonce — every check passes.",
      compact: a.goodPresentation,
      context: a.presContext,
      expect: presentationExpect(),
    },
    {
      id: "bad-sd-hash-mismatch",
      kind: "sd-jwt-vc-presentation",
      description:
        "Good presentation with one disclosure removed after signing — the KB-JWT sd_hash no longer matches the shown set.",
      compact: a.sdHashMismatch,
      context: a.presContext,
      expect: presentationExpect({ sdHash: "fail" }),
    },
    {
      id: "bad-wrong-aud",
      kind: "sd-jwt-vc-presentation",
      description:
        "Presentation whose KB-JWT aud is a different verifier than the one checking it — audience check fails.",
      compact: a.wrongAud,
      context: a.presContext,
      expect: presentationExpect({ audience: "fail" }),
    },
    {
      id: "bad-wrong-nonce",
      kind: "sd-jwt-vc-presentation",
      description:
        "Presentation whose KB-JWT nonce is not the challenge the verifier issued — nonce check fails.",
      compact: a.wrongNonce,
      context: a.presContext,
      expect: presentationExpect({ nonce: "fail" }),
    },
  ];
}
