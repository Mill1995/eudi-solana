/**
 * Thin typed client for the self-hosted EUDI verifier
 * (`eudi-srv-web-verifier-endpoint-23220-4-kt`, pinned at v0.6.5) over its OpenID4VP 1.0 / DCQL
 * REST API. It drives the three relying-party stages so a test (or the agent) can present an
 * SD-JWT VC bound to a Solana action:
 *
 *   1. {@link VerifierClient.initiateTransaction} — `POST /ui/presentations` with our binding
 *      commitment as the OpenID4VP `nonce`; returns a `transaction_id`, the effective `client_id`
 *      (the `aud` the holder must echo), and a signed request object with the `response_uri`.
 *   2. {@link VerifierClient.submitDirectPost} — `POST /wallet/direct_post/{requestId}` with the
 *      compact SD-JWT VC presentation as the DCQL-shaped `vp_token`.
 *   3. {@link VerifierClient.pollWalletResponse} — `GET /ui/presentations/{transactionId}` until the
 *      validated `vp_token` appears (a 200 means full SD-JWT validation incl. `sd_hash` ran — ADR-0006).
 *
 * Crypto-free by design: the binding commitment is computed upstream (`@eudi/proof-core`) and the
 * KB-JWT is signed by the holder (`@eudi/signer-credo`); this package only shapes HTTP. It decodes
 * — but does NOT verify — the verifier's signed request object to learn the `response_uri` and the
 * `state` to echo, which is acceptable because the PoC owns the verifier it talks to.
 *
 * The API contract is verified against the v0.6.5 source (`InitTransaction.kt` / `WalletApi.kt` /
 * `GetWalletResponse.kt`); see `docs/protocol/verifier-flow.md`.
 */

/** SD-JWT VC credential format string in OpenID4VP 1.0 (was `vc+sd-jwt` pre-1.0). */
export const SD_JWT_VC_FORMAT = "dc+sd-jwt" as const;

const INIT_TRANSACTION_PATH = "/ui/presentations";
const POLL_PATH = "/ui/presentations";
const DEFAULT_POLL_TIMEOUT_MS = 30_000;
const DEFAULT_POLL_INTERVAL_MS = 500;

/** A single DCQL claims query — a path into the credential (e.g. `["family_name"]`). */
export interface DcqlClaimQuery {
  readonly path: readonly string[];
}

/** A DCQL credential query selecting an SD-JWT VC by `vct` and optionally constraining claims. */
export interface DcqlCredentialQuery {
  readonly id: string;
  readonly format: typeof SD_JWT_VC_FORMAT;
  readonly meta: { readonly vct_values: readonly string[] };
  readonly claims?: readonly DcqlClaimQuery[];
}

/** A DCQL query (OpenID4VP 1.0) — the `dcql_query` field of the init request. */
export interface DcqlQuery {
  readonly credentials: readonly DcqlCredentialQuery[];
}

/** Inputs to {@link VerifierClient.initiateTransaction}. */
export interface InitiateTransactionInput {
  readonly dcqlQuery: DcqlQuery;
  /** The 43-char base64url-nopad binding commitment — copied verbatim into the OpenID4VP `nonce`. */
  readonly nonce: string;
}

/** A started presentation transaction, as the relying party needs to drive the rest of the flow. */
export interface InitiatedTransaction {
  /** The poll key for {@link VerifierClient.pollWalletResponse}. */
  readonly transactionId: string;
  /** The verifier's effective `client_id` — the value the holder's KB-JWT `aud` must equal. */
  readonly clientId: string;
  /** Absolute URL the wallet `direct_post`s its response to (from the signed request object). */
  readonly responseUri: string;
  /** `state` to echo on submit, when the verifier issued one. */
  readonly state: string | undefined;
  /** The `nonce` the verifier embedded in the request object (equals the input nonce). */
  readonly nonce: string;
}

/** A `vp_token` shaped for DCQL: keyed by credential-query id, each an array of presentations. */
export type VpToken = Readonly<Record<string, readonly string[]>>;

/** The verified wallet response polled from the verifier. */
export interface WalletResponse {
  readonly vpToken: VpToken;
}

/** Tuning for {@link VerifierClient.pollWalletResponse}. */
export interface PollOptions {
  readonly timeoutMs?: number;
  readonly intervalMs?: number;
}

/** Configuration for {@link createVerifierClient}. */
export interface VerifierClientConfig {
  /** Base URL of the verifier, e.g. `http://localhost:8080`. */
  readonly baseUrl: string;
}

/** The relying-party-facing verifier API. */
export interface VerifierClient {
  /** Liveness probe — true if the verifier answers any HTTP status, false on a network error. */
  isReachable(): Promise<boolean>;
  initiateTransaction(input: InitiateTransactionInput): Promise<InitiatedTransaction>;
  submitDirectPost(transaction: InitiatedTransaction, vpToken: VpToken): Promise<void>;
  pollWalletResponse(transactionId: string, options?: PollOptions): Promise<WalletResponse>;
}

/** A non-2xx (or malformed) verifier response, carrying the parsed `error` code when present. */
export class VerifierError extends Error {
  readonly status: number;
  readonly code: string | undefined;

  constructor(message: string, status: number, code?: string) {
    super(message);
    this.name = "VerifierError";
    this.status = status;
    this.code = code;
  }
}

function requireString(source: Record<string, unknown>, key: string, context: string): string {
  const value = source[key];
  if (typeof value !== "string" || value === "") {
    throw new VerifierError(`verifier ${context} is missing a string '${key}'`, 0);
  }
  return value;
}

/** Decode (without verifying) a compact JWS payload into its claims object. */
function decodeJwtClaims(jwt: string): Record<string, unknown> {
  const payload = jwt.split(".")[1];
  if (payload === undefined) {
    throw new VerifierError("verifier request object is not a compact JWS", 0);
  }
  return JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) as Record<string, unknown>;
}

async function readErrorCode(response: Response): Promise<string | undefined> {
  try {
    const body = (await response.json()) as Record<string, unknown>;
    const error = body["error"];
    return typeof error === "string" ? error : undefined;
  } catch {
    return undefined;
  }
}

async function parseJsonObject(
  response: Response,
  context: string,
): Promise<Record<string, unknown>> {
  let body: unknown;
  try {
    body = await response.json();
  } catch {
    throw new VerifierError(`verifier ${context} was not valid JSON`, response.status);
  }
  if (typeof body !== "object" || body === null) {
    throw new VerifierError(`verifier ${context} was not a JSON object`, response.status);
  }
  return body as Record<string, unknown>;
}

const sleep = (ms: number): Promise<void> =>
  new Promise((resolve) => {
    setTimeout(resolve, ms);
  });

function asVpToken(value: unknown): VpToken {
  if (typeof value !== "object" || value === null) {
    throw new VerifierError("wallet response has no vp_token object", 200);
  }
  return value as VpToken;
}

/**
 * Classify one poll response: the validated {@link WalletResponse} once the wallet has submitted,
 * the sentinel `"retry"` while the verifier still returns 404, or a thrown {@link VerifierError} on
 * a rejection (an `error` claim) or an unexpected status.
 */
async function classifyPoll(response: Response): Promise<WalletResponse | "retry"> {
  if (response.ok) {
    const body = await parseJsonObject(response, "wallet response");
    const error = body["error"];
    if (typeof error === "string") {
      throw new VerifierError(`verifier rejected the presentation: ${error}`, 200, error);
    }
    return { vpToken: asVpToken(body["vp_token"]) };
  }
  // While the wallet has not posted yet the verifier returns 400 (InvalidState — the transaction
  // exists but is not in `Submitted` state) or 404 (NotFound — not yet known); both mean "not ready",
  // so poll on with backoff. A verifier-side rejection instead arrives as a 200 carrying an `error`
  // claim (handled above). Verified against v0.6.5 GetWalletResponse.kt / VerifierApi.kt.
  if (response.status === 400 || response.status === 404) {
    return "retry";
  }
  throw new VerifierError(
    `poll wallet response failed (HTTP ${response.status})`,
    response.status,
    await readErrorCode(response),
  );
}

/**
 * Create a {@link VerifierClient} bound to a verifier base URL. Uses the Node 22 global `fetch`;
 * tests stub it at the global to exercise request shaping and response parsing offline.
 *
 * @param config - The verifier base URL.
 * @returns A client driving the three OpenID4VP relying-party stages.
 */
export function createVerifierClient(config: VerifierClientConfig): VerifierClient {
  const base = config.baseUrl.replace(/\/+$/u, "");

  async function isReachable(): Promise<boolean> {
    try {
      await fetch(base, { method: "GET" });
      return true;
    } catch {
      return false;
    }
  }

  async function initiateTransaction(
    input: InitiateTransactionInput,
  ): Promise<InitiatedTransaction> {
    const response = await fetch(`${base}${INIT_TRANSACTION_PATH}`, {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json" },
      body: JSON.stringify({
        dcql_query: input.dcqlQuery,
        nonce: input.nonce,
        response_mode: "direct_post",
        jar_mode: "by_value",
      }),
    });
    if (!response.ok) {
      throw new VerifierError(
        `initiate transaction failed (HTTP ${response.status})`,
        response.status,
        await readErrorCode(response),
      );
    }
    const body = await parseJsonObject(response, "init response");
    const requestObject = decodeJwtClaims(requireString(body, "request", "init response"));
    const state = requestObject["state"];
    return {
      transactionId: requireString(body, "transaction_id", "init response"),
      clientId: requireString(body, "client_id", "init response"),
      responseUri: requireString(requestObject, "response_uri", "request object"),
      state: typeof state === "string" ? state : undefined,
      nonce: requireString(requestObject, "nonce", "request object"),
    };
  }

  async function submitDirectPost(
    transaction: InitiatedTransaction,
    vpToken: VpToken,
  ): Promise<void> {
    const form = new URLSearchParams();
    if (transaction.state !== undefined) {
      form.set("state", transaction.state);
    }
    form.set("vp_token", JSON.stringify(vpToken));
    const response = await fetch(transaction.responseUri, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: form,
    });
    if (!response.ok) {
      throw new VerifierError(
        `wallet direct_post failed (HTTP ${response.status})`,
        response.status,
        await readErrorCode(response),
      );
    }
  }

  async function pollWalletResponse(
    transactionId: string,
    options: PollOptions = {},
  ): Promise<WalletResponse> {
    const timeoutMs = options.timeoutMs ?? DEFAULT_POLL_TIMEOUT_MS;
    const intervalMs = options.intervalMs ?? DEFAULT_POLL_INTERVAL_MS;
    const deadline = Date.now() + timeoutMs;
    const url = `${base}${POLL_PATH}/${encodeURIComponent(transactionId)}`;
    // Sequential polling with backoff is the intended shape: each iteration depends on the previous
    // result plus a delay, so the serial awaits are deliberate (no-await-in-loop does not apply).
    /* eslint-disable no-await-in-loop */
    for (;;) {
      const response = await fetch(url, { method: "GET", headers: { accept: "application/json" } });
      const result = await classifyPoll(response);
      if (result !== "retry") {
        return result;
      }
      if (Date.now() >= deadline) {
        throw new VerifierError(
          `timed out after ${timeoutMs}ms waiting for the wallet response`,
          404,
        );
      }
      await sleep(intervalMs);
    }
    /* eslint-enable no-await-in-loop */
  }

  return { isReachable, initiateTransaction, submitDirectPost, pollWalletResponse };
}
