import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import {
  createVerifierClient,
  type DcqlQuery,
  SD_JWT_VC_FORMAT,
  type VerifierClient,
} from "../src/index";

const BASE_URL = "http://localhost:8080";
const RESPONSE_URI = "http://localhost:8080/wallet/direct_post/req-123";
const NONCE = "Xq9".padEnd(43, "A");

const DCQL_QUERY: DcqlQuery = {
  credentials: [
    {
      id: "pid",
      format: SD_JWT_VC_FORMAT,
      meta: { vct_values: ["urn:eudi:pid:1"] },
      claims: [{ path: ["family_name"] }, { path: ["given_name"] }],
    },
  ],
};

function b64url(value: unknown): string {
  return Buffer.from(JSON.stringify(value)).toString("base64url");
}

/** A minimal signed-shaped request object JWT (signature unverified by the client). */
function requestObjectJwt(claims: Record<string, unknown>): string {
  return `${b64url({ alg: "ES256", typ: "oauth-authz-req+jwt" })}.${b64url(claims)}.signature`;
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

/** Stub the global `fetch` and return the mock plus a client bound to it. */
function setup(): { fetchMock: ReturnType<typeof vi.fn>; client: VerifierClient } {
  const fetchMock = vi.fn();
  vi.stubGlobal("fetch", fetchMock);
  return { fetchMock, client: createVerifierClient({ baseUrl: BASE_URL }) };
}

describe("verifier-client initiate + submit", () => {
  let fetchMock: ReturnType<typeof vi.fn>;
  let client: VerifierClient;

  beforeEach(() => {
    ({ fetchMock, client } = setup());
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("initiates a transaction with a DCQL body and parses the request object", async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse({
        transaction_id: "tx-abc",
        client_id: "https://verifier.eudi.example",
        request: requestObjectJwt({
          response_uri: RESPONSE_URI,
          state: "state-xyz",
          nonce: NONCE,
        }),
      }),
    );

    const tx = await client.initiateTransaction({ dcqlQuery: DCQL_QUERY, nonce: NONCE });

    expect(tx).toStrictEqual({
      transactionId: "tx-abc",
      clientId: "https://verifier.eudi.example",
      responseUri: RESPONSE_URI,
      state: "state-xyz",
      nonce: NONCE,
    });

    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toBe(`${BASE_URL}/ui/presentations`);
    expect(init.method).toBe("POST");
    const body = JSON.parse(init.body as string) as Record<string, unknown>;
    expect(body).toStrictEqual({
      dcql_query: DCQL_QUERY,
      nonce: NONCE,
      response_mode: "direct_post",
      jar_mode: "by_value",
    });
  });

  it("treats a missing state in the request object as undefined", async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse({
        transaction_id: "tx-abc",
        client_id: "Verifier",
        request: requestObjectJwt({ response_uri: RESPONSE_URI, nonce: NONCE }),
      }),
    );
    const tx = await client.initiateTransaction({ dcqlQuery: DCQL_QUERY, nonce: NONCE });
    expect(tx.state).toBeUndefined();
  });

  it("throws a VerifierError carrying the error code when initiate is rejected", async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse({ error: "MissingNonce" }, 400));
    await expect(
      client.initiateTransaction({ dcqlQuery: DCQL_QUERY, nonce: "" }),
    ).rejects.toMatchObject({ name: "VerifierError", status: 400, code: "MissingNonce" });
  });

  it("submits the presentation as a DCQL vp_token with the echoed state", async () => {
    fetchMock.mockResolvedValueOnce(new Response("{}", { status: 200 }));
    const tx = {
      transactionId: "tx-abc",
      clientId: "https://verifier.eudi.example",
      responseUri: RESPONSE_URI,
      state: "state-xyz",
      nonce: NONCE,
    };

    await client.submitDirectPost(tx, { pid: ["<presentation>"] });

    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toBe(RESPONSE_URI);
    expect(init.method).toBe("POST");
    const form = init.body as URLSearchParams;
    expect(form.get("state")).toBe("state-xyz");
    expect(JSON.parse(form.get("vp_token") ?? "")).toStrictEqual({ pid: ["<presentation>"] });
  });
});

describe("verifier-client poll + reachability", () => {
  let fetchMock: ReturnType<typeof vi.fn>;
  let client: VerifierClient;

  beforeEach(() => {
    ({ fetchMock, client } = setup());
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("polls past a 404 until the verifier exposes the vp_token", async () => {
    fetchMock
      .mockResolvedValueOnce(new Response(null, { status: 404 }))
      .mockResolvedValueOnce(jsonResponse({ vp_token: { pid: ["<presentation>"] } }));

    const response = await client.pollWalletResponse("tx-abc", { intervalMs: 1, timeoutMs: 1000 });

    expect(response.vpToken).toStrictEqual({ pid: ["<presentation>"] });
    expect(fetchMock).toHaveBeenCalledTimes(2);
    const [url] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toBe(`${BASE_URL}/ui/presentations/tx-abc`);
  });

  it("polls past a 400 (transaction exists but not yet submitted) until the vp_token appears", async () => {
    // v0.6.5 returns 400 (InvalidState), not 404, while a known transaction is unsubmitted.
    fetchMock
      .mockResolvedValueOnce(new Response(null, { status: 400 }))
      .mockResolvedValueOnce(jsonResponse({ vp_token: { pid: ["<presentation>"] } }));

    const response = await client.pollWalletResponse("tx-abc", { intervalMs: 1, timeoutMs: 1000 });

    expect(response.vpToken).toStrictEqual({ pid: ["<presentation>"] });
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it("rejects with a VerifierError when a 200 poll body is not valid JSON", async () => {
    fetchMock.mockResolvedValueOnce(new Response("", { status: 200 }));
    await expect(client.pollWalletResponse("tx-abc", { timeoutMs: 10 })).rejects.toMatchObject({
      name: "VerifierError",
      status: 200,
    });
  });

  it("rejects with a VerifierError when the polled response carries an OAuth error", async () => {
    fetchMock.mockResolvedValueOnce(jsonResponse({ error: "access_denied" }));
    await expect(client.pollWalletResponse("tx-abc", { timeoutMs: 10 })).rejects.toMatchObject({
      name: "VerifierError",
      code: "access_denied",
    });
  });

  it("reports reachable when the verifier answers any HTTP status", async () => {
    fetchMock.mockResolvedValueOnce(new Response(null, { status: 404 }));
    expect(await client.isReachable()).toBe(true);
  });

  it("reports unreachable when fetch rejects with a network error", async () => {
    fetchMock.mockRejectedValueOnce(new TypeError("fetch failed"));
    expect(await client.isReachable()).toBe(false);
  });
});
