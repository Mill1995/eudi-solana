import { X509Certificate } from "node:crypto";

/**
 * Reconciliation probe for the EUDI PID issuer's SD-JWT VC `iss` vs DS-cert SAN
 * ([ISSUE-0003] / docs/upstream/eudi-issuer-san-iss-mismatch.md). Run on a machine with network
 * (NOT the CC sandbox):
 *
 *   pnpm exec tsx packages/signer-credo/scripts/probe-eudi-issuer.ts
 *   # or pass explicit hosts: ... probe-eudi-issuer.ts https://issuer.eudiw.dev
 *
 * For each host it fetches `.well-known/jwt-vc-issuer` (the SD-JWT VC issuer metadata: the `issuer`
 * identity + signing keys, incl. their `x5c` chains) and `.well-known/openid-credential-issuer` (the
 * `credential_issuer` identifier), decodes the leaf certificate's SANs, and reports whether the host
 * of `issuer` appears in the leaf's `dNSName` SANs — the check a conformant wallet/verifier enforces.
 *
 * Decisive outcome:
 *   - if `issuer.eudiw.dev` advertises an `issuer` whose host IS in its leaf SAN → the front-end now
 *     points at a consistent backend → the report is non-reproducible, do NOT file (resolve as such);
 *   - if it still advertises a mismatched `issuer` (host absent from the leaf SAN) → confirmed bug on
 *     that deployment → file, citing this output + the captured credential.
 */

const DEFAULT_HOSTS = [
  "https://issuer.eudiw.dev",
  "https://issuer-backend.eudiw.dev",
  "https://backend.issuer.eudiw.dev",
];

interface LeafInfo {
  readonly cn: string;
  readonly dnsSans: readonly string[];
  readonly uriSans: readonly string[];
  readonly validFrom: string;
  readonly validTo: string;
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function hostOf(value: string): string | undefined {
  try {
    return new URL(value).host;
  } catch {
    return undefined;
  }
}

function leafInfo(x5cLeafBase64: string): LeafInfo {
  const cert = new X509Certificate(Buffer.from(x5cLeafBase64, "base64"));
  const sanEntries = (cert.subjectAltName ?? "").split(",").map((s) => s.trim());
  return {
    cn: cert.subject.replaceAll("\n", "; "),
    dnsSans: sanEntries.filter((s) => s.startsWith("DNS:")).map((s) => s.slice(4)),
    uriSans: sanEntries.filter((s) => s.startsWith("URI:")).map((s) => s.slice(4)),
    validFrom: cert.validFrom,
    validTo: cert.validTo,
  };
}

/** Fetch a `.well-known` doc and parse it as JSON or, failing that, as a signed-metadata JWT payload. */
async function fetchMetadata(url: string): Promise<Record<string, unknown>> {
  const res = await fetch(url, { headers: { accept: "application/json, application/jwt;q=0.9" } });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  const body = (await res.text()).trim();
  try {
    return JSON.parse(body) as Record<string, unknown>;
  } catch {
    const parts = body.split(".");
    if (parts.length === 3 && parts[1] !== undefined) {
      return JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8")) as Record<
        string,
        unknown
      >;
    }
    throw new Error("response is neither JSON nor a compact JWS");
  }
}

function x5cChainsOf(meta: Record<string, unknown>): string[][] {
  const jwks = meta["jwks"] as { keys?: Array<{ x5c?: string[] }> } | undefined;
  return (jwks?.keys ?? []).map((k) => k.x5c ?? []).filter((chain) => chain.length > 0);
}

/** Describe one leaf certificate + the iss-vs-SAN verdict, as report lines. */
function describeLeaf(leaf: string, issuer: string, issuerHost: string | undefined): string[] {
  const info = leafInfo(leaf);
  const matched =
    (issuerHost !== undefined && info.dnsSans.includes(issuerHost)) ||
    info.uriSans.includes(issuer);
  return [
    `  leaf ${info.cn}`,
    `       dNSName SAN(s) = ${info.dnsSans.join(", ") || "(none)"}`,
    ...(info.uriSans.length > 0 ? [`       URI SAN(s)     = ${info.uriSans.join(", ")}`] : []),
    `       validity       = ${info.validFrom} ... ${info.validTo}`,
    `       VERDICT        = ${matched ? "MATCH (iss host in a SAN)" : "MISMATCH (iss host in NO SAN)"}`,
  ];
}

async function probeJwtVcIssuer(host: string): Promise<string[]> {
  try {
    const meta = await fetchMetadata(`${host}/.well-known/jwt-vc-issuer`);
    const issuerRaw = meta["issuer"];
    const issuer = typeof issuerRaw === "string" ? issuerRaw : "(missing)";
    const issuerHost = hostOf(issuer);
    const chains = x5cChainsOf(meta);
    const lines = [`  jwt-vc-issuer.issuer = ${issuer}`];
    if (chains.length === 0) {
      lines.push("  (no x5c in jwks — issuer key resolves via JWKS, not a leaf cert)");
      return lines;
    }
    for (const chain of chains) {
      const leaf = chain[0];
      if (leaf !== undefined) lines.push(...describeLeaf(leaf, issuer, issuerHost));
    }
    return lines;
  } catch (error) {
    return [`  jwt-vc-issuer: unreachable/unparsable (${errorMessage(error)})`];
  }
}

async function probeCredentialIssuer(host: string): Promise<string[]> {
  try {
    const meta = await fetchMetadata(`${host}/.well-known/openid-credential-issuer`);
    const ci = meta["credential_issuer"];
    return [
      `  openid-credential-issuer.credential_issuer = ${typeof ci === "string" ? ci : "(missing)"}`,
    ];
  } catch (error) {
    return [`  openid-credential-issuer: unreachable/unparsable (${errorMessage(error)})`];
  }
}

async function probeHost(host: string): Promise<string> {
  const [vcIssuer, credentialIssuer] = await Promise.all([
    probeJwtVcIssuer(host),
    probeCredentialIssuer(host),
  ]);
  return [`\n=== ${host} ===`, ...vcIssuer, ...credentialIssuer].join("\n");
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const hosts = args.length > 0 ? args : DEFAULT_HOSTS;
  const blocks = await Promise.all(hosts.map((host) => probeHost(host)));
  console.log(blocks.join("\n"));
  console.log(
    "\nReconciliation: a MATCH on https://issuer.eudiw.dev means the report is non-reproducible " +
      "(do not file); a MISMATCH there confirms the bug on that deployment (file, citing this output).",
  );
}

await main();
