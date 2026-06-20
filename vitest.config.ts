import { fileURLToPath } from "node:url";

import { defineConfig } from "vitest/config";

const r = (p: string) => fileURLToPath(new URL(p, import.meta.url));

// Single root config (vitest 4 style). Unit + contract suites run by default; the e2e
// project is intentionally excluded — it needs a live solana-test-validator and the EUDI
// verifier container, and is run separately via `pnpm --filter @eudi/e2e test`.
export default defineConfig({
  resolve: {
    alias: {
      "@eudi/proof-core": r("./packages/proof-core/src/index.ts"),
      "@eudi/signer-mock": r("./packages/signer-mock/src/index.ts"),
      "@eudi/signer-credo": r("./packages/signer-credo/src/index.ts"),
      "@eudi/signer-contract": r("./packages/signer-contract/src/index.ts"),
      "@eudi/adapter-solana": r("./packages/adapter-solana/src/index.ts"),
      "@eudi/adapter-contract": r("./packages/adapter-contract/src/index.ts"),
      "@eudi/verifier-client": r("./packages/verifier-client/src/index.ts"),
      "@eudi/agent": r("./packages/agent/src/index.ts"),
    },
  },
  test: {
    projects: ["packages/*", "apps/*"],
    passWithNoTests: true,
  },
});
