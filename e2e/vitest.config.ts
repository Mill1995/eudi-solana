import { defineConfig } from "vitest/config";

// The e2e suite runs separately from the fast gate (`pnpm --filter @eudi/e2e test`) against a
// live solana-test-validator, so it has its OWN config rather than being a root project. Cross
// `@eudi/*` packages resolve via pnpm workspace symlinks (declared deps), not aliases. Timeouts
// are generous because airdrop + confirmation round-trips to a real validator are slow.
export default defineConfig({
  test: {
    // `*.e2e.spec.ts` need the live validator/verifier; `*.spec.ts` are validator-free unit specs for
    // the e2e's own builders (e.g. gate-tx.spec.ts) — both run under `pnpm --filter @eudi/e2e test`.
    include: ["test/**/*.spec.ts"],
    // The e2e files share one validator + the singleton trusted-issuer registry, so run them
    // sequentially — parallel files would race on init_issuer_registry / airdrops.
    fileParallelism: false,
    testTimeout: 60_000,
    hookTimeout: 60_000,
  },
});
