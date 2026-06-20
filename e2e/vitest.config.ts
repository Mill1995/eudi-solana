import { defineConfig } from "vitest/config";

// The e2e suite runs separately from the fast gate (`pnpm --filter @eudi/e2e test`) against a
// live solana-test-validator, so it has its OWN config rather than being a root project. Cross
// `@eudi/*` packages resolve via pnpm workspace symlinks (declared deps), not aliases. Timeouts
// are generous because airdrop + confirmation round-trips to a real validator are slow.
export default defineConfig({
  test: {
    include: ["test/**/*.e2e.spec.ts"],
    testTimeout: 60_000,
    hookTimeout: 60_000,
  },
});
