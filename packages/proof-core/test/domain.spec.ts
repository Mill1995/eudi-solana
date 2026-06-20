import { describe, expect, it } from "vitest";

import { DOMAIN_SEPARATOR } from "../src/domain/commitment";

// Scaffold-level guard: the domain separator is the one constant that MUST match the
// on-chain Rust side byte-for-byte. The full commitment derivation + cross-language
// known-answer vectors arrive test-first in Phase 0 (P0-T05).
describe("binding commitment domain", () => {
  it("uses the agreed domain separator", () => {
    expect(DOMAIN_SEPARATOR).toBe("SOLANA-EUDI-BIND-v1");
  });
});
