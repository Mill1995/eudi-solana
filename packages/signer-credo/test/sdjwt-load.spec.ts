import { readFileSync } from "node:fs";

import { SdJwtVcRecord } from "@credo-ts/core";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { type CredoHolder, createCredoHolder } from "../src/credo-holder";

/**
 * Fixture captured ONCE from the live EU reference issuer (issuer.eudiw.dev) via
 * scripts/capture-eudi-fixture.ts. Holds a real `dc+sd-jwt` PID/EHIC credential whose `cnf` binds a
 * deterministic P-256 device key (derived from `holderSeed`), so the credential stays presentable
 * offline. See plans/phase-1-tracer-bullet.md P1-T03.
 */
interface EudiFixture {
  readonly holderSeed: string;
  readonly credentialConfigurationId: string;
  readonly vct: string;
  readonly compact: string;
}

const FIXTURE_URL = new URL("./fixtures/eudi-sdjwt-vc.json", import.meta.url);
/** The vct values issuer.eudiw.dev assigns to its SD-JWT VC PID and EHIC credentials. */
const EUDI_VCTS = ["urn:eudi:pid:1", "urn:eudi:ehic:1"] as const;

function loadFixture(): EudiFixture {
  return JSON.parse(readFileSync(FIXTURE_URL, "utf8")) as EudiFixture;
}

describe("Holder loads a real EU SD-JWT VC bound to its device key (P1-T03)", () => {
  const fixture = loadFixture();
  let holder: CredoHolder;

  beforeEach(async () => {
    holder = await createCredoHolder({
      deviceKeySeed: new TextEncoder().encode(fixture.holderSeed),
    });
  });

  afterEach(async () => {
    await holder.shutdown();
  });

  it("is a real EUDI dc+sd-jwt PID/EHIC credential", () => {
    const sdJwtVc = holder.agent.sdJwtVc.fromCompact(fixture.compact);
    expect(sdJwtVc.header["typ"]).toBe("dc+sd-jwt");
    expect(EUDI_VCTS).toContain(fixture.vct);
    expect(sdJwtVc.payload.vct).toBe(fixture.vct);
  });

  it("binds its cnf to the holder's P-256 device key", () => {
    const sdJwtVc = holder.agent.sdJwtVc.fromCompact(fixture.compact);
    const binding = sdJwtVc.holder;
    if (binding?.method !== "jwk") throw new Error("expected a jwk holder binding (cnf.jwk)");
    const cnf = binding.jwk.toJson();
    const device = holder.publicJwk.toJson();
    if (cnf.kty !== "EC" || device.kty !== "EC") throw new Error("expected EC (P-256) holder keys");
    expect(cnf.crv).toBe(device.crv);
    expect(cnf.x).toBe(device.x);
    expect(cnf.y).toBe(device.y);
  });

  it("stores the credential and retrieves it by id", async () => {
    const sdJwtVc = holder.agent.sdJwtVc.fromCompact(fixture.compact);
    sdJwtVc.kmsKeyId = holder.keyId;
    const stored = await holder.agent.sdJwtVc.store({ record: SdJwtVcRecord.fromSdJwtVc(sdJwtVc) });
    const retrieved = await holder.agent.sdJwtVc.getById(stored.id);
    expect(retrieved.encoded).toBe(fixture.compact);
    expect(retrieved.credentialInstances[0]?.kmsKeyId).toBe(holder.keyId);
  });
});
