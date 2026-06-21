// Register the native Askar backend BEFORE @credo-ts/askar is evaluated (see register-askar.ts).
// reflect-metadata is loaded by @credo-ts/core's entry, so it is not imported here.
import "./register-askar";

import { AskarModule } from "@credo-ts/askar";
import { Agent, Kms } from "@credo-ts/core";
import { agentDependencies } from "@credo-ts/node";
import { askar } from "@openwallet-foundation/askar-nodejs";

/**
 * A Credo wallet holding exactly one P-256 (secp256r1) device key — the real EUDI-shaped signer
 * that replaces the Phase-0 hand-rolled mock. It surfaces the device key in both SEC1 encodings
 * the {@link ProofEnvelope} needs and exposes the raw signing handle.
 */
export interface CredoHolder {
  /** The initialized Credo agent (used by later tasks to issue/present SD-JWT VCs). */
  readonly agent: Agent;
  /** KMS identifier of the device key, passed to `agent.kms.sign`. */
  readonly keyId: string;
  /** The device key as a Credo {@link Kms.PublicJwk}, e.g. for SD-JWT VC `cnf` holder binding. */
  readonly publicJwk: Kms.PublicJwk;
  /** 33-byte SEC1 compressed point — the Solana secp256r1 precompile input. */
  readonly publicKeyCompressed: Uint8Array;
  /** 64-byte uncompressed point without the `0x04` prefix — the EVM input. */
  readonly publicKeyUncompressed: Uint8Array;
  /** ES256-sign raw bytes with the device key, returning the 64-byte `r || s` signature. */
  sign(data: Uint8Array): Promise<Uint8Array>;
  /** Tear the agent down (closes the in-memory store). */
  shutdown(): Promise<void>;
}

/** In-memory wallet config — the device key never leaves the process; tests need no persistence. */
function inMemoryAskar(): AskarModule {
  return new AskarModule({
    askar,
    store: {
      id: "eudi-holder-wallet",
      key: "eudi-holder-insecure-test-key",
      database: { type: "sqlite", config: { inMemory: true } },
    },
  });
}

/**
 * Create and initialize a Credo holder with a fresh P-256 device key.
 *
 * @returns The initialized {@link CredoHolder}; call `shutdown()` when done.
 */
export async function createCredoHolder(): Promise<CredoHolder> {
  const agent = new Agent({
    dependencies: agentDependencies,
    modules: { askar: inMemoryAskar() },
  });
  await agent.initialize();

  const created = await agent.kms.createKey({ type: { kty: "EC", crv: "P-256" } });
  const publicJwk = Kms.PublicJwk.fromPublicJwk(created.publicJwk);
  const publicKeyCompressed = publicJwk.compressedPublicKey.publicKey;
  const publicKeyUncompressed = publicJwk.publicKey.publicKey.slice(1);

  return {
    agent,
    keyId: created.keyId,
    publicJwk,
    publicKeyCompressed,
    publicKeyUncompressed,
    async sign(data: Uint8Array): Promise<Uint8Array> {
      const { signature } = await agent.kms.sign({
        keyId: created.keyId,
        algorithm: "ES256",
        data,
      });
      return signature;
    },
    async shutdown(): Promise<void> {
      await agent.shutdown();
    },
  };
}
