// Register the native Askar backend BEFORE @credo-ts/askar is evaluated (see register-askar.ts).
// reflect-metadata is loaded by @credo-ts/core's entry, so it is not imported here.
import "./register-askar";

import { AskarModule, transformSeedToPrivateJwk } from "@credo-ts/askar";
import { Agent, Kms } from "@credo-ts/core";
import { agentDependencies } from "@credo-ts/node";
import { askar } from "@openwallet-foundation/askar-nodejs";

/** Options for {@link createCredoHolder}. */
export interface CredoHolderOptions {
  /**
   * 32-byte seed for a DETERMINISTIC P-256 device key. When given, the same key (and `cnf`) is
   * reproduced on every run — required to re-create the holder that a captured SD-JWT VC fixture is
   * bound to. Omit for a fresh random key.
   */
  readonly deviceKeySeed?: Uint8Array;
}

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

/** Create (random) or import (deterministic, from a seed) the P-256 device key. */
function createDeviceKey(agent: Agent, deviceKeySeed?: Uint8Array) {
  if (deviceKeySeed) {
    const { privateJwk } = transformSeedToPrivateJwk({
      seed: deviceKeySeed,
      type: { kty: "EC", crv: "P-256" },
    });
    return agent.kms.importKey({ privateJwk });
  }
  return agent.kms.createKey({ type: { kty: "EC", crv: "P-256" } });
}

/**
 * Create and initialize a Credo holder with a P-256 device key.
 *
 * @param options - Pass `deviceKeySeed` to reproduce a specific key (e.g. the one a captured
 *   SD-JWT VC fixture's `cnf` is bound to); omit for a fresh random key.
 * @returns The initialized {@link CredoHolder}; call `shutdown()` when done.
 */
export async function createCredoHolder(options: CredoHolderOptions = {}): Promise<CredoHolder> {
  const agent = new Agent({
    dependencies: agentDependencies,
    modules: { askar: inMemoryAskar() },
  });
  await agent.initialize();

  const created = await createDeviceKey(agent, options.deviceKeySeed);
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
