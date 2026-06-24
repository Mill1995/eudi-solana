import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

import { credentialAttestationInputs } from "@eudi/agent";
import type { AttestationInputs } from "@eudi/agent";
import {
  Connection,
  Keypair,
  PublicKey,
  sendAndConfirmTransaction,
  Transaction,
  type TransactionInstruction,
} from "@solana/web3.js";

import {
  buildAddTrustedIssuerInstruction,
  buildAttestHolderInstruction,
  buildInitIssuerRegistryInstruction,
  deriveHolderBindingPda,
  deriveIssuerAttestationPda,
  deriveIssuerRegistryPda,
} from "./gate-tx";

// Live (validator-side) setup the real-flow e2es share: load the registry admin, derive the gate's
// condition-7 attestation inputs from the trusted credential OFF-chain, and bootstrap the on-chain
// trust anchor (init registry → add issuer → attest holder). The off-chain derivation goes through the
// canonical bridge (@eudi/agent), so the e2e attests exactly what the gate re-derives on-chain.

/** The eIDAS Trusted-List anchor for the captured PID (the EUDI reference PID Issuer CA root). */
const TRUST_ANCHOR_URL = new URL(
  "../../packages/signer-credo/test/fixtures/pid-issuer-ca-ut-02.ts",
  import.meta.url,
);
/** A fixed instant inside the captured document signer's validity window (2025-04-10 … 2026-07-04). */
const WITHIN_VALIDITY = new Date("2026-06-01T00:00:00Z");

function trustedCaPem(): string {
  const pem = readFileSync(TRUST_ANCHOR_URL, "utf8").match(
    /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/u,
  )?.[0];
  if (pem === undefined) {
    throw new Error(`no PEM certificate found in ${TRUST_ANCHOR_URL.pathname}`);
  }
  return pem;
}

/**
 * Derive the gate's condition-7 attestation inputs from a received credential, off-chain (Option A):
 * the CA-root issuer id + the holder-key hash, via the canonical {@link credentialAttestationInputs}
 * bridge against the captured PID's Trusted-List anchor.
 */
export function fixtureAttestationInputs(compactSdJwtVc: string): AttestationInputs {
  return credentialAttestationInputs(compactSdJwtVc, {
    trustAnchorsPem: [trustedCaPem()],
    now: WITHIN_VALIDITY,
  });
}

/** The deployed gate program id: env override, else the Anchor-generated IDL `address` (post keys-sync). */
export function resolveGateProgramId(): PublicKey {
  const fromEnv = process.env["EUDI_GATE_PROGRAM_ID"];
  if (fromEnv !== undefined && fromEnv !== "") return new PublicKey(fromEnv);
  const idlUrl = new URL("../../target/idl/eudi_gate.json", import.meta.url);
  let address: string | undefined;
  try {
    address = (JSON.parse(readFileSync(idlUrl, "utf8")) as { address?: string }).address;
  } catch (cause) {
    throw new Error(
      "Cannot read target/idl/eudi_gate.json — run `anchor build && anchor keys sync` first, " +
        "or set EUDI_GATE_PROGRAM_ID.",
      { cause },
    );
  }
  if (address === undefined || address === "11111111111111111111111111111111") {
    throw new Error("eudi_gate program id is unset/placeholder — run `anchor keys sync` first.");
  }
  return new PublicKey(address);
}

/**
 * Load the registry admin keypair. `init_issuer_registry` requires the admin to equal the program's
 * upgrade authority (security audit F1), which on a localnet `anchor deploy` is the deployer's default
 * Solana CLI keypair; override with `EUDI_ADMIN_KEYPAIR` if the program was deployed by another key.
 */
export function loadAdminKeypair(): Keypair {
  const path = process.env["EUDI_ADMIN_KEYPAIR"] ?? join(homedir(), ".config", "solana", "id.json");
  let secret: number[];
  try {
    secret = JSON.parse(readFileSync(path, "utf8")) as number[];
  } catch (cause) {
    throw new Error(
      `Cannot read the registry admin keypair at ${path}. It must be the program's upgrade ` +
        "authority (the deployer); set EUDI_ADMIN_KEYPAIR to override.",
      { cause },
    );
  }
  return Keypair.fromSecretKey(Uint8Array.from(secret));
}

async function ensureAccount(
  connection: Connection,
  account: PublicKey,
  instruction: TransactionInstruction,
  admin: Keypair,
): Promise<void> {
  if ((await connection.getAccountInfo(account)) !== null) return;
  try {
    await sendAndConfirmTransaction(connection, new Transaction().add(instruction), [admin]);
  } catch (cause) {
    // Tolerate a concurrent creator (another e2e file sharing this validator): if the account now
    // exists the create succeeded elsewhere; otherwise it is a real failure (e.g. the admin is not
    // the upgrade authority) — surface it.
    if ((await connection.getAccountInfo(account)) === null) throw cause;
  }
}

/** Inputs to {@link bootstrapTrustedHolder}. */
export interface BootstrapParams {
  readonly connection: Connection;
  readonly programId: PublicKey;
  readonly admin: Keypair;
  readonly issuerId: Uint8Array;
  readonly holderKeyHash: Uint8Array;
}

/**
 * Idempotently establish the on-chain trust anchor for a holder so the gate's condition 7 passes:
 * create the singleton registry (admin = upgrade authority), the issuer attestation, and the holder
 * binding. Each step is skipped when its PDA already exists, so the e2e re-runs against a persistent
 * validator. The admin signs and funds all three accounts.
 */
export async function bootstrapTrustedHolder(params: BootstrapParams): Promise<void> {
  const { connection, programId, admin, issuerId, holderKeyHash } = params;
  await ensureAccount(
    connection,
    deriveIssuerRegistryPda(programId),
    buildInitIssuerRegistryInstruction(programId, admin.publicKey),
    admin,
  );
  await ensureAccount(
    connection,
    deriveIssuerAttestationPda(issuerId, programId),
    buildAddTrustedIssuerInstruction(programId, admin.publicKey, issuerId),
    admin,
  );
  await ensureAccount(
    connection,
    deriveHolderBindingPda(holderKeyHash, programId),
    buildAttestHolderInstruction(programId, admin.publicKey, holderKeyHash, issuerId),
    admin,
  );
}
