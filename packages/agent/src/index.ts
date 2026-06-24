export const PACKAGE = "@eudi/agent";

export { credentialAttestationInputs } from "./bridge";
export type { AttestationInputs } from "./bridge";
export { actionTag, evaluate } from "./policy";
export type {
  AgentAction,
  HumanSanction,
  PolicyContext,
  PolicyDecision,
  SanctionRejection,
} from "./policy";
export { runDemo } from "./demo";
export type { DemoOptions, DemoRun, DemoStep } from "./demo";
export { runCli } from "./cli";
export type { CliOptions, CliWriter } from "./cli";
