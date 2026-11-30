// Stage B (SB-F1) log positions: the `ChainLocator` and a step's server-assigned position.
//
// A sealed Record entry has one Stage B position: a chain `(tenant, flow_id, env, version, stripe)` and
// the entry's 0-based `flow_seq` in it. The runtime reports it on `seam.api.v1.SessionStep.locator` (10;
// the seal ack only) and on `seam.event.v1.SeamEvent.chain_locator` (34). Like `flow_ref` it is
// **unsealed**: it says where the runtime put the entry, and is not evidence of it.
//
// The chain part obeys `seam_types::ChainKey::new`, check for check and in the runtime's order;
// {@link locatorOf} throws {@link MalformedLocatorError} naming the `ChainKeyError` variant (or `Env` for an
// env string the runtime does not parse). Mirrors the Python SDK's `seam_sdk._locator`; both are checked
// against `conformance/sdk_id_vectors.json`.
//
// A step also reports `step_no` (11) and `last_step_held` (12); 0 means "not reported", so
// {@link stepPosition} maps 0 to `undefined`. No writer exists for any of these at runtime 0.162.0, so
// every one reads `undefined` until SB-F3 / SB-F6.

import type { SessionStep } from "../gen/seam/api/v1/seam_pb.js";
import type { ChainLocator as ChainLocatorMessage, SeamEvent } from "../gen/seam/event/v1/seam_event_pb.js";
import { CONTROL_FLOW_ID, DEFAULT_FLOW_ID } from "./ids.js";

const ID_GRAMMAR = /^[A-Za-z0-9_-]{1,128}$/;
const ENVS = new Set(["sandbox", "live", ""]);

/** The `ChainKeyError` variants (plus `Env`) a malformed locator is refused with. */
export type ChainKeyError =
  | "Tenant"
  | "FlowId"
  | "Env"
  | "ReservedFlowId"
  | "ControlEnv"
  | "SandboxVersionZero"
  | "LiveVersionNonZero"
  | "ControlVersion"
  | "DefaultEnv"
  | "ReservedStripe";

/** A locator whose chain part `ChainKey::new` refuses. `error` is the variant name. */
export class MalformedLocatorError extends Error {
  override readonly name: string = "MalformedLocatorError";
  constructor(readonly error: ChainKeyError) {
    // The value is not echoed (the runtime's ChainKeyError carries no part of it either).
    super(`malformed chain locator: ${error}`);
  }
}

/** A validated Stage B log position. `env` is `"sandbox"`, `"live"` or `""` (the `_control` chain).
 * `flowSeq` orders two locators only when their chains are equal. */
export interface ChainLocator {
  tenant: string;
  flowId: string;
  env: string;
  version: number;
  stripe: number;
  flowSeq: bigint;
}

/** A step's server-assigned position; each part is `undefined` when the runtime did not report it. */
export interface StepPosition {
  stepNo: number | undefined;
  lastStepHeld: number | undefined;
}

/** The `ChainKeyError` variant `ChainKey::new` would refuse this chain with, or `null`. */
export function chainKeyRefusal(
  tenant: string,
  flowId: string,
  env: string,
  version: number,
  stripe: number,
): ChainKeyError | null {
  // A runtime reader parses the env string before it calls ChainKey::new, so Env is refused first.
  if (!ENVS.has(env)) return "Env";
  if (typeof tenant !== "string" || !ID_GRAMMAR.test(tenant)) return "Tenant";
  if (typeof flowId !== "string" || !ID_GRAMMAR.test(flowId)) return "FlowId";
  const control = flowId === CONTROL_FLOW_ID;
  const dflt = flowId === DEFAULT_FLOW_ID;
  if (flowId.startsWith("_") && !control && !dflt) return "ReservedFlowId";
  if (control !== (env === "")) return "ControlEnv";
  if (env === "sandbox" && version === 0) return "SandboxVersionZero";
  if (env === "live" && version !== 0) return "LiveVersionNonZero";
  if (env === "" && version !== 0) return "ControlVersion";
  if (dflt && env !== "live") return "DefaultEnv";
  if ((control || dflt) && stripe !== 0) return "ReservedStripe";
  return null;
}

function isSessionStep(m: unknown): m is SessionStep {
  return (m as { $typeName?: string } | null)?.$typeName === "seam.api.v1.SessionStep";
}
function isSeamEvent(m: unknown): m is SeamEvent {
  return (m as { $typeName?: string } | null)?.$typeName === "seam.event.v1.SeamEvent";
}

/** The validated {@link ChainLocator} a session step (`locator`) or event (`chainLocator`) carries, or
 * `undefined` when absent. Absence is normal: only the seal ack carries one, and nothing writes one until
 * SB-F3. A present but malformed locator throws {@link MalformedLocatorError}; any other message throws
 * `TypeError`, so the wrong object never reads as "no locator". */
export function locatorOf(message: SessionStep | SeamEvent): ChainLocator | undefined {
  let loc: ChainLocatorMessage | undefined;
  if (isSessionStep(message)) loc = message.locator;
  else if (isSeamEvent(message)) loc = message.chainLocator;
  else throw new TypeError("locatorOf takes SessionStep or SeamEvent");
  if (loc === undefined) return undefined;
  const error = chainKeyRefusal(loc.tenant, loc.flowId, loc.env, loc.version, loc.stripe);
  if (error !== null) throw new MalformedLocatorError(error);
  return {
    tenant: loc.tenant,
    flowId: loc.flowId,
    env: loc.env,
    version: loc.version,
    stripe: loc.stripe,
    flowSeq: loc.flowSeq,
  };
}

/** `{stepNo, lastStepHeld}` of a session step, each `undefined` when 0 ("not reported"). */
export function stepPosition(step: SessionStep): StepPosition {
  if (!isSessionStep(step)) throw new TypeError("stepPosition takes SessionStep");
  return { stepNo: step.stepNo || undefined, lastStepHeld: step.lastStepHeld || undefined };
}
