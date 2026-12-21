// The advice facts of a Gate seal body, as the seal-kind and person rules read them. Internal: not exported
// from the package.

import { compactAnswerFacts, sealableAnswer, type GateAnswerFacts } from "./gate_v2.js";
import type { GateSealBody } from "./gate_v3.js";

/** The facts of an answered body, or `null` when it holds no answer or one that cannot be read. */
export function factsOf(gate: GateSealBody): GateAnswerFacts | null {
  try {
    if (gate.body.status !== "answered") return null;
    return compactAnswerFacts(sealableAnswer(gate.body));
  } catch {
    return null;
  }
}
