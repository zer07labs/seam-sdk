// Internal: not re-exported from the package index (index.ts re-exports client.js wholesale, so this
// helper lives in its own module to stay private while its tests import it directly).
import { InvalidDecisionIdError, parseDecisionId } from "./ids.js";

/** `[tenant, sessionId]` of a decision id, or `undefined` when it is not one. A Stage B v2 id
 * `dec:{tenant}:{flow_id}:{l|s<version>}:{uuidv7}` (five parts, strictly parsed by `parseDecisionId`)
 * names its session in the last part. Otherwise it is read as v1 `dec:{tenant}:{session_id}`: the tenant
 * holds no `:`, the session id is everything after it (unvalidated, as before — the binding check
 * downstream is what refuses a wrong one). Python's `_decision_of`. */
export function decisionOf(decisionId: string): readonly [string, string] | undefined {
  if (decisionId.split(":").length === 5) {
    try {
      const v2 = parseDecisionId(decisionId);
      return [v2.tenant, v2.sessionId];
    } catch (e) {
      if (e instanceof InvalidDecisionIdError) return undefined;
      throw e;
    }
  }
  if (!decisionId.startsWith("dec:")) return undefined;
  const rest = decisionId.slice(4);
  const sep = rest.indexOf(":");
  if (sep <= 0 || sep === rest.length - 1) return undefined;
  return [rest.slice(0, sep), rest.slice(sep + 1)];
}
