// Session, decision and flow identifiers — the runtime's rules, checked client-side.
//
// The server is authoritative for all of them. These helpers exist so a caller can mint, build and
// parse ids without string-splitting by hand, and can catch a malformed id before spending an admission
// challenge on it (seam-runtime `docs/specs/session-open.md`: the presentation is verified before the
// id check, so a refused id still spends the nonce). Mirrors the Python SDK's `seam_sdk.ids`; both are
// checked against `conformance/sdk_id_vectors.json`.
//
// * **Session id (Stage B, D2).** A client-minted **UUIDv7**: the canonical 36-character lowercase
//   form, version nibble 7, RFC 9562 variant `10` (seam-types `SessionUuidV7::parse`). Mint one with
//   {@link newSessionId}. Any other form — a v4 (`crypto.randomUUID()`), an uppercase v7, a token — is
//   refused by {@link validateSessionId}. Runtime 0.162.0 still accepts a v4 or a token (the v7-only
//   rule is enforced from SB-F3); the SDK refuses them now so a caller moves before the server does.
//   The runtime's ±5-minute window on the v7's embedded time is NOT checked here: it is measured on
//   the chain leader's clock, not this machine's.
// * **Decision id.** v1 `dec:{tenant}:{session}` (what the runtime writes until SB-F3; the session half
//   keeps the pre-Stage-B P4 rule so old records stay addressable) and v2
//   `dec:{tenant}:{flow_id}:{l|s<version>}:{uuidv7}` (minted by the runtime from SB-F3; never built by
//   a client). The form is chosen by part count: 3 is v1, 5 is v2, anything else is refused.
// * **Flow id.** `^[A-Za-z0-9_-]{1,128}$`; the whole leading-`_` space is the runtime's (`_default`,
//   `_control`), so a caller-supplied flow id starting with `_` is refused. Never run it on a value the
//   server returned — server answers carry `_default` legitimately.

import { randomFillSync } from "node:crypto";

/** The literal every decision id starts with. */
export const DECISION_ID_PREFIX = "dec:";
/** The session-id byte cap (RFC-0004 §11.2 floor; Seam caps exactly there). */
export const SESSION_ID_MAX_BYTES = 128;
/** The P4 token form's minimum length (v1 decision ids only) — 16 random bytes in unpadded base64url. */
export const SESSION_ID_TOKEN_MIN_LEN = 22;
/** The runtime's reserved flow for sessions with no flow (always Live). */
export const DEFAULT_FLOW_ID = "_default";
/** The runtime's control-chain flow (env `""`); never a decision's flow. */
export const CONTROL_FLOW_ID = "_control";
/** The longest a whole v2 decision id may be (seam-types `DECISION_ID_V2_MAX`): decision-api's 128-byte
 * `attempt_id` carries it verbatim (gate-response v2 §2, L0.5c Q3). */
export const DECISION_ID_V2_MAX = 128;
/** The most bytes the tenant, flow id and placement may take together (seam-types
 * `DECISION_ID_V2_PARTS_MAX`): the rest of a v2 id is fixed at 43 bytes (`dec:`, three `:` and the 36-byte
 * UUIDv7), so 85 keeps every id within {@link DECISION_ID_V2_MAX}. Refused, never truncated. */
export const DECISION_ID_V2_PARTS_MAX = DECISION_ID_V2_MAX - 43;
/** The refusal word of an over-cap v2 id (`conformance/v7/decision_ref_vectors.json` `decision_id_cap`). */
export const DECISION_ID_TOO_LONG = "decision_id_too_long";

const TOKEN = /^[A-Za-z0-9_-]+$/;
const ID_GRAMMAR = /^[A-Za-z0-9_-]{1,128}$/;
// "Parses as a UUID": 8-4-4-4-12 hex in either case. Judged only as a UUID once it matches (P4).
const UUID_SHAPE = /^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$/;
const CANONICAL_UUID_V4_V7 = /^[0-9a-f]{8}-[0-9a-f]{4}-[47][0-9a-f]{3}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const CANONICAL_UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const PLACEMENT_SANDBOX = /^s([1-9][0-9]*)$/;
const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;
const U32_MAX = 0xffff_ffff;
const U48_MAX = 2 ** 48 - 1;

/** A session id the SDK refuses: not a canonical lowercase UUIDv7. `reason` says which rule. */
export class InvalidSessionIdError extends Error {
  override readonly name: string = "InvalidSessionIdError";
  constructor(
    /** Which rule refused it, in words. */
    readonly reason: string,
  ) {
    // The id itself is deliberately not echoed, matching the runtime's refusal.
    super(`invalid session id: ${reason}`);
  }
}

/** A decision id that is neither a valid v1 nor a valid v2 decision id. */
export class InvalidDecisionIdError extends Error {
  override readonly name: string = "InvalidDecisionIdError";
  constructor(
    /** Which rule refused it, in words. */
    readonly reason: string,
  ) {
    super(`invalid decision id: ${reason}`);
  }
}

/** A flow id off the grammar, or in the runtime's reserved leading-`_` space. */
export class InvalidFlowIdError extends Error {
  override readonly name: string = "InvalidFlowIdError";
  constructor(
    /** Which rule refused it, in words. */
    readonly reason: string,
  ) {
    super(`invalid flow id: ${reason}`);
  }
}

/** A parsed v1 decision id, `dec:{tenant}:{session}`. */
export interface DecisionId {
  tenant: string;
  sessionId: string;
}

/** A parsed Stage B decision id, `dec:{tenant}:{flow_id}:{l|s<version>}:{uuidv7}`. `env` is `"live"`
 * (placement `l`, version 0) or `"sandbox"` (placement `s<version>`, version ≥ 1). */
export interface DecisionIdV2 {
  form: 2;
  tenant: string;
  flowId: string;
  env: "live" | "sandbox";
  version: number;
  sessionId: string;
}

function v7Refusal(sessionId: unknown): string | null {
  if (typeof sessionId !== "string") {
    return `must be a string, not ${sessionId === null ? "null" : typeof sessionId}`;
  }
  if (!CANONICAL_UUID.test(sessionId)) {
    return "must be a canonical lowercase UUID (36 characters, hyphens at 8, 13, 18, 23)";
  }
  if (sessionId[14] !== "7") return "must be a UUID version 7 (mint one with newSessionId())";
  if (!"89ab".includes(sessionId[19] as string)) return "must carry the RFC 9562 variant";
  return null;
}

/** The pre-Stage-B P4 rule, kept only for the session half of a v1 decision id. */
function p4Refusal(sessionId: unknown): string | null {
  if (typeof sessionId !== "string") {
    return `must be a string, not ${sessionId === null ? "null" : typeof sessionId}`;
  }
  if (LONE_SURROGATE.test(sessionId)) return "is not valid UTF-8";
  if (Buffer.byteLength(sessionId, "utf8") > SESSION_ID_MAX_BYTES) {
    return `is over the ${SESSION_ID_MAX_BYTES}-byte cap`;
  }
  if (UUID_SHAPE.test(sessionId)) {
    if (CANONICAL_UUID_V4_V7.test(sessionId)) return null;
    return "a UUID-form id must be a canonical lowercase UUID of version 4 or 7";
  }
  if (!TOKEN.test(sessionId)) return "uses characters outside [A-Za-z0-9_-]";
  if (sessionId.length < SESSION_ID_TOKEN_MIN_LEN) {
    return `a token id must be at least ${SESSION_ID_TOKEN_MIN_LEN} characters`;
  }
  return null;
}

/** The RFC 9562 UUIDv7 for `unixMs` with `rand` (10 bytes) as its random bits' source. Exported for
 * the conformance vectors; callers want {@link newSessionId}. */
export function uuid7From(unixMs: number, rand: Uint8Array): string {
  if (!Number.isInteger(unixMs) || unixMs < 0 || unixMs > U48_MAX) {
    throw new RangeError("the clock is outside the UUIDv7 48-bit millisecond range");
  }
  if (rand.length !== 10) throw new RangeError("rand must be 10 bytes");
  const b = new Uint8Array(16);
  let ms = unixMs;
  for (let i = 5; i >= 0; i--) {
    b[i] = ms % 256;
    ms = Math.floor(ms / 256);
  }
  b.set(rand, 6);
  b[6] = 0x70 | ((b[6] as number) & 0x0f); // version 7
  b[8] = 0x80 | ((b[8] as number) & 0x3f); // variant 10
  const h = Buffer.from(b).toString("hex");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20, 32)}`;
}

/** Mint a session id: a UUIDv7 (RFC 9562) of the current Unix time in milliseconds and 74 random bits
 * from the OS CSPRNG, in canonical lowercase form. Ids minted in the same millisecond differ only in
 * their random bits; the runtime needs no monotonicity. */
export function newSessionId(): string {
  return uuid7From(Date.now(), randomFillSync(new Uint8Array(10)));
}

/** Return `sessionId` unchanged if it is a canonical lowercase UUIDv7; else throw
 * {@link InvalidSessionIdError}. {@link newSessionId} always passes; `crypto.randomUUID()` (v4) does not. */
export function validateSessionId(sessionId: string): string {
  const reason = v7Refusal(sessionId);
  if (reason !== null) throw new InvalidSessionIdError(reason);
  return sessionId;
}

/** `true` iff `sessionId` is a canonical lowercase UUIDv7. */
export function isValidSessionId(sessionId: unknown): boolean {
  return v7Refusal(sessionId) === null;
}

/** The Unix-millisecond time embedded in a UUIDv7 session id (its first 48 bits). */
export function sessionIdUnixMs(sessionId: string): number {
  validateSessionId(sessionId);
  return parseInt(sessionId.slice(0, 8) + sessionId.slice(9, 13), 16);
}

/** `true` iff `flowId` is in the runtime's reserved leading-`_` space. */
export function isReservedFlowId(flowId: unknown): boolean {
  return typeof flowId === "string" && flowId.startsWith("_");
}

/** Return `flowId` unchanged if a caller may name it; else throw {@link InvalidFlowIdError}. The whole
 * leading-`_` space is the runtime's, as the runtime refuses it (`INVALID_ARGUMENT`). Caller-supplied
 * values only — never a flow id the server returned. */
export function validateFlowId(flowId: string): string {
  if (typeof flowId !== "string" || !ID_GRAMMAR.test(flowId)) {
    throw new InvalidFlowIdError("must match ^[A-Za-z0-9_-]{1,128}$");
  }
  if (isReservedFlowId(flowId)) {
    throw new InvalidFlowIdError("the leading-'_' flow id space is reserved for the runtime");
  }
  return flowId;
}

function checkTenant(tenant: unknown): string {
  if (typeof tenant !== "string" || !ID_GRAMMAR.test(tenant)) {
    throw new InvalidDecisionIdError("tenant must match ^[A-Za-z0-9_-]{1,128}$");
  }
  return tenant;
}

/** Build the v1 decision id `dec:{tenant}:{sessionId}` the runtime writes until SB-F3. The session half
 * is checked by the pre-Stage-B P4 rule, so the record of a session opened before Stage B stays
 * addressable. There is no v2 builder: the runtime mints v2 ids itself. */
export function decisionIdForSession(tenant: string, sessionId: string): string {
  checkTenant(tenant);
  const reason = p4Refusal(sessionId);
  if (reason !== null) throw new InvalidDecisionIdError(`session half: ${reason}`);
  return `${DECISION_ID_PREFIX}${tenant}:${sessionId}`;
}

function parseV2(parts: string[]): DecisionIdV2 {
  const [, tenant, flowId, placement, sessionId] = parts as [string, string, string, string, string];
  checkTenant(tenant);
  let env: "live" | "sandbox";
  let version: number;
  if (placement === "l") {
    env = "live";
    version = 0;
  } else {
    const m = PLACEMENT_SANDBOX.exec(placement);
    const v = m ? Number(m[1]) : NaN;
    if (!m || !(v <= U32_MAX)) {
      throw new InvalidDecisionIdError(
        "placement must be l or s<version> (1..=4294967295, no leading zero)",
      );
    }
    env = "sandbox";
    version = v;
  }
  const reason = v7Refusal(sessionId);
  if (reason !== null) throw new InvalidDecisionIdError(`session part: ${reason}`);
  if (!ID_GRAMMAR.test(flowId)) {
    throw new InvalidDecisionIdError("flow id must match ^[A-Za-z0-9_-]{1,128}$");
  }
  if (isReservedFlowId(flowId) && !(flowId === DEFAULT_FLOW_ID && env === "live")) {
    throw new InvalidDecisionIdError("flow id is reserved for the runtime (only _default, only on l)");
  }
  // Last, in the runtime's order (`DecisionIdV2::new`). Every part is ASCII by now, so length is bytes.
  if (tenant.length + flowId.length + placement.length > DECISION_ID_V2_PARTS_MAX) {
    throw new InvalidDecisionIdError(
      `${DECISION_ID_TOO_LONG}: tenant, flow id and placement are over ${DECISION_ID_V2_PARTS_MAX} bytes ` +
        `together (the id would pass ${DECISION_ID_V2_MAX})`,
    );
  }
  return { form: 2, tenant, flowId, env, version, sessionId };
}

/** Parse a decision id of either form, refusing anything else with {@link InvalidDecisionIdError}.
 * Five `:`-separated parts is v2 ({@link DecisionIdV2}, `form: 2`); three is v1 ({@link DecisionId}).
 * Both carry `tenant` and `sessionId`. A v2 id whose tenant, flow id and placement together pass
 * {@link DECISION_ID_V2_PARTS_MAX} bytes is refused with a reason starting {@link DECISION_ID_TOO_LONG}
 * (the runtime never mints one); a v1 id has no such cap. */
export function parseDecisionId(decisionId: string): DecisionId | DecisionIdV2 {
  if (typeof decisionId !== "string" || !decisionId.startsWith(DECISION_ID_PREFIX)) {
    throw new InvalidDecisionIdError("must start with 'dec:'");
  }
  const parts = decisionId.split(":");
  if (parts.length === 5) return parseV2(parts);
  if (parts.length !== 3) {
    throw new InvalidDecisionIdError(
      "must be dec:{tenant}:{session} or dec:{tenant}:{flow_id}:{l|s<version>}:{uuidv7}",
    );
  }
  const [, tenant, sessionId] = parts as [string, string, string];
  checkTenant(tenant);
  const reason = p4Refusal(sessionId);
  if (reason !== null) throw new InvalidDecisionIdError(`session half: ${reason}`);
  return { tenant, sessionId };
}

/** Render a parsed decision id back to its string. */
export function formatDecisionId(id: DecisionId | DecisionIdV2): string {
  if ("form" in id && id.form === 2) {
    const placement = id.env === "live" ? "l" : `s${id.version}`;
    return `${DECISION_ID_PREFIX}${id.tenant}:${id.flowId}:${placement}:${id.sessionId}`;
  }
  return `${DECISION_ID_PREFIX}${id.tenant}:${id.sessionId}`;
}
