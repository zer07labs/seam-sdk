// decision-api's deferred ask and its signed acknowledgement (`decision-api-gate-deferred.v1`: value layer
// only). Python's `seam_sdk._gate_deferred`.
//
// **Draft, not pinned, dark.** The format is decision-api's (`docs/specs/decision-api-gate-deferred.v1.md`,
// reference `server/src/gate_deferred.rs`); the hub freezes it with the runtime half in a later train, and until
// then decision-api may revise it. Nothing in this SDK sends a deferred ask: these are checked values for a
// caller that holds the bytes. Vectors: `conformance/gate_deferred_v1_vectors.json` (bundle
// `decision_api_gate_deferred_v1`), a byte copy of decision-api's fixture and the oracle for this module.
//
//     ack_jcs     = JCS(ack)                                   (RFC 8785; exactly the 21 keys of spec §2)
//     leaf_sha256 = SHA-256(ack_jcs)
//     message     = "decision-api-gate-deferred.v1" ‖ 0x0A ‖ leaf_sha256 (32 B) ‖ be64(signed_at_ms)   (70 B)
//     envelope    = {"ack_jcs": "...", "signature": {"leaf_sha256", "signed_at_ms", "key_id", "sig"}}
//
// Ed25519 under the per-(tenant, env) `gate_response` key, verified strictly. The prefix and the length (v2's
// message is 71 bytes) keep a v2 answer's signature from ever verifying as an acknowledgement.
//
// `checkDecidedLink` reads the decided v2 answer's JSON form (the parse of a full form's `answer_jcs`), because
// the link reads fields the compact walk (`compactAnswerFacts`) does not carry: tenant, env, flow, domain,
// attempt, `answered_at_ms`, `control_gen` and the draw itself.
//
// Integers are JS numbers: every integer here is at most 2^53 − 1 by the format, and a larger one is refused.

import { ed25519 } from "@noble/curves/ed25519";
import { sha256 } from "@noble/hashes/sha256";
import { CommitmentRefusedError } from "./commitment_refused.js";
import { jcsCanonicalize } from "./crypto.js";

/** The format name: the request's `response_format`, the acknowledgement's `format` and the signing prefix. */
export const GATE_DEFERRED_FORMAT = "decision-api-gate-deferred.v1";
/** The request's `mode`. */
export const GATE_DEFERRED_MODE = "deferred";
/** The acknowledgement's `kind`. */
export const GATE_DEFERRED_KIND = "requested";
/** The signed message's length: prefix, newline, leaf, `signed_at_ms`. */
export const GATE_DEFERRED_MESSAGE_LEN = GATE_DEFERRED_FORMAT.length + 1 + 32 + 8;
/** The decide window (`decide_by_ms − answered_at_ms`) bounds, ms; the upper is v2's `MAX_EXEC_WINDOW_MS`. */
export const GATE_DEFERRED_MIN_WINDOW_MS = 1_000;
export const GATE_DEFERRED_MAX_WINDOW_MS = 3_600_000;
/** The pre-registered fallbacks (`gate_policy.v1`'s set). */
export const GATE_DEFERRED_FALLBACKS: readonly string[] = ["refuse_seal", "escalate", "seal_gate_unavailable"];
/** The acknowledgement's 21 keys (spec §2), table order. */
export const GATE_DEFERRED_ACK_KEYS: readonly string[] = [
  "format",
  "kind",
  "tenant",
  "env",
  "flow_id",
  "domain",
  "attempt_id",
  "ask_id",
  "deferred_id",
  "inputs_hash",
  "unit",
  "explore",
  "prereg_digest",
  "lifecycle",
  "model_release",
  "config",
  "policy_digest",
  "answered_at_ms",
  "decide_by_ms",
  "fallback",
  "control_gen",
];

const V2_FORMAT = "decision-api-gate-response.v2";
const ENVELOPE_KEYS = ["ack_jcs", "signature"];
const SIGNATURE_KEYS = ["leaf_sha256", "signed_at_ms", "key_id", "sig"];
const UNIT_KEYS = ["source", "digest", "unit_key_id"];
const EXPLORE_KEYS = ["arm", "propensity_bp", "experiment_id"];
const CONFIG_KEYS = ["rev", "doc_sha256"];
const REQUEST_KEYS = [
  "response_format",
  "mode",
  "tenant",
  "env",
  "flow_id",
  "attempt_id",
  "ask_id",
  "domain",
  "unit",
  "case",
  "expected_policy",
];
const ENVS = ["live", "sandbox"];
const UNIT_SOURCES = ["decision_id", "business_event_id"];
const ARMS = ["explore", "control"];
const LIFECYCLES = ["setup", "settling", "certified", "held", "lapsed"];
const MAX_SAFE_INTEGER = Number.MAX_SAFE_INTEGER;
const MAX_PROPENSITY_BP = 9_999;
const MAX_BUSINESS_EVENT_ID_BYTES = 256;
const SIGNATURE_B64_LEN = 86;

const ID = /^[A-Za-z0-9._:-]{1,128}$/;
const CASE_KEY = /^[A-Za-z0-9_]{1,64}$/;
const HEX64 = /^[0-9a-f]{64}$/;
const HASH = /^sha256:[0-9a-f]{64}$/;
const KEY_ID = /^ed25519:[0-9a-f]{16}$/;
const UUID_V7 = /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const B64URL = /^[A-Za-z0-9_-]*$/;
const LONE_SURROGATE = /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/;
const enc = new TextEncoder();

/** An acknowledgement or decided-link refusal. `rule` is spec §4's class: `"signature"` (the envelope, leaf,
 * key or signature) or `"binding"` (the acknowledgement's rules, the signing time, or the link). The message
 * after the class is advisory; only the class is normative. */
export class GateDeferredRefusedError extends CommitmentRefusedError {
  constructor(rule: "signature" | "binding", detail?: string) {
    super(rule, detail);
    this.name = "GateDeferredRefusedError";
  }
}

/** A deferred request refused before any ask (spec §1): `status` and `code` are decision-api's HTTP status and
 * body code (`400 unsupported_response_format`, `422 invalid_request`, v2's `invalid_*`). */
export class GateDeferredRequestRefusedError extends Error {
  override readonly name: string = "GateDeferredRequestRefusedError";
  constructor(
    readonly status: number,
    readonly code: string,
    readonly reason: string,
  ) {
    super(`${status} ${code}: ${reason}`);
  }
}

/** The acknowledgement's `unit` (v2 §2.4). `unitKeyId` is set only for `business_event_id`. */
export interface DeferredUnit {
  readonly source: string;
  readonly digest: string;
  readonly unitKeyId: string | null;
}

/** The draw made at ask time (v2 §2.4): `arm` is `explore` or `control`. */
export interface DeferredExplore {
  readonly arm: string;
  readonly propensityBp: number;
  readonly experimentId: string;
}

/** A checked `requested` acknowledgement (spec §2). Hashes stay in their `sha256:<hex>` form. */
export interface DeferredAck {
  readonly format: string;
  readonly kind: string;
  readonly tenant: string;
  readonly env: string;
  readonly flowId: string;
  readonly domain: string;
  readonly attemptId: string;
  readonly askId: string;
  readonly deferredId: string;
  readonly inputsHash: string;
  readonly unit: DeferredUnit;
  readonly explore: DeferredExplore | null;
  readonly preregDigest: string | null;
  readonly lifecycle: string;
  readonly modelRelease: string | null;
  readonly configRev: number;
  readonly configDocSha256: string;
  readonly policyDigest: string;
  readonly answeredAtMs: number;
  readonly decideByMs: number;
  readonly fallback: string;
  readonly controlGen: number;
}

/** The envelope's `signature` (spec §3). */
export interface DeferredAckSignature {
  readonly leafSha256: string;
  readonly signedAtMs: number;
  readonly keyId: string;
  readonly sig: string;
}

/** An acknowledgement whose signature and rules hold. `ackJcs` is the exact signed line. */
export interface VerifiedDeferredAck {
  readonly ack: DeferredAck;
  readonly ackJcs: string;
  readonly signature: DeferredAckSignature;
}

// ── helpers ──────────────────────────────────────────────────────────────────────────────────────────

type Obj = Record<string, unknown>;

function isObj(v: unknown): v is Obj {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}
function isStr(v: unknown): v is string {
  return typeof v === "string";
}
function matches(p: RegExp, v: unknown): boolean {
  return typeof v === "string" && p.test(v);
}
/** A non-negative integer the format can carry exactly (a larger one is refused by every rule that reads it). */
function isUint(v: unknown): v is number {
  return typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
}
function sameKeys(o: Obj, keys: readonly string[]): boolean {
  const have = Object.keys(o).sort();
  const want = [...keys].sort();
  return have.length === want.length && have.every((k, i) => k === want[i]);
}
function exactKeys(o: Obj, keys: readonly string[], what: string, check: "signature" | "binding"): void {
  if (!sameKeys(o, keys)) {
    throw new GateDeferredRefusedError(check, `${what} must have exactly the keys [${[...keys].sort()}]`);
  }
}
function bad(reason: string): GateDeferredRefusedError {
  return new GateDeferredRefusedError("binding", reason);
}
function need(ok: boolean, reason: string): void {
  if (!ok) throw bad(reason);
}
function sigBad(reason: string): GateDeferredRefusedError {
  return new GateDeferredRefusedError("signature", reason);
}
function hex(b: Uint8Array): string {
  return Buffer.from(b).toString("hex");
}

/** Strict unpadded base64url: the alphabet only, no `=`, a possible length, canonical trailing bits. */
function b64urlDecodeStrict(s: string): Uint8Array | null {
  if (!B64URL.test(s) || s.length % 4 === 1) return null;
  const b = new Uint8Array(Buffer.from(s, "base64url"));
  return Buffer.from(b).toString("base64url") === s ? b : null;
}

/** Ed25519 with ed25519-dalek `verify_strict` semantics: RFC 8032 strictness (`zip215: false`) and neither
 * the key nor `R` a small-order (or non-canonical) point. Never throws. */
function verifyStrict(sig: Uint8Array, msg: Uint8Array, pk: Uint8Array): boolean {
  try {
    if (sig.length !== 64 || pk.length !== 32) return false;
    const P = ed25519.ExtendedPoint;
    if (P.fromHex(pk, false).isSmallOrder() || P.fromHex(sig.subarray(0, 32), false).isSmallOrder()) return false;
    return ed25519.verify(sig, msg, pk, { zip215: false });
  } catch {
    return false;
  }
}

// ── the request (spec §1) ────────────────────────────────────────────────────────────────────────────

function typedCaseRefusal(c: unknown): string | null {
  if (!isObj(c)) return "the case must be a JSON object";
  for (const [k, v] of Object.entries(c)) {
    if (!CASE_KEY.test(k)) return `case key ${JSON.stringify(k)} is not 1-64 of A-Z a-z 0-9 _`;
    if (typeof v === "boolean") continue;
    if (typeof v === "string") {
      if (v === "") return `case.${k}: an empty string (omit a missing field)`;
    } else if (typeof v === "number") {
      if (!(Number.isFinite(v) && Math.abs(v) <= MAX_SAFE_INTEGER)) return `case.${k}: a magnitude above 2^53 - 1`;
    } else if (v === null) {
      return `case.${k}: null (omit a missing field)`;
    } else {
      return `case.${k}: arrays and objects are not allowed (the case is flat)`;
    }
  }
  return null;
}

/** Spec §1's request checks, in decision-api's order: `response_format` is this format (else `400
 * unsupported_response_format`), `mode` is `deferred` (else `422 invalid_request`), then v2 §6's checks with
 * v2's codes (`invalid_expected_policy`, `invalid_attempt_id`, `invalid_ask_id`, `invalid_unit`,
 * `invalid_case`). A body that is not v2's 11 members with their JSON types is `422 invalid_request`
 * (decision-api's framework refuses it before the route). Throws {@link GateDeferredRequestRefusedError}. */
export function checkDeferredRequest(request: unknown): void {
  const refuse = (status: number, code: string, reason: string) =>
    new GateDeferredRequestRefusedError(status, code, reason);
  if (!isObj(request) || !sameKeys(request, REQUEST_KEYS)) {
    throw refuse(422, "invalid_request", "the body is not the request's 11 members");
  }
  const unit = request.unit;
  const policy = request.expected_policy;
  const shaped =
    REQUEST_KEYS.filter((k) => !["unit", "case", "expected_policy"].includes(k)).every((k) => isStr(request[k])) &&
    isObj(unit) &&
    sameKeys(unit, ["key", "source"]) &&
    isStr(unit.key) &&
    isStr(unit.source) &&
    isObj(policy) &&
    sameKeys(policy, ["digest", "min_answer_rev"]) &&
    isStr(policy.digest) &&
    typeof policy.min_answer_rev === "number" &&
    Number.isInteger(policy.min_answer_rev) &&
    policy.min_answer_rev >= 0;
  if (!shaped || !isObj(unit) || !isObj(policy)) {
    throw refuse(422, "invalid_request", "a member has the wrong JSON type");
  }
  if (request.response_format !== GATE_DEFERRED_FORMAT) {
    throw refuse(400, "unsupported_response_format", `response_format is not ${GATE_DEFERRED_FORMAT}`);
  }
  if (request.mode !== GATE_DEFERRED_MODE) {
    throw refuse(422, "invalid_request", `mode is not ${GATE_DEFERRED_MODE}`);
  }
  if (!isUint(policy.min_answer_rev) || !matches(HASH, policy.digest)) {
    throw refuse(
      400,
      "invalid_expected_policy",
      "expected_policy is {min_answer_rev: at most 2^53 - 1, digest: a hash}",
    );
  }
  if (!matches(ID, request.attempt_id)) throw refuse(400, "invalid_attempt_id", "attempt_id is not an id");
  if (!matches(UUID_V7, request.ask_id)) throw refuse(400, "invalid_ask_id", "ask_id is not a lowercase UUIDv7");
  const key = unit.key as string;
  const unitOk =
    unit.source === "decision_id"
      ? ID.test(key)
      : unit.source === "business_event_id"
        ? key.length > 0 && enc.encode(key).length <= MAX_BUSINESS_EVENT_ID_BYTES
        : false;
  if (!unitOk) {
    throw refuse(
      400,
      "invalid_unit",
      "unit is {source: decision_id, key: an id} or {source: business_event_id, key: 1-256 UTF-8 bytes}",
    );
  }
  const why = typedCaseRefusal(request.case);
  if (why !== null) throw refuse(400, "invalid_case", why);
}

// ── the acknowledgement's rules (spec §2) ────────────────────────────────────────────────────────────

function nested(o: Obj, k: string, keys: readonly string[], nullable: boolean): void {
  const v = o[k];
  if (isObj(v)) exactKeys(v, keys, k, "binding");
  else if (!(v === null && nullable)) throw bad(`${k} is not an object`);
}

function typed(ok: boolean, k: string): void {
  if (!ok) throw bad(`a value has the wrong type: ${k}`);
}

/** Spec §2: the acknowledgement's exact keys, JSON types and value rules, from its parsed JSON. Throws
 * {@link GateDeferredRefusedError} (class `binding`). */
export function checkDeferredAck(value: unknown): DeferredAck {
  if (!isObj(value)) throw bad("the acknowledgement is not a JSON object");
  const o = value;
  exactKeys(o, GATE_DEFERRED_ACK_KEYS, "the acknowledgement", "binding");
  nested(o, "unit", UNIT_KEYS, false);
  nested(o, "explore", EXPLORE_KEYS, true);
  nested(o, "config", CONFIG_KEYS, false);
  for (const k of [
    "format",
    "kind",
    "tenant",
    "env",
    "flow_id",
    "domain",
    "attempt_id",
    "ask_id",
    "deferred_id",
    "inputs_hash",
    "lifecycle",
    "policy_digest",
    "fallback",
  ]) {
    typed(isStr(o[k]), k);
  }
  for (const k of ["prereg_digest", "model_release"]) typed(o[k] === null || isStr(o[k]), k);
  // A number above 2^53 − 1 is refused here rather than at the range rule: same class, and a JS number above
  // it is no longer the integer that was sent.
  for (const k of ["answered_at_ms", "decide_by_ms", "control_gen"]) typed(isUint(o[k]), k);
  const u = o.unit as Obj;
  const c = o.config as Obj;
  const e = o.explore as Obj | null;
  typed(isStr(u.source) && isStr(u.digest), "unit");
  typed(u.unit_key_id === null || isStr(u.unit_key_id), "unit.unit_key_id");
  typed(isUint(c.rev) && isStr(c.doc_sha256), "config");
  if (e !== null) typed(isStr(e.arm) && isUint(e.propensity_bp) && isStr(e.experiment_id), "explore");
  const a: DeferredAck = {
    format: o.format as string,
    kind: o.kind as string,
    tenant: o.tenant as string,
    env: o.env as string,
    flowId: o.flow_id as string,
    domain: o.domain as string,
    attemptId: o.attempt_id as string,
    askId: o.ask_id as string,
    deferredId: o.deferred_id as string,
    inputsHash: o.inputs_hash as string,
    unit: { source: u.source as string, digest: u.digest as string, unitKeyId: u.unit_key_id as string | null },
    explore:
      e === null
        ? null
        : { arm: e.arm as string, propensityBp: e.propensity_bp as number, experimentId: e.experiment_id as string },
    preregDigest: o.prereg_digest as string | null,
    lifecycle: o.lifecycle as string,
    modelRelease: o.model_release as string | null,
    configRev: c.rev as number,
    configDocSha256: c.doc_sha256 as string,
    policyDigest: o.policy_digest as string,
    answeredAtMs: o.answered_at_ms as number,
    decideByMs: o.decide_by_ms as number,
    fallback: o.fallback as string,
    controlGen: o.control_gen as number,
  };
  checkValues(a);
  return a;
}

function checkValues(a: DeferredAck): void {
  need(a.format === GATE_DEFERRED_FORMAT, `format is not ${GATE_DEFERRED_FORMAT}`);
  need(a.kind === GATE_DEFERRED_KIND, "kind is not requested");
  need(ID.test(a.tenant), "tenant is not 1-128 of A-Z a-z 0-9 . _ : -");
  need(ENVS.includes(a.env), "env is not live or sandbox");
  for (const [k, s] of [
    ["flow_id", a.flowId],
    ["domain", a.domain],
    ["attempt_id", a.attemptId],
  ] as const) {
    need(ID.test(s), `${k} is not an id`);
  }
  need(UUID_V7.test(a.askId), "ask_id is not a lowercase UUIDv7");
  need(UUID_V7.test(a.deferredId), "deferred_id is not a lowercase UUIDv7");
  for (const [k, h] of [
    ["inputs_hash", a.inputsHash],
    ["config.doc_sha256", a.configDocSha256],
    ["policy_digest", a.policyDigest],
    ["model_release", a.modelRelease],
    ["prereg_digest", a.preregDigest],
  ] as const) {
    need(h === null || HASH.test(h), `${k} is not a hash`);
  }
  need(UNIT_SOURCES.includes(a.unit.source), "unit.source is not decision_id or business_event_id");
  need(HEX64.test(a.unit.digest), "unit.digest is not 64 lowercase hex digits");
  need(
    a.unit.unitKeyId === null
      ? a.unit.source === "decision_id"
      : a.unit.source === "business_event_id" && ID.test(a.unit.unitKeyId),
    "unit.unit_key_id is null for decision_id and a key id for business_event_id",
  );
  need(LIFECYCLES.includes(a.lifecycle), "lifecycle is not a known lifecycle state");
  need(
    (a.preregDigest !== null) === (a.lifecycle === "settling"),
    "prereg_digest is present exactly when lifecycle is settling",
  );
  if (a.explore !== null) {
    need(ARMS.includes(a.explore.arm), "explore.arm is not explore or control");
    need(
      a.explore.propensityBp >= 1 && a.explore.propensityBp <= MAX_PROPENSITY_BP,
      "explore.propensity_bp is not in 1..=9999",
    );
    need(ID.test(a.explore.experimentId), "explore.experiment_id is not an id");
    need(a.lifecycle === "settling", "explore is present outside settling");
  }
  need(GATE_DEFERRED_FALLBACKS.includes(a.fallback), "fallback is not refuse_seal, escalate or seal_gate_unavailable");
  const window = a.decideByMs - a.answeredAtMs;
  need(
    window >= GATE_DEFERRED_MIN_WINDOW_MS && window <= GATE_DEFERRED_MAX_WINDOW_MS,
    "decide_by_ms - answered_at_ms is not in 1000..=3600000",
  );
}

// ── signing and verifying (spec §3, §4) ──────────────────────────────────────────────────────────────

/** The 70-byte signed message: `FORMAT ‖ 0x0A ‖ leaf (32 B) ‖ be64(signedAtMs)`. */
export function deferredSigningMessage(leafSha256: Uint8Array, signedAtMs: number | bigint): Uint8Array {
  if (leafSha256.length !== 32) throw new RangeError("the leaf is 32 bytes");
  const prefix = enc.encode(GATE_DEFERRED_FORMAT + "\n");
  const out = new Uint8Array(GATE_DEFERRED_MESSAGE_LEN);
  out.set(prefix, 0);
  out.set(leafSha256, prefix.length);
  new DataView(out.buffer).setBigUint64(prefix.length + 32, BigInt(signedAtMs), false);
  return out;
}

function keyIdOf(pk: Uint8Array): string {
  return "ed25519:" + hex(sha256(pk)).slice(0, 16);
}

/** Spec §4 steps 1-2 over a parsed envelope (or its JSON text). `keys` maps `key_id` to a 32-byte Ed25519
 * public key in force for the acknowledgement's (tenant, env) at its `answered_at_ms`; picking them is the
 * caller's, as for v2. Step 1 (exact envelope keys, the leaf, the key, a strict signature over the 70-byte
 * message) refuses class `signature`; step 2 (`ack_jcs` is I-JSON and the JCS of its own parse, spec §2's rules,
 * `signed_at_ms` in `[answered_at_ms, decide_by_ms)`) refuses class `binding`. Step 3 (against the request and
 * policy) is the runtime's. Throws {@link GateDeferredRefusedError}. */
export function verifyDeferredAck(
  envelope: unknown,
  keys: ReadonlyMap<string, Uint8Array> | Readonly<Record<string, Uint8Array>>,
): VerifiedDeferredAck {
  if (typeof envelope === "string" || envelope instanceof Uint8Array) {
    try {
      const text = typeof envelope === "string" ? envelope : new TextDecoder("utf-8", { fatal: true }).decode(envelope);
      envelope = JSON.parse(text);
      // JS numbers cannot tell `1` from `1.0` or `1e0` after the parse; the reference reads `signed_at_ms` as a
      // u64 and refuses any other spelling, so the raw token must be plain digits (inside `ack_jcs`, a JSON string,
      // the key's quotes are escaped and never match here).
      for (const m of text.matchAll(/"signed_at_ms"\s*:\s*([^\s,}]*)/g)) {
        if (!/^(0|[1-9][0-9]*)$/.test(m[1] ?? "")) throw sigBad("signature.signed_at_ms is not an integer");
      }
    } catch (e) {
      if (e instanceof GateDeferredRefusedError) throw e;
      throw sigBad("the envelope is not JSON");
    }
  }
  if (!isObj(envelope)) throw sigBad("the envelope is not a JSON object");
  exactKeys(envelope, ENVELOPE_KEYS, "the envelope", "signature");
  const s = envelope.signature;
  if (!isObj(s)) throw sigBad("signature is not an object");
  exactKeys(s, SIGNATURE_KEYS, "signature", "signature");
  const ackJcs = envelope.ack_jcs;
  const signedAtMs = s.signed_at_ms;
  const keyId = s.key_id;
  const sigText = s.sig;
  if (
    !isStr(ackJcs) ||
    !isStr(s.leaf_sha256) ||
    typeof signedAtMs !== "number" ||
    !Number.isInteger(signedAtMs) ||
    signedAtMs < 0 ||
    !isStr(keyId) ||
    !isStr(sigText)
  ) {
    throw sigBad("an envelope value has the wrong type");
  }
  if (LONE_SURROGATE.test(ackJcs)) throw sigBad("ack_jcs is not valid UTF-8 text");
  const line = enc.encode(ackJcs);
  const leaf = sha256(line);
  if (s.leaf_sha256 !== "sha256:" + hex(leaf)) throw sigBad("signature.leaf_sha256 is not SHA-256 of ack_jcs");
  if (!Number.isSafeInteger(signedAtMs)) throw sigBad("signature.signed_at_ms is above 2^53 - 1");
  if (!KEY_ID.test(keyId)) throw sigBad("signature.key_id is not ed25519:<16 lowercase hex>");
  const pk =
    keys instanceof Map
      ? keys.get(keyId)
      : Object.prototype.hasOwnProperty.call(keys, keyId)
        ? (keys as Readonly<Record<string, Uint8Array>>)[keyId]
        : undefined;
  if (pk === undefined) throw sigBad(`key ${keyId} is not in force`);
  if (pk.length !== 32 || keyIdOf(pk) !== keyId) throw sigBad("the trusted key does not hash to its key id");
  const raw = sigText.length === SIGNATURE_B64_LEN ? b64urlDecodeStrict(sigText) : null;
  if (raw === null || raw.length !== 64) {
    throw sigBad("signature.sig is not 86 characters of canonical base64url without padding");
  }
  if (!verifyStrict(raw, deferredSigningMessage(leaf, signedAtMs), pk)) {
    throw sigBad("the signature does not verify (RFC 8032, strict)");
  }
  let parsed: unknown;
  let canonical: Uint8Array;
  try {
    parsed = JSON.parse(ackJcs);
    canonical = jcsCanonicalize(parsed);
  } catch {
    throw bad("ack_jcs is not I-JSON (malformed, or a lone surrogate escape)");
  }
  // A repeated key is caught here too: `JSON.parse` keeps the last, so the re-canonical line is shorter.
  need(hex(canonical) === hex(line), "ack_jcs is not the JCS of its own parse");
  const ack = checkDeferredAck(parsed);
  need(
    ack.answeredAtMs <= signedAtMs && signedAtMs < ack.decideByMs,
    "signature.signed_at_ms is not in [answered_at_ms, decide_by_ms)",
  );
  return {
    ack,
    ackJcs,
    signature: { leafSha256: s.leaf_sha256, signedAtMs, keyId, sig: sigText },
  };
}

// ── the decided answer (spec §5) ─────────────────────────────────────────────────────────────────────

function sameJson(x: unknown, y: unknown): boolean {
  if (x === undefined) return false;
  try {
    return hex(jcsCanonicalize(x)) === hex(jcsCanonicalize(y));
  } catch {
    return false;
  }
}

/** Spec §5: whether a decided v2 answer belongs to `ack`. `answer` is the v2 answer's JSON object (the parse of
 * a full form's `answer_jcs`), already verified as v2 by the caller. It links when its `format` is v2's (not
 * v3) and `prepare_id` is null; its tenant, env, flow, domain, attempt, ask, `inputs_hash` and `unit` are the
 * acknowledgement's; its `explore` is the acknowledgement's or null; `answered_at_ms` is in
 * `[ack.answered_at_ms, ack.decide_by_ms)`; and `control_gen` is at least the acknowledgement's. Throws
 * {@link GateDeferredRefusedError} (class `binding`). */
export function checkDecidedLink(ack: DeferredAck, answer: unknown): void {
  if (!isObj(answer)) throw bad("the decided answer is not a JSON object");
  need(answer.format === V2_FORMAT, `the decided answer is not ${V2_FORMAT}`);
  need(answer.prepare_id === null, "the decided answer carries a prepare_id");
  for (const [k, v] of [
    ["tenant", ack.tenant],
    ["env", ack.env],
    ["flow_id", ack.flowId],
    ["domain", ack.domain],
    ["attempt_id", ack.attemptId],
    ["ask_id", ack.askId],
    ["inputs_hash", ack.inputsHash],
  ] as const) {
    need(answer[k] === v, `the decided answer's ${k} is not the acknowledgement's`);
  }
  const unit = { source: ack.unit.source, digest: ack.unit.digest, unit_key_id: ack.unit.unitKeyId };
  need(sameJson(answer.unit, unit), "the decided answer's unit is not the acknowledgement's");
  const explore =
    ack.explore === null
      ? null
      : { arm: ack.explore.arm, propensity_bp: ack.explore.propensityBp, experiment_id: ack.explore.experimentId };
  need(
    answer.explore === null || sameJson(answer.explore, explore),
    "the decided answer's explore is neither the acknowledgement's nor null",
  );
  const answered = answer.answered_at_ms;
  need(
    isUint(answered) && ack.answeredAtMs <= answered && answered < ack.decideByMs,
    "the decided answer was not made in [answered_at_ms, decide_by_ms) of the acknowledgement",
  );
  const controlGen = answer.control_gen;
  need(
    isUint(controlGen) && controlGen >= ack.controlGen,
    "the decided answer's control_gen is older than the acknowledgement's",
  );
}
