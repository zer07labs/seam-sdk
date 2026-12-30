// The signed answer of decision-api, version 4 (`decision-api-gate-response.v4`): a full reader.
//
// It reads both forms, the full JSON one and the compact one that a record holds, checks the signature under
// keys that the caller trusts, and then every rule of the format. An answer is returned only when all of it
// holds; otherwise `GateAnswerRefusedError` names the first rule that failed. Vectors:
// `conformance/answer-v4/vectors.json`:
//
//     leaf    = SHA-256(JCS(answer))
//     node    = SHA-256(0x01 ‖ left ‖ right)                       (the tree has the shape of RFC 6962)
//     message = "decision-api-gate-response.v4" ‖ 0x0A ‖ root[32] ‖ u8(count) ‖ be64(signed_at_ms)
//
// The compact bytes are decoded to the same answer and written as JCS again, so both forms go through the
// same checks. **A model's option binds only inside the customer's signed limits.**

import { sha256 } from "@noble/hashes/sha256";
import { b64urlDecodeStrict, b64urlNoPad, be64, concat, enc, hasLoneSurrogate, isJsonObject } from "./bytes.js";
import { CommitmentRefusedError } from "./commitment_refused.js";
import { ed25519VerifyStrict, jcsCanonicalize } from "./crypto.js";
import { GateBlockRefusedError, type GateBodyV2 } from "./gate_v2.js";
import { InvalidDecisionIdError, parseDecisionId } from "./ids.js";

/** The answer's `format`, and the first bytes of the signed message. */
export const GATE_ANSWER_V4_FORMAT = "decision-api-gate-response.v4";
/** The first two bytes of the compact form. */
export const GATE_COMPACT_PREFIX_V4: readonly number[] = Object.freeze([0xd2, 0x04]);

/** An answer that is not decision-api's, or that nobody may use. `rule` names the first check that failed.
 * `compact_tag`, `compact_form`, `envelope`, `anchor`, `key_not_in_force` and `signature` say that it is not
 * decision-api's answer; every other name, that it is one nobody may use. */
export class GateAnswerRefusedError extends CommitmentRefusedError {
  constructor(rule: string) {
    super(rule);
    this.name = "GateAnswerRefusedError";
  }
}

/** One key the caller trusts for answers of this tenant and env. `publicKey` is 32 raw bytes. It is in force
 * from `notBeforeMs` until just before `notAfterMs` (`null`: no end). */
export interface GateAnswerKey {
  keyId: string;
  publicKey: Uint8Array;
  notBeforeMs: number;
  notAfterMs: number | null;
}

/** What the compact form leaves out, taken from the record that holds it. With a wrong value another answer
 * comes out, and its signature fails. */
export interface GateAnswerContext {
  tenant: string;
  env: string;
  flowId: string;
  domain: string;
  attemptId: string;
}

/** The full form of an answer, as JSON. */
export interface GateAnswerFull {
  answer_jcs: string;
  anchor: { leaf_index: number; leaf_sha256: string; path: string[]; root_sha256: string };
  signature: { root_sha256: string; count: number; signed_at_ms: number; key_id: string; sig: string };
}

/** An answer that passed every check. `answer` is the signed JSON object, `full` its full form. `binds` is
 * `"model"`, `"rule"` (a rule under a certificate) or `null`; `option` is what the agent must do then. */
export interface GateAnswerV4 {
  answer: Readonly<Record<string, unknown>>;
  reference: string;
  binds: "model" | "rule" | null;
  option: string | null;
  signedAtMs: number;
  full: GateAnswerFull;
}

type Obj = Record<string, any>;

const MAX_INT = Number.MAX_SAFE_INTEGER;
const MAX_WINDOW_MS = 3_600_000;
const DRAW_KEYS = ["value", "rate_bp"];
const KEYS = (
  "format tenant env flow_id domain attempt_id ask_id prepare_id inputs_hash unit action outcome route_reason path " +
  "instruction status explore score model_release manifest_hash model_observed identity_binding certificate_id config " +
  "policy_digest prereg_digest lifecycle hold_reason answered_at_ms execute_by_ms control_gen waiting_case " +
  "no_score_reason limits subject_tags"
).split(" ");
const NESTED: Record<string, string[]> = {
  unit: ["source", "digest", "unit_key_id"],
  instruction: ["kind", "option", "authority"],
  explore: ["arm", "propensity_bp", "experiment_id"],
  score: ["option", "probability", "threshold", "segment"],
  config: ["rev", "doc_sha256"],
  limits: ["result", "version", "key_id", "share_draw", "check_draw"],
};

// The compact form's lists. Their order is part of the format, and they never grow.
const SOURCES = ["decision_id", "business_event_id"];
const ACTIONS = ["automate", "advise", "route", "refused"];
/** The `instruction.kind` words. */
export const INSTRUCTION_KINDS = Object.freeze(["delegate", "option", "escalate", "refuse"] as const);
const PATHS = ["certified", "explore", "interim_rule:", "model_limits"];
/** The `explore.arm` words. */
export const EXPLORE_ARMS = Object.freeze(["explore", "control"] as const);
const NO_SCORE = ["scorer_failed", "rule", "draws_stopped", "refused", "not_asked"];
const ROUTE_REASONS = [
  "rule", "uncertified", "below_threshold", "cannot_tell", "option_not_automated", "drift_hold", "outcome_hold",
  "certificate_expired", "certificate_model_mismatch", "require_calibration", "cost", "cost_field_missing",
  "capacity_deferred", "model_failed", "outside_limits", "waiting_case",
];
const RULES = ["own_rule", "follow_model", "escalate"];
const AUTHORITIES = ["certificate", "exploration", "interim_rule", "rule", "control", "model_limits"];
const STATUSES = ["answered", "score_unavailable", "explore_skipped", "cap_exhausted", "paused", "withdrawn"];
const LIFECYCLES = ["setup", "settling", "certified", "held", "lapsed"];
const HOLDS = ["outcome_hold", "drift_hold"];
const BINDINGS = ["pinned", "alias", "unobservable"];
const RESULTS = [
  "inside", "no_limits", "not_checked", "other_release", "answer_not_allowed", "below_bar", "over_amount",
  "amount_unreadable", "outside_share", "held_back",
];

function need(ok: boolean, rule: string): asserts ok {
  if (!ok) throw new GateAnswerRefusedError(rule);
}

const matches = (rx: RegExp) => (x: unknown) => typeof x === "string" && rx.test(x);
const isId = matches(/^[A-Za-z0-9._:-]{1,128}$/);
const isReason = matches(/^[a-z][a-z0-9_]{0,63}$/);
const isHash = matches(/^sha256:[0-9a-f]{64}$/);
const isHex64 = matches(/^[0-9a-f]{64}$/);
const isHex8 = matches(/^[0-9a-f]{8}$/);
const isUuid7 = matches(/^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
const isTag = matches(/^hmac-sha256:[0-9a-f]{8}:[0-9a-f]{64}$/);
const isDrawKey = matches(/^hmac-sha256:[0-9a-f]{16}$/);
const isKeyId = matches(/^ed25519:[0-9a-f]{16}$/);
const isLabel = (x: unknown) =>
  typeof x === "string" && x !== "" && [...x].length <= 128 && !/\p{Cc}/u.test(x) && !hasLoneSurrogate(x);
const isInt = (x: unknown, low = 0, top = MAX_INT): x is number =>
  typeof x === "number" && Number.isInteger(x) && low <= x && x <= top;
const isShare = (x: unknown) => typeof x === "number" && x >= 0 && x <= 1;
const isPath = (x: unknown) =>
  typeof x === "string" &&
  (["certified", "explore", "model_limits"].includes(x) || (x.startsWith("interim_rule:") && isReason(x.slice(13))));
const oneOf = (words: readonly string[]) => (x: unknown) => typeof x === "string" && words.includes(x);
const opt = (form: (x: unknown) => boolean) => (x: unknown) => x === null || form(x);
const isDraw = opt((x) => isInt((x as Obj).value, 0, 9999) && isInt((x as Obj).rate_bp, 0, 10000));

const FORMS: [string, (x: unknown) => boolean][] = [
  ["tenant", isId],
  ["env", oneOf(["live", "sandbox"])],
  ["flow_id", isId],
  ["domain", isId],
  ["attempt_id", isId],
  ["ask_id", isUuid7],
  ["prepare_id", opt(isUuid7)],
  ["inputs_hash", isHash],
  ["unit.source", oneOf(SOURCES)],
  ["unit.digest", isHex64],
  ["unit.unit_key_id", opt(isHex8)],
  ["action", oneOf(ACTIONS)],
  ["outcome", opt(isLabel)],
  ["route_reason", opt(isReason)],
  ["path", opt(isPath)],
  ["instruction.kind", oneOf(INSTRUCTION_KINDS)],
  ["instruction.option", opt(isLabel)],
  ["instruction.authority", isReason],
  ["status", isReason],
  ["explore.arm", oneOf(EXPLORE_ARMS)],
  ["explore.propensity_bp", (x) => isInt(x, 1, 9999)],
  ["explore.experiment_id", isId],
  ["score.option", isLabel],
  ["score.probability", isShare],
  ["score.threshold", opt(isShare)],
  ["score.segment", opt(isLabel)],
  ["model_release", opt(isHash)],
  ["manifest_hash", opt(isHash)],
  ["model_observed", opt(isLabel)],
  ["identity_binding", opt(isReason)],
  ["certificate_id", opt(isHash)],
  ["config.rev", (x) => isInt(x)],
  ["config.doc_sha256", isHash],
  ["policy_digest", isHash],
  ["prereg_digest", opt(isHash)],
  ["lifecycle", isReason],
  ["hold_reason", opt(isReason)],
  ["answered_at_ms", (x) => isInt(x)],
  ["execute_by_ms", (x) => isInt(x)],
  ["control_gen", (x) => isInt(x)],
  ["waiting_case", opt((x) => typeof x === "string")],
  ["no_score_reason", opt(oneOf(NO_SCORE))],
  ["limits.result", isReason],
  ["limits.version", opt((x) => isInt(x))],
  ["limits.key_id", opt(isDrawKey)],
  ["limits.share_draw", isDraw],
  ["limits.check_draw", isDraw],
  ["subject_tags", (x) => Array.isArray(x) && x.every((t) => typeof t === "string")],
];

function hasKeys(o: object, names: readonly string[]): boolean {
  return Object.keys(o).length === names.length && names.every((k) => Object.hasOwn(o, k));
}

function checkShape(a: Obj): void {
  need(Object.hasOwn(a, "format") && a.format === GATE_ANSWER_V4_FORMAT, "format");
  need(hasKeys(a, KEYS), "answer_keys");
  const nested = (value: unknown, names: readonly string[]) => {
    need(isJsonObject(value), "answer_value");
    need(hasKeys(value, names), "answer_keys");
  };
  for (const [k, names] of Object.entries(NESTED)) {
    if (a[k] !== null || (k !== "explore" && k !== "score")) nested(a[k], names);
  }
  for (const draw of [a.limits.share_draw, a.limits.check_draw]) if (draw !== null) nested(draw, DRAW_KEYS);
  for (const [name, form] of FORMS) {
    const [top, sub] = name.split(".") as [string, string | undefined];
    if (sub !== undefined && a[top] === null) continue;
    need(form(sub === undefined ? a[top] : a[top][sub]), "answer_value");
  }
}

function checkAction(a: Obj): void {
  const { kind, option, authority } = a.instruction as Obj;
  const path = a.path as string | null;
  const interim = path !== null && path.startsWith("interim_rule:");
  const there = (...keys: readonly string[]) => keys.every((k) => a[k] !== null);
  const gone = (...keys: readonly string[]) => keys.every((k) => a[k] === null);
  // Where nothing binds, a word that the format does not name is accepted.
  const by = (...known: readonly string[]) => known.includes(authority) || !AUTHORITIES.includes(authority);

  need((option !== null) === (kind === "option"), "action");
  let ok: boolean;
  if (a.action === "automate") {
    const states =
      path === "certified"
        ? ["certified"]
        : path === "explore"
          ? ["settling"]
          : path === "model_limits"
            ? ["setup", "settling", "certified", "lapsed"]
            : [];
    ok =
      kind === "option" &&
      there("outcome") &&
      gone("route_reason") &&
      option === a.outcome &&
      states.includes(a.lifecycle) &&
      (authority === "model_limits" || (authority === "certificate" && path === "certified")) &&
      (path === "certified") === there("certificate_id");
  } else if (a.action === "advise") {
    ok =
      interim &&
      gone("outcome", "route_reason", "certificate_id") &&
      (kind === "option"
        ? authority === "model_limits" && path === "interim_rule:follow_model" && a.lifecycle !== "held"
        : kind === "delegate" && by("interim_rule"));
  } else if (a.action === "route") {
    ok =
      kind === "escalate" &&
      there("route_reason") &&
      gone("outcome", "certificate_id") &&
      (interim ? by("interim_rule") : path === null && by("certificate", "rule"));
  } else {
    ok =
      kind === "refuse" &&
      gone("outcome", "route_reason", "path", "certificate_id", "score", "explore") &&
      by("control");
  }
  need(ok, "action");
}

/** The actions a status word may stand with. A word that is not here is accepted, except on `automate`. */
const STATUS_ACTIONS = new Map<string, string[]>([
  ["answered", ["automate", "advise", "route"]],
  ["score_unavailable", ["advise"]],
  ["explore_skipped", ["advise"]],
  ["cap_exhausted", ["advise"]],
  ["paused", ["refused"]],
  ["withdrawn", ["refused"]],
]);

function checkLimits(a: Obj): void {
  const { result, version, key_id, share_draw: share, check_draw: check } = a.limits as Obj;
  const score = a.score as Obj | null;
  need((result === "not_checked") === (score === null), "limits");
  if (result === "no_limits") need(version === null, "limits");
  else if (result !== "not_checked") need(version !== null, "limits");
  need(version === null || version <= a.config.rev, "limits");
  if (["inside", "held_back", "outside_share"].includes(result)) {
    need(share !== null && share.value < share.rate_bp === (result !== "outside_share"), "limits");
  }
  if (result === "no_limits" || result === "not_checked") need(share === null, "limits");
  need((check !== null) === (result === "inside"), "limits");
  need((key_id !== null) === (share !== null), "limits");
  if (result === "inside" || result === "below_bar") {
    need(score !== null && score.threshold !== null, "limits");
    need(score.probability >= score.threshold === (result === "inside"), "limits");
  }
  if (a.route_reason === "outside_limits") {
    need(!["inside", "no_limits", "not_checked", "held_back"].includes(result), "limits");
  }
}

/** Tenant, flow and placement of a decision id. */
function namedCase(x: string): string[] {
  try {
    const d = parseDecisionId(x);
    need("form" in d && d.form === 2, "waiting_case");
  } catch (e) {
    if (e instanceof InvalidDecisionIdError) throw new GateAnswerRefusedError("waiting_case");
    throw e;
  }
  return x.split(":").slice(1, 4);
}

function checkWaitingCase(a: Obj): void {
  if (a.waiting_case === null) {
    need(a.route_reason !== "waiting_case", "waiting_case");
    return;
  }
  const named = namedCase(a.waiting_case);
  need(named[0] === a.tenant && named[1] === a.flow_id, "waiting_case");
  need(namedCase(a.attempt_id).every((part, i) => part === named[i]), "waiting_case");
  need(a.action === "route" || a.action === "refused", "waiting_case");
  if (a.action === "route") {
    need(
      a.route_reason === "waiting_case" &&
        a.instruction.authority === "rule" &&
        ["path", "score", "explore", "model_release"].every((k) => a[k] === null) &&
        a.no_score_reason === "not_asked",
      "waiting_case",
    );
  }
}

/** Every rule on the answer itself, in the format's order. Returns what binds. */
function checkAnswer(a: Obj, signedAtMs: number): GateAnswerV4["binds"] {
  checkShape(a);
  const { action, status, lifecycle, explore, score, route_reason, instruction: ins } = a;
  const why = a.no_score_reason as string | null;
  const answered = a.answered_at_ms as number;
  const executeBy = a.execute_by_ms as number;

  need(answered < executeBy && executeBy - answered <= MAX_WINDOW_MS, "time_order");
  need(answered <= signedAtMs && signedAtMs < executeBy, "time_order");
  need((a.unit.unit_key_id === null) === (a.unit.source === "decision_id"), "unit");
  checkAction(a);

  need((STATUS_ACTIONS.get(status) ?? ["advise", "route", "refused"]).includes(action), "status");
  need(status !== "score_unavailable" || (ins.kind === "delegate" && score === null), "status");
  need((a.prereg_digest !== null) === (lifecycle === "settling"), "status");
  need((a.hold_reason !== null) === (lifecycle === "held"), "status");

  const arm = explore === null ? null : explore.arm;
  need(arm === null || lifecycle === "settling", "explore");
  const drawn =
    a.path === "explore" || (action === "advise" && (status === "explore_skipped" || status === "cap_exhausted"));
  need(drawn === (arm === "explore"), "explore");
  need(arm !== "control" || action === "advise" || action === "route", "explore");

  const failedOrNotAsked = why === "scorer_failed" || why === "not_asked";
  need((a.manifest_hash !== null) === (score !== null), "score");
  need(score !== null || a.model_observed === null, "score");
  need(score !== null ? a.model_release !== null : a.model_release === null || failedOrNotAsked, "score");
  need((a.identity_binding !== null) === (a.model_release !== null), "score");

  need((why === null) === (score !== null), "no_score_reason");
  need((why === "refused") === (action === "refused"), "no_score_reason");
  need(status !== "score_unavailable" || failedOrNotAsked, "no_score_reason");
  need(action !== "automate" || score !== null || why === "rule", "no_score_reason");
  need(route_reason !== "rule" || why === "rule", "no_score_reason");
  if (action === "route") {
    need((why === "scorer_failed") === (route_reason === "model_failed"), "no_score_reason");
  }

  checkLimits(a);

  // A model's option binds only inside the customer's limits: all three together, or none of them.
  const byModel = ins.kind === "option" && score !== null;
  need(byModel === (ins.authority === "model_limits"), "model_option");
  need(byModel === (a.limits.result === "inside"), "model_option");
  need(!byModel || ins.option === score.option, "model_option");

  checkWaitingCase(a);
  const tags = a.subject_tags as string[];
  need(tags.length <= 16 && tags.every(isTag), "subject_tags");
  need(tags.every((t, i) => i === 0 || tags[i - 1]! < t), "subject_tags");
  return byModel ? "model" : ins.kind === "option" ? "rule" : null;
}

const node = (left: Uint8Array, right: Uint8Array) => sha256(concat(Uint8Array.of(1), left, right));

/** The root that an audit path leads to (RFC 9162, 2.1.3.2), or null when its length is wrong. */
function rootOf(leaf: Uint8Array, index: number, count: number, path: Uint8Array[]): Uint8Array | null {
  let i = index;
  let last = count - 1;
  let at = leaf;
  for (const p of path) {
    if (last === 0) return null;
    if (i & 1 || i === last) {
      at = node(p, at);
      while (!(i & 1) && i !== 0) {
        i >>= 1;
        last >>= 1;
      }
    } else {
      at = node(at, p);
    }
    i >>= 1;
    last >>= 1;
  }
  return last === 0 ? at : null;
}

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const hashText = (b: Uint8Array) => "sha256:" + hex(b);

/** Key, signature, then the answer. The anchor of `full` is already checked against `root`. */
function verify(
  full: GateAnswerFull,
  root: Uint8Array,
  sig: Uint8Array,
  keys: Iterable<GateAnswerKey>,
): GateAnswerV4 {
  const s = full.signature;
  let a: unknown = null;
  try {
    a = JSON.parse(full.answer_jcs);
  } catch {
    // Refused below: the time cannot be read.
  }
  const at = isJsonObject(a) && Object.hasOwn(a, "answered_at_ms") ? a.answered_at_ms : null;
  const key = [...keys].find((k) => k.keyId === s.key_id);
  need(key !== undefined && isInt(at), "key_not_in_force");
  need(key.notBeforeMs <= at && (key.notAfterMs === null || at < key.notAfterMs), "key_not_in_force");
  const message = concat(
    enc.encode(GATE_ANSWER_V4_FORMAT + "\n"),
    root,
    Uint8Array.of(s.count),
    be64("signed_at_ms", s.signed_at_ms),
  );
  need(ed25519VerifyStrict(sig, message, key.publicKey), "signature");
  // A doubled key, a space or a number in another form does not come back as the same text.
  let canonical = false;
  try {
    canonical = Buffer.from(jcsCanonicalize(a)).equals(Buffer.from(full.answer_jcs, "utf8"));
  } catch {
    // Refused below.
  }
  need(canonical, "answer_json");
  const answer = a as Obj;
  const binds = checkAnswer(answer, s.signed_at_ms);
  return {
    answer,
    reference: "decision-api:" + full.anchor.leaf_sha256,
    binds,
    option: answer.instruction.option,
    signedAtMs: s.signed_at_ms,
    full,
  };
}

/** `full` as plain JSON values, read once: what is hashed is then also what is checked and returned, whatever the
 * caller's object does meanwhile. */
function snapshot(full: unknown): unknown {
  try {
    return JSON.parse(JSON.stringify(full));
  } catch {
    throw new GateAnswerRefusedError("envelope");
  }
}

/** Read the full form: the parsed JSON `{answer_jcs, anchor, signature}`. `keys` are the ones the caller
 * trusts for this tenant and env. Throws {@link GateAnswerRefusedError}. */
export function readGateAnswerV4(input: unknown, keys: Iterable<GateAnswerKey>): GateAnswerV4 {
  const rule = "envelope";
  const full = snapshot(input);
  need(isJsonObject(full) && hasKeys(full, ["answer_jcs", "anchor", "signature"]), rule);
  const { answer_jcs: text, anchor, signature: s } = full;
  need(typeof text === "string" && !hasLoneSurrogate(text), rule);
  need(isJsonObject(anchor) && hasKeys(anchor, ["leaf_index", "leaf_sha256", "path", "root_sha256"]), rule);
  need(isJsonObject(s) && hasKeys(s, ["root_sha256", "count", "signed_at_ms", "key_id", "sig"]), rule);
  need([anchor.leaf_sha256, anchor.root_sha256, s.root_sha256].every(isHash), rule);
  const path = anchor.path;
  need(Array.isArray(path) && path.length <= 8 && path.every(isHash), rule);
  need(isInt(s.count, 1, 255) && isInt(anchor.leaf_index, 0, s.count - 1), rule);
  need(isInt(s.signed_at_ms) && isKeyId(s.key_id) && typeof s.sig === "string", rule);
  let sig: Uint8Array;
  try {
    sig = b64urlDecodeStrict(s.sig);
  } catch {
    throw new GateAnswerRefusedError(rule);
  }
  need(sig.length === 64, rule);

  const leaf = sha256(enc.encode(text));
  need(hashText(leaf) === anchor.leaf_sha256, "anchor");
  const steps = (path as string[]).map((p) => new Uint8Array(Buffer.from(p.slice(7), "hex")));
  const root = rootOf(leaf, anchor.leaf_index, s.count, steps);
  need(root !== null && hashText(root) === anchor.root_sha256 && anchor.root_sha256 === s.root_sha256, "anchor");
  return verify(full as unknown as GateAnswerFull, root, sig, keys);
}

const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/** The compact form's values. Anything that has a second spelling is `compact_form`. */
class Cursor {
  private i = 0;
  constructor(private readonly b: Uint8Array) {}

  take(n: number): Uint8Array {
    need(n <= this.b.length - this.i, "compact_form");
    this.i += n;
    return this.b.subarray(this.i - n, this.i);
  }
  done(): boolean {
    return this.i === this.b.length;
  }
  u8(): number {
    return this.take(1)[0]!;
  }
  u16(): number {
    return this.u8() * 256 + this.u8();
  }
  varint(): number {
    let v = 0;
    for (let k = 0; k < 8; k++) {
      const c = this.u8();
      v += (c & 0x7f) * 2 ** (7 * k);
      if (c < 0x80) {
        need((k === 0 || c !== 0) && v <= MAX_INT, "compact_form");
        return v;
      }
    }
    throw new GateAnswerRefusedError("compact_form");
  }
  text(): string {
    const raw = this.take(this.varint());
    need(raw.length > 0, "compact_form");
    try {
      return utf8.decode(raw);
    } catch {
      throw new GateAnswerRefusedError("compact_form");
    }
  }
  pick(words: readonly string[]): string {
    const i = this.u8();
    need(i < words.length, "compact_form");
    return words[i]!;
  }
  sym(words: readonly string[]): string {
    const i = this.u8();
    if (i !== 0xff) {
      need(i < words.length, "compact_form");
      return words[i]!;
    }
    const word = this.text();
    need(!words.includes(word), "compact_form");
    return word;
  }
  hash(): string {
    return hashText(this.take(32));
  }
  uuid(): string {
    const h = hex(this.take(16));
    const text = [h.slice(0, 8), h.slice(8, 12), h.slice(12, 16), h.slice(16, 20), h.slice(20)].join("-");
    need(isUuid7(text), "compact_form");
    return text;
  }
  share(): number {
    const raw = this.take(8);
    const x = new DataView(raw.buffer, raw.byteOffset, 8).getFloat64(0);
    need(x >= 0 && x <= 1 && !Object.is(x, -0), "compact_form");
    return x;
  }
  draw(): Obj {
    return { value: this.u16(), rate_bp: this.u16() };
  }
}

function decode(c: Cursor, context: GateAnswerContext): [GateAnswerFull, Uint8Array, Uint8Array] {
  const rule = "compact_form";
  const bits = c.u16();
  const has = (n: number) => ((bits >> n) & 1) === 1;
  const scored = has(5);
  need(!has(14) && (scored ? !has(13) : !has(6) && !has(7) && !has(12)), rule);
  // The order of the reads below is the order of the bytes.
  const a: Obj = {
    format: GATE_ANSWER_V4_FORMAT,
    tenant: context.tenant,
    env: context.env,
    flow_id: context.flowId,
    domain: context.domain,
    attempt_id: context.attemptId,
  };
  a.ask_id = c.uuid();
  a.prepare_id = has(0) ? c.uuid() : null;
  a.inputs_hash = c.hash();
  const source = c.pick(SOURCES);
  const digest = hex(c.take(32));
  a.unit = { source, digest, unit_key_id: source === "business_event_id" ? hex(c.take(4)) : null };
  a.action = c.pick(ACTIONS);
  a.outcome = has(1) ? c.text() : null;
  a.route_reason = has(2) ? c.sym(ROUTE_REASONS) : null;
  a.path = has(3) ? c.pick(PATHS) : null;
  if (a.path === "interim_rule:") {
    a.path += c.sym(RULES);
    need(isPath(a.path), rule);
  }
  const kind = c.pick(INSTRUCTION_KINDS);
  const option = has(11) ? c.text() : null;
  a.instruction = { kind, option, authority: c.sym(AUTHORITIES) };
  a.status = c.sym(STATUSES);
  a.explore = has(4) ? { arm: c.pick(EXPLORE_ARMS), propensity_bp: c.u16(), experiment_id: c.text() } : null;
  a.score = scored
    ? {
        option: c.text(),
        probability: c.share(),
        threshold: has(6) ? c.share() : null,
        segment: has(7) ? c.text() : null,
      }
    : null;
  a.model_release = scored || has(13) ? c.hash() : null;
  a.manifest_hash = scored ? c.hash() : null;
  a.model_observed = has(12) ? c.text() : null;
  a.identity_binding = scored || has(13) ? c.sym(BINDINGS) : null;
  a.certificate_id = has(8) ? c.hash() : null;
  a.config = { rev: c.varint(), doc_sha256: c.hash() };
  a.policy_digest = c.hash();
  a.prereg_digest = has(9) ? c.hash() : null;
  a.lifecycle = c.sym(LIFECYCLES);
  a.hold_reason = has(10) ? c.sym(HOLDS) : null;
  a.answered_at_ms = c.varint();
  a.execute_by_ms = a.answered_at_ms + c.varint();
  a.control_gen = c.varint();
  a.waiting_case = has(15) ? c.text() : null;
  a.no_score_reason = scored ? null : c.pick(NO_SCORE);
  const result = c.sym(RESULTS);
  const parts = c.u8();
  need(parts < 16, rule);
  a.limits = {
    result,
    version: parts & 1 ? c.varint() : null,
    key_id: parts & 2 ? "hmac-sha256:" + hex(c.take(8)) : null,
    share_draw: parts & 4 ? c.draw() : null,
    check_draw: parts & 8 ? c.draw() : null,
  };
  a.subject_tags = Array.from({ length: c.u8() }, () => `hmac-sha256:${hex(c.take(4))}:${hex(c.take(32))}`);
  const index = c.u8();
  const steps = Array.from({ length: c.u8() }, () => c.take(32));
  const count = c.u8();
  const signedAtMs = a.answered_at_ms + c.varint();
  const keyId = "ed25519:" + hex(c.take(8));
  const sig = c.take(64);
  need(c.done() && index < count && Math.max(signedAtMs, a.execute_by_ms) <= MAX_INT, rule);

  let jcs: Uint8Array;
  try {
    jcs = jcsCanonicalize(a);
  } catch {
    throw new GateAnswerRefusedError(rule); // only a context that is not text
  }
  const leaf = sha256(jcs);
  const root = rootOf(leaf, index, count, steps);
  need(steps.length <= 8 && root !== null, rule);
  const full: GateAnswerFull = {
    answer_jcs: utf8.decode(jcs),
    anchor: { leaf_index: index, leaf_sha256: hashText(leaf), path: steps.map(hashText), root_sha256: hashText(root) },
    signature: {
      root_sha256: hashText(root),
      count,
      signed_at_ms: signedAtMs,
      key_id: keyId,
      sig: b64urlNoPad(sig),
    },
  };
  return [full, root, sig];
}

function compactBody(compact: Uint8Array): Cursor {
  need(compact.length >= 2 && GATE_COMPACT_PREFIX_V4.every((x, i) => compact[i] === x), "compact_tag");
  return new Cursor(compact.subarray(2));
}

/** Read the compact form, the bytes under Gate block tag `0x04`. `context` is what the record says; `keys` are
 * the ones the caller trusts for this tenant and env. Throws {@link GateAnswerRefusedError}. */
export function readCompactGateAnswerV4(
  compact: Uint8Array,
  context: GateAnswerContext,
  keys: Iterable<GateAnswerKey>,
): GateAnswerV4 {
  const [full, root, sig] = decode(compactBody(compact), context);
  return verify(full, root, sig, keys);
}

// ── the answer in a sealed record ───────────────────────────────────────────

/** Tag `0x04`: the payload is the compact form of an answer v4. */
export const GATE_BLOCK_TAG_DECISION_API_V4 = 0x04;
/** Tag `0xFF`: test and fixture blocks only. */
export const GATE_BLOCK_TAG_TEST = 0xff;

export type GateUnitSource = "decision_id" | "business_event_id";
export type GateInstructionKind = (typeof INSTRUCTION_KINDS)[number];
export type GateExploreArm = (typeof EXPLORE_ARMS)[number];

/** What a record's own rules, or a reader of the record, need of its answer. `explore_arm` is `null` when the
 * answer carries no `explore`. `revealed_draw` is a draw that was acted on: action `automate`, path `explore`
 * and arm `explore`. */
export interface GateAnswerFacts {
  inputs_hash: Uint8Array;
  unit_source: GateUnitSource;
  unit_digest: Uint8Array;
  /** Set only for a `business_event_id` unit. */
  unit_key_id: string | null;
  policy_digest: Uint8Array;
  /** Lowercase hyphenated UUID text, or `null`. */
  prepare_id: string | null;
  explore: boolean;
  instruction: GateInstructionKind;
  explore_arm: GateExploreArm | null;
  /** The answer's authority is `exploration`, whether or not it carries `explore`. */
  by_exploration: boolean;
  revealed_draw: boolean;
}

/** The compact answer of an answered Gate body, by its block tag: tag `0x04` with a payload that starts
 * `0xD2 0x04`. Refuses `gate_block_not_answered`, `gate_block_tag04_prefix` (tag 4, another start),
 * `gate_block_tag_retired` (2 and 3: older answers, which nobody reads any more), `gate_block_tag_test` (`0xFF`)
 * and `gate_block_tag_unassigned`. A Gate body v3 (`gate_v3.ts`) reads the same way. */
export function sealableAnswer(
  gate: GateBodyV2 | { readonly status: "answered"; readonly tag: number; readonly payload: Uint8Array },
): Uint8Array {
  if (gate.status !== "answered") throw new GateBlockRefusedError("gate_block_not_answered");
  const { tag, payload } = gate;
  if (tag === GATE_BLOCK_TAG_DECISION_API_V4) {
    if (GATE_COMPACT_PREFIX_V4.every((x, i) => payload[i] === x)) return payload;
    throw new GateBlockRefusedError("gate_block_tag04_prefix");
  }
  if (tag === 2 || tag === 3) throw new GateBlockRefusedError("gate_block_tag_retired");
  throw new GateBlockRefusedError(tag === GATE_BLOCK_TAG_TEST ? "gate_block_tag_test" : "gate_block_tag_unassigned");
}

/** The facts of a compact answer whose form is right (`compact_tag`, `compact_form`); any other is
 * `answer_unreadable`. **It does not say that the answer is decision-api's or may be used:** its signature and its
 * other rules are {@link readCompactGateAnswerV4}'s, and the verdict on a record does not hang on them. */
export function compactAnswerFacts(payload: Uint8Array): GateAnswerFacts {
  let full: GateAnswerFull;
  try {
    const nobody = { tenant: "", env: "", flowId: "", domain: "", attemptId: "" };
    [full] = decode(compactBody(Uint8Array.from(payload)), nobody);
  } catch (e) {
    if (e instanceof GateAnswerRefusedError) throw new GateBlockRefusedError("answer_unreadable");
    throw e;
  }
  const a = JSON.parse(full.answer_jcs);
  const raw = (h: string) => Uint8Array.from(Buffer.from(h.replace("sha256:", ""), "hex"));
  const arm: GateExploreArm | null = a.explore?.arm ?? null;
  return {
    inputs_hash: raw(a.inputs_hash),
    unit_source: a.unit.source,
    unit_digest: raw(a.unit.digest),
    unit_key_id: a.unit.unit_key_id,
    policy_digest: raw(a.policy_digest),
    prepare_id: a.prepare_id,
    explore: arm !== null,
    instruction: a.instruction.kind,
    explore_arm: arm,
    by_exploration: a.instruction.authority === "exploration",
    revealed_draw: a.action === "automate" && a.path === "explore" && arm === "explore",
  };
}
