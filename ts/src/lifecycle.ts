// The request half of the decision lifecycle (seam-runtime `docs/specs/decision-lifecycle-api.v1.md`, L0.5c).
//
// The typed case a gated decision is decided on ({@link GateCase}), the unit it belongs to ({@link GateUnit}),
// decision-api's signed answer carried as its exact bytes ({@link GateAnswer}), and the checks the client runs
// before any RPC. Mirrors the Python SDK's `seam_sdk._lifecycle` rule for rule. Only the wire-pinned shapes
// are checked here: the grammars, the oneofs, the UUIDv7 and v2 decision-id forms, and the `prepareId` ↔
// `decisionId` pairing. The case schema, act-by and policy rules are the server's.
//
// Dark by construction: every option defaults to absent, and an absent option leaves its proto field unset,
// so a call that passes none of them sends exactly the bytes it sent before. A runtime that does not
// implement the lifecycle refuses each field, and the `PrepareDecision` verb, with `INVALID_ARGUMENT`
// `GATE_LIFECYCLE_NOT_BUILT` ({@link isLifecycleNotBuilt}).

import { create, type MessageInitShape } from "@bufbuild/protobuf";
import {
  GateAnswerSchema,
  GateCaseSchema,
  GateUnitSchema,
  PrepareDecisionRequestSchema,
  type GateAnswer as GateAnswerMessage,
} from "../gen/seam/api/v1/seam_pb.js";
import {
  InvalidDecisionIdError,
  InvalidSessionIdError,
  newSessionId,
  parseDecisionId,
  validateSessionId,
} from "./ids.js";

/** The domain grammar: an **id**, 1-128 bytes of `[A-Za-z0-9._:-]` (`seam.proto` `GateCase.domain`). */
const DOMAIN = /^[A-Za-z0-9._:-]{1,128}$/;
/** A case key: 1-64 of `[A-Za-z0-9_]` (v2 typed-case grammar). */
const CASE_KEY = /^[A-Za-z0-9_]{1,64}$/;
/** The largest number magnitude a case value may carry: 2^53 − 1 (`Number.MAX_SAFE_INTEGER`). */
export const CASE_NUMBER_MAX = Number.MAX_SAFE_INTEGER;
/** `businessEventId`: 1-256 UTF-8 bytes, used as given. */
export const BUSINESS_EVENT_ID_MAX_BYTES = 256;
const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;
const UTF8 = new TextEncoder();

/** A decision-lifecycle argument the SDK refuses before any RPC. `reason` says which rule. */
export class InvalidGateRequestError extends Error {
  override readonly name: string = "InvalidGateRequestError";
  constructor(
    /** Which rule refused it, in words. */
    readonly reason: string,
  ) {
    super(`invalid gate request: ${reason}`);
  }
}

/** A case value: a non-empty string, a number of magnitude at most 2^53 − 1, or a boolean. */
export type GateCaseValue = string | number | boolean;

function typeName(v: unknown): string {
  if (v === null) return "null";
  if (Array.isArray(v)) return "array";
  return typeof v;
}

function checkCaseValue(key: string, value: unknown): void {
  if (typeof value === "boolean") return;
  if (typeof value === "number") {
    // An overflowed literal (`1e400`) parses to Infinity and is refused here, as is NaN.
    if (!Number.isFinite(value) || Math.abs(value) > CASE_NUMBER_MAX) {
      throw new InvalidGateRequestError(
        `case value ${JSON.stringify(key)}: a number must be finite with magnitude at most 2^53-1`,
      );
    }
    return;
  }
  if (typeof value === "string") {
    if (value === "") {
      throw new InvalidGateRequestError(`case value ${JSON.stringify(key)}: a string must be non-empty`);
    }
    if (LONE_SURROGATE.test(value)) {
      throw new InvalidGateRequestError(
        `case value ${JSON.stringify(key)}: a lone surrogate is not valid I-JSON`,
      );
    }
    return;
  }
  throw new InvalidGateRequestError(
    `case value ${JSON.stringify(key)}: must be a non-empty string, a number or a boolean ` +
      `(got ${typeName(value)}; the case is flat and has no null)`,
  );
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
}

/** A real copy of `bytes`. `Uint8Array.prototype.slice` on a Node `Buffer` returns a view sharing its memory,
 * so a subclass's own `slice` is never trusted to copy. */
function copyBytes(bytes: Uint8Array): Uint8Array {
  const out = new Uint8Array(bytes.length);
  out.set(bytes);
  return out;
}

function checkCase(parsed: unknown): Record<string, unknown> {
  if (!isPlainObject(parsed)) throw new InvalidGateRequestError("the case must be a JSON object");
  // A symbol or non-enumerable key would be dropped silently by JSON.stringify: refuse it instead.
  if (Reflect.ownKeys(parsed).length !== Object.keys(parsed).length) {
    throw new InvalidGateRequestError("a case key must be an enumerable string key");
  }
  for (const key of Object.keys(parsed)) {
    if (!CASE_KEY.test(key)) {
      throw new InvalidGateRequestError("a case key must be 1-64 characters of [A-Za-z0-9_]");
    }
    checkCaseValue(key, parsed[key]);
  }
  return parsed;
}

/** How many member names a flat, already-valid JSON object text carries: every string token followed by
 * `:`. `JSON.parse` keeps the last of a repeated name silently; counting the names in the text is how a
 * repeat is seen. Only ever run on text `JSON.parse` accepted and {@link checkCase} found flat. */
function memberNameCount(text: string): number {
  let count = 0;
  let i = 0;
  while (i < text.length) {
    if (text[i] !== '"') {
      i += 1;
      continue;
    }
    i += 1;
    while (i < text.length && text[i] !== '"') i += text[i] === "\\" ? 2 : 1;
    i += 1; // the closing quote
    let j = i;
    while (j < text.length && " \t\n\r".includes(text[j] as string)) j += 1;
    if (text[j] === ":") count += 1;
  }
  return count;
}

function caseBytes(c: Record<string, GateCaseValue> | Uint8Array): Uint8Array {
  if (c instanceof Uint8Array) {
    // Copied first: the caller's buffer may change after this returns, and what is checked is what is sent.
    const raw = copyBytes(c);
    let text: string;
    try {
      // `fatal`: invalid UTF-8 is refused, never replaced. `ignoreBOM`: a BOM stays in, and JSON refuses it.
      text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(raw);
    } catch {
      throw new InvalidGateRequestError("the case bytes are not UTF-8");
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch (e) {
      throw new InvalidGateRequestError(`the case bytes are not JSON (${(e as Error).message})`);
    }
    const obj = checkCase(parsed);
    if (memberNameCount(text) !== Object.keys(obj).length) {
      throw new InvalidGateRequestError("the case repeats a key (I-JSON forbids duplicates)");
    }
    return raw; // sent as given: the digest is the server's (JCS), never the client's
  }
  if (typeof c !== "object" || c === null) {
    throw new TypeError(`the case must be a plain object or the JSON object's bytes, not ${typeName(c)}`);
  }
  // A class instance, Map or array is refused by checkCase; a plain object is copied first, so a caller
  // mutating it later cannot change what was checked (and a getter is read exactly once).
  if (isPlainObject(c) && Reflect.ownKeys(c).length !== Object.keys(c).length) {
    throw new InvalidGateRequestError("a case key must be an enumerable string key");
  }
  const copied = checkCase(isPlainObject(c) ? { ...c } : c);
  return UTF8.encode(JSON.stringify(copied));
}

/**
 * The typed case decision-api decides (`seam.api.v1.GateCase`).
 *
 * `domain` is the decision domain `gate_policy` names (1-128 of `[A-Za-z0-9._:-]`). `case` is the case: a flat
 * plain object (keys 1-64 of `[A-Za-z0-9_]`; values a non-empty string, a finite number of magnitude at most
 * 2^53 − 1, or a boolean; no `null`), or that JSON object's UTF-8 bytes, which are checked and then sent
 * exactly as given. Both are checked when the case is built, so a bad case never reaches the wire.
 */
export class GateCase {
  readonly domain: string;
  readonly #caseJson: Uint8Array;

  constructor(domain: string, c: Record<string, GateCaseValue> | Uint8Array) {
    if (typeof domain !== "string" || !DOMAIN.test(domain)) {
      throw new InvalidGateRequestError("the domain must be 1-128 characters of [A-Za-z0-9._:-]");
    }
    this.domain = domain;
    this.#caseJson = caseBytes(c);
    Object.freeze(this);
  }

  /** The exact bytes sent as `GateCase.case_json` (a fresh copy each read: what was checked is what is sent). */
  get caseJson(): Uint8Array {
    return copyBytes(this.#caseJson);
  }

  /** The `seam.api.v1.GateCase` init this case sends. */
  toMessageInit(): MessageInitShape<typeof GateCaseSchema> {
    return { domain: this.domain, caseJson: copyBytes(this.#caseJson) };
  }
}

function v2DecisionId(value: unknown, what: string): string {
  if (typeof value !== "string") throw new TypeError(`${what} must be a string, not ${typeName(value)}`);
  let parsed;
  try {
    parsed = parseDecisionId(value);
  } catch (e) {
    if (e instanceof InvalidDecisionIdError) throw new InvalidGateRequestError(`${what}: ${e.reason}`);
    throw e;
  }
  if (!("form" in parsed) || parsed.form !== 2) {
    throw new InvalidGateRequestError(
      `${what} must be a v2 decision id dec:{tenant}:{flow_id}:{l|s<version>}:{uuidv7}`,
    );
  }
  return value;
}

function uuid7(value: unknown, what: string): string {
  if (typeof value !== "string") throw new TypeError(`${what} must be a string, not ${typeName(value)}`);
  try {
    return validateSessionId(value);
  } catch (e) {
    if (e instanceof InvalidSessionIdError) throw new InvalidGateRequestError(`${what}: ${e.reason}`);
    throw e;
  }
}

/**
 * The unit a decision belongs to (`seam.api.v1.GateUnit`): exactly one of `businessEventId` (the caller's
 * business event, 1-256 UTF-8 bytes) or `unitRef` (the v2 decision id of the unit's first record, for a
 * retry or a compliance of it). Build it with {@link GateUnit.businessEvent} or {@link GateUnit.firstDecision}.
 */
export class GateUnit {
  private constructor(
    readonly businessEventId: string | undefined,
    readonly unitRef: string | undefined,
  ) {
    Object.freeze(this);
  }

  /** The unit is the caller's business event `businessEventId` (1-256 UTF-8 bytes, used as given). */
  static businessEvent(businessEventId: string): GateUnit {
    if (typeof businessEventId !== "string") throw new TypeError("businessEventId must be a string");
    if (LONE_SURROGATE.test(businessEventId)) {
      throw new InvalidGateRequestError("businessEventId is not valid UTF-8 (a lone surrogate)");
    }
    const n = UTF8.encode(businessEventId).length;
    if (n < 1 || n > BUSINESS_EVENT_ID_MAX_BYTES) {
      throw new InvalidGateRequestError("businessEventId must be 1-256 UTF-8 bytes");
    }
    return new GateUnit(businessEventId, undefined);
  }

  /** The unit is the one whose first record is the v2 decision id `unitRef`. */
  static firstDecision(unitRef: string): GateUnit {
    return new GateUnit(undefined, v2DecisionId(unitRef, "unitRef"));
  }

  /** The `seam.api.v1.GateUnit` init this unit sends. */
  toMessageInit(): MessageInitShape<typeof GateUnitSchema> {
    return this.businessEventId !== undefined
      ? { unit: { case: "businessEventId", value: this.businessEventId } }
      : { unit: { case: "unitRef", value: this.unitRef as string } };
  }
}

/** The first two bytes of decision-api's compact answer v4. */
const COMPACT_MAGIC = [0xd2, 0x04] as const;

/**
 * decision-api's signed answer as its exact bytes (`seam.api.v1.GateAnswer`): exactly one of the full JSON
 * form or the compact form (starting `0xD2 0x04`). Presented on a commit when the runtime may no longer hold
 * the prepared answer; the runtime verifies it and never trusts it.
 */
export class GateAnswer {
  readonly #fullJson: Uint8Array | undefined;
  readonly #compact: Uint8Array | undefined;

  constructor(form: { fullJson: Uint8Array; compact?: undefined } | { compact: Uint8Array; fullJson?: undefined }) {
    const { fullJson, compact } = (form ?? {}) as { fullJson?: unknown; compact?: unknown };
    if ((fullJson == null) === (compact == null)) {
      throw new InvalidGateRequestError("an answer is exactly one of fullJson or compact");
    }
    const raw = fullJson ?? compact;
    if (!(raw instanceof Uint8Array)) throw new TypeError("an answer form must be a Uint8Array");
    if (raw.length === 0) throw new InvalidGateRequestError("an answer form must be non-empty");
    if (compact != null && !(raw[0] === COMPACT_MAGIC[0] && raw[1] === COMPACT_MAGIC[1])) {
      throw new InvalidGateRequestError("a compact answer must start 0xD2 0x04");
    }
    this.#fullJson = fullJson == null ? undefined : copyBytes(raw);
    this.#compact = compact == null ? undefined : copyBytes(raw);
    Object.freeze(this);
  }

  /** The full JSON form, or `undefined` (a fresh copy each read). */
  get fullJson(): Uint8Array | undefined {
    return this.#fullJson === undefined ? undefined : copyBytes(this.#fullJson);
  }

  /** The compact form, or `undefined` (a fresh copy each read). */
  get compact(): Uint8Array | undefined {
    return this.#compact === undefined ? undefined : copyBytes(this.#compact);
  }

  /** Check a received `seam.api.v1.GateAnswer` (a {@link PrepareDecisionResponse}'s `answer`, say). */
  static fromMessage(answer: GateAnswerMessage): GateAnswer {
    const form = answer?.form;
    if (form?.case === "fullJson") return new GateAnswer({ fullJson: form.value });
    if (form?.case === "compact") return new GateAnswer({ compact: form.value });
    throw new InvalidGateRequestError("the answer carries no form");
  }

  /** The `seam.api.v1.GateAnswer` init this answer sends. */
  toMessageInit(): MessageInitShape<typeof GateAnswerSchema> {
    return this.#fullJson !== undefined
      ? { form: { case: "fullJson", value: copyBytes(this.#fullJson) } }
      : { form: { case: "compact", value: copyBytes(this.#compact as Uint8Array) } };
  }
}

/** The decision-lifecycle options of `runDecision` and `submitCommit` (L0.5c, dark). Each is absent by
 * default, and an absent one leaves its field unset, so the request bytes are unchanged. */
export interface GateRequestOptions {
  /** The typed case to decide on (`gate_case`). */
  gateCase?: GateCase;
  /** The unit this decision belongs to (`unit`). */
  unit?: GateUnit;
  /** The `prepareId` {@link SeamClient.prepareDecision} returned. Travels with `decisionId`. */
  prepareId?: string;
  /** decision-api's answer as its exact bytes, when the runtime may no longer hold it. Needs `prepareId`. */
  preparedAnswer?: GateAnswer | GateAnswerMessage;
  /** The v2 decision id the prepare minted. Travels with `prepareId`, never without it. */
  decisionId?: string;
}

/** The checked Gate fields of one `RunDecision` / `Commit`, as request-init keys: only the present ones. */
export type GateFieldsInit = {
  gateCase?: MessageInitShape<typeof GateCaseSchema>;
  unit?: MessageInitShape<typeof GateUnitSchema>;
  prepareId?: string;
  preparedAnswer?: MessageInitShape<typeof GateAnswerSchema>;
  decisionId?: string;
};

function casePart(gateCase: unknown): MessageInitShape<typeof GateCaseSchema> {
  if (!(gateCase instanceof GateCase)) throw new TypeError(`gateCase must be a GateCase, not ${typeName(gateCase)}`);
  return gateCase.toMessageInit();
}

function unitPart(unit: unknown): MessageInitShape<typeof GateUnitSchema> {
  if (!(unit instanceof GateUnit)) throw new TypeError(`unit must be a GateUnit, not ${typeName(unit)}`);
  return unit.toMessageInit();
}

function answerPart(answer: unknown): MessageInitShape<typeof GateAnswerSchema> {
  if (answer instanceof GateAnswer) return answer.toMessageInit();
  if (typeof answer === "object" && answer !== null && (answer as { $typeName?: unknown }).$typeName === GateAnswerSchema.typeName) {
    // Checked, never passed through unread.
    return GateAnswer.fromMessage(answer as GateAnswerMessage).toMessageInit();
  }
  throw new TypeError(`preparedAnswer must be a GateAnswer or seam.api.v1.GateAnswer, not ${typeName(answer)}`);
}

/** Check the Gate options of a `RunDecision` or `Commit` before any RPC, returning the request-init keys to
 * spread. `decisionId` is required with `prepareId` and absent without it (decision-lifecycle-rules.v1.md §2
 * check 3), and `preparedAnswer` only travels with the `prepareId` it was prepared under. @internal */
export function gateFields(opts: GateRequestOptions | undefined): GateFieldsInit {
  // `null` is absent, as Python's `None` is: only a given value sets a field.
  const o = opts ?? {};
  if ((o.prepareId == null) !== (o.decisionId == null)) {
    throw new InvalidGateRequestError(
      "prepareId and decisionId travel together: the commit names the decision id it was prepared under",
    );
  }
  if (o.preparedAnswer != null && o.prepareId == null) {
    throw new InvalidGateRequestError("preparedAnswer needs the prepareId it was prepared under");
  }
  const out: GateFieldsInit = {};
  if (o.gateCase != null) out.gateCase = casePart(o.gateCase);
  if (o.unit != null) out.unit = unitPart(o.unit);
  if (o.prepareId != null) out.prepareId = uuid7(o.prepareId, "prepareId");
  if (o.preparedAnswer != null) out.preparedAnswer = answerPart(o.preparedAnswer);
  if (o.decisionId != null) out.decisionId = v2DecisionId(o.decisionId, "decisionId");
  return out;
}

/** Build a checked `PrepareDecisionRequest` init. With no `askId` one is minted, so the call's own re-signed
 * resend after a refused ticket repeats the same ask rather than making a second. `sessionId` is checked by
 * the caller, before this. @internal */
export function prepareRequestInit(
  sessionId: string,
  gateCase: GateCase,
  opts: { unit?: GateUnit; decisionId?: string; askId?: string; waitingCaseId?: string },
): MessageInitShape<typeof PrepareDecisionRequestSchema> {
  const init: MessageInitShape<typeof PrepareDecisionRequestSchema> = {
    sessionId,
    gateCase: casePart(gateCase),
  };
  if (opts.unit != null) init.unit = unitPart(opts.unit);
  if (opts.decisionId != null) init.decisionId = v2DecisionId(opts.decisionId, "decisionId");
  init.askId = opts.askId == null ? newSessionId() : uuid7(opts.askId, "askId");
  if (opts.waitingCaseId != null) init.waitingCaseId = v2DecisionId(opts.waitingCaseId, "waitingCaseId");
  // Built once here so a malformed init fails now, not inside the transport.
  create(PrepareDecisionRequestSchema, init);
  return init;
}
