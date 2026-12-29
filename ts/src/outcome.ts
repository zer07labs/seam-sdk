// Branchpoint BP-2 / plan 47 OI-R1 outcome fields on `ReportOutcome` (`reward`, `metrics`,
// `observedAtMillis`) and the OI-R6 wire-feature names that gate them. The TS twin of
// `python/seam_sdk/_outcome.py`: same rules, same messages.
//
// The checks mirror the runtime's request-shape validation (`seamd::facade::validate_outcome_shape`) so
// a malformed value is refused BEFORE any RPC — an outcome report is permanent. The one runtime check
// that needs the sealed record (`observedAt` within `[sealed_at, now + 300 s]`) stays server-side.

import { Code, ConnectError } from "@connectrpc/connect";
import { OutcomeResult } from "../gen/seam/api/v1/seam_pb.js";
import { InvalidArgumentError, SeamRpcError, toSeamError } from "./errors.js";

/** Enrolment accepts a `kind` (runtime 0.71.0+). seam-runtime `docs/specs/wire-features.md`. */
export const WIRE_FEATURE_ENROLL_KIND = "enroll.kind";
/** `ReportOutcome` accepts `reward` and `metrics` (runtime BP-2c). */
export const WIRE_FEATURE_OUTCOME_REWARD_METRICS = "outcome.reward_metrics";
/** `ReportOutcome` accepts `observedAt` (runtime BP-2c). */
export const WIRE_FEATURE_OUTCOME_OBSERVED_AT = "outcome.observed_at";
/** `ReportOutcome` tells "wrong" from "not given" (`correct: null`). */
export const WIRE_FEATURE_OUTCOME_RESULT = "outcome.result";
/**
 * This replica consumes the `cert_ref` feature flag (runtime 0.91.0): typed
 * `decision-cert:sha256:<hex>` evaluation refs, and `DecisionSealed.certificate`.
 */
export const WIRE_FEATURE_CERT_REF = "feature_flag.cert_ref";
/**
 * This replica consumes the `authorize_records` feature flag (runtime 0.153.0, R5b): an
 * `AuthorizeRequest.decision` is recorded where the tenant's flag and section resolve, and
 * `getAuthorizeRecord` serves it back. Advertised by the build, not per tenant: absent means the replica
 * cannot serve records at all; present does not mean a given tenant has them on.
 */
export const WIRE_FEATURE_AUTHORIZE_RECORDS = "feature_flag.authorize_records";

/** The most `metrics` entries one report may carry (`seamd::facade::OUTCOME_METRICS_MAX`). */
export const OUTCOME_METRICS_MAX = 16;

const METRIC_KEY = /^[a-z][a-z0-9_]{0,62}$/;
const U64_MAX = (1n << 64n) - 1n;

/** The source-event time: a `Date`, or integer milliseconds since the Unix epoch. */
export type ObservedAt = Date | number | bigint;

/** The BP-2 fields as they go on a `ReportOutcomeRequest` init — only the ones that are set. */
export interface OutcomeFieldsInit {
  reward?: number;
  metrics?: { [key: string]: number };
  observedAtMillis?: bigint;
}

function refuse(msg: string): never {
  throw new InvalidArgumentError(`reportOutcome: ${msg}`, Code.InvalidArgument);
}

function finite(name: string, v: unknown): number {
  if (typeof v !== "number") refuse(`${name} must be a number, got ${typeof v}`);
  if (!Number.isFinite(v)) {
    refuse(
      `${name} must be a finite number (NaN and ±infinity are refused); ` +
        "the runtime refuses it with INVALID_ARGUMENT",
    );
  }
  return v;
}

function observedAtMillis(t: unknown): bigint {
  let ms: bigint;
  if (t instanceof Date) {
    const n = t.getTime();
    if (Number.isNaN(n)) refuse("observedAt is an invalid Date");
    ms = BigInt(n);
  } else if (typeof t === "number") {
    if (!Number.isSafeInteger(t)) refuse("observedAt must be an integer number of ms since the Unix epoch");
    ms = BigInt(t);
  } else if (typeof t === "bigint") {
    ms = t;
  } else {
    refuse(`observedAt must be a Date or integer ms since the Unix epoch, got ${typeof t}`);
  }
  if (ms < 0n || ms > U64_MAX) refuse("observedAt must not be before the Unix epoch (ms must fit a u64)");
  return ms;
}

/** @internal Say right, wrong or not given: `correct: false` alone is the same bytes as no answer. */
export function checkOutcomeResult(correct: boolean | null, f: OutcomeFieldsInit): { correct: boolean; result: OutcomeResult } {
  if (correct === null) {
    if (f.reward === undefined && f.metrics === undefined) {
      refuse("correct: null says nothing without a reward or metrics; the runtime refuses it with INVALID_ARGUMENT");
    }
    return { correct: false, result: OutcomeResult.NOT_GIVEN };
  }
  if (typeof correct !== "boolean") refuse(`correct must be true, false or null, got ${typeof correct}`);
  return { correct, result: correct ? OutcomeResult.RIGHT : OutcomeResult.WRONG };
}

/** Validate the BP-2 fields the way the runtime does, returning only the set ones. An empty `metrics`
 * is the same as none (the v1 digest), so it is omitted. */
export function checkOutcomeFields(f: {
  reward?: number;
  metrics?: { [key: string]: number };
  observedAt?: ObservedAt;
}): OutcomeFieldsInit {
  const out: OutcomeFieldsInit = {};
  if (f.reward !== undefined) out.reward = finite("reward", f.reward);
  if (f.metrics !== undefined) {
    if (f.metrics === null || typeof f.metrics !== "object" || Array.isArray(f.metrics) || f.metrics instanceof Map) {
      refuse("metrics must be a plain object of string to number");
    }
    const entries = Object.entries(f.metrics);
    if (entries.length > OUTCOME_METRICS_MAX) {
      refuse(`metrics carries ${entries.length} entries; at most ${OUTCOME_METRICS_MAX} are accepted`);
    }
    const m: { [key: string]: number } = {};
    for (const [k, v] of entries) {
      // Not echoed: the runtime does not echo it either (caller text bound for a SIEM).
      if (!METRIC_KEY.test(k)) refuse("a metrics key does not match ^[a-z][a-z0-9_]{0,62}$");
      m[k] = finite("metrics values", v);
    }
    if (entries.length > 0) out.metrics = m;
  }
  if (f.observedAt !== undefined) out.observedAtMillis = observedAtMillis(f.observedAt);
  return out;
}

// The one refusal of `ReportOutcome` that is tried again: `FAILED_PRECONDITION` with this reason. The decision
// is sealed and this runtime cannot read it yet; nothing was recorded. `NOT_FOUND` is a real miss.
const NOT_YET_KNOWN_REASON = "RECORD_UNAVAILABLE";
/** How long after the first such refusal another attempt may still start. */
export const OUTCOME_NOT_YET_KNOWN_RETRY_MS = 5_000;

// The statuses that say the runtime refused the report. Any other (a deadline, a dropped connection, an
// internal error) can also follow a report that was recorded. So can `RESOURCE_EXHAUSTED` without a Seam reason:
// Connect itself answers it for a reply that is too large to receive.
const REFUSED: ReadonlySet<Code> = new Set([
  Code.InvalidArgument,
  Code.FailedPrecondition,
  Code.PermissionDenied,
  Code.Unauthenticated,
  Code.NotFound,
  Code.AlreadyExists,
  Code.OutOfRange,
  Code.Unimplemented,
]);

/** A typed copy of a `ConnectError`, to put the note on: a caller's own transport may throw plain ConnectErrors,
 * and may keep the object. Anything else passes through. */
function ownError(e: unknown): unknown {
  if (!(e instanceof ConnectError)) return e;
  const copy = new ConnectError(e.rawMessage, e.code, e.metadata, undefined, e.cause);
  copy.details = e.details;
  copy.stack = e.stack;
  return toSeamError(copy);
}

/** @internal `send` for ONE `reportOutcome` call, a ticket refresh in between included: sends again while the
 * decision is not known yet, and notes on every other error whether the report may have been recorded. */
export function outcomeSender<A, T>(send: (a: A) => Promise<T>): (a: A) => Promise<T> {
  let until: number | undefined;
  let waits = 0;
  return async (a) => {
    for (;;) {
      try {
        return await send(a);
      } catch (raw) {
        const e = ownError(raw);
        if (!(e instanceof SeamRpcError)) throw e;
        e.mayHaveHappened = !REFUSED.has(e.code) && !(e.code === Code.ResourceExhausted && e.reason);
        if (e.code !== Code.FailedPrecondition || e.reason !== NOT_YET_KNOWN_REASON) throw e;
        const now = performance.now();
        until ??= now + OUTCOME_NOT_YET_KNOWN_RETRY_MS;
        const delay = Math.min(500, 50 * 2 ** waits++) * (0.5 + Math.random() / 2);
        if (now + delay >= until) throw e;
        await new Promise((done) => setTimeout(done, delay));
      }
    }
  };
}
