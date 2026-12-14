// Opt-in resend of a decision the runtime refused for overload (task `burst/resend-when-full`) — the
// twin of Python's `seam_sdk/resend.py`; read its module docstring for the full rule.
//
// A server with no room sheds the request before reading its body: `RESOURCE_EXHAUSTED`
// `QUOTA_EXCEEDED` + `RetryInfo` 1s (seam-runtime crates/seamd/src/ingress.rs). Since seam-runtime#2761
// a full admission nonce store on the challenge answers the same `RESOURCE_EXHAUSTED` `QUOTA_EXCEEDED`
// (its `RetryInfo` is the store's earliest expiry); a runtime from before it answers `UNAVAILABLE`
// `CHALLENGE_REFUSED`, which is still resent. Nothing was admitted, so the same
// decision may be sent again. The SDK never does so by itself; `SeamClient.runDecisionResending` is the
// helper a caller opts into, and `{ enabled: false }` switches it off:
//
// * same id — every attempt sends the same session id (the `RunDecision` idempotency key), participants
//   and votes, with a fresh challenge; the refused bytes are never re-sent;
// * random, growing waits — `U(0, min(cap, baseDelayMs * 2**(n-1)))`, `cap` = `maxDelayMs` lowered to the
//   server's `RetryInfo`;
// * inside the caller's deadline — `deadlineMs` bounds waits and wire calls together; each wire call's
//   timeout is the time left, a wait that would reach the deadline is not taken (the last refusal is
//   thrown typed), and nothing is sent at or after it (a `DeadlineExceededError` instead);
// * one decision per id — attempts run one after another and only an overload refusal is resent; any
//   other error, including `DEADLINE_EXCEEDED` and a plain `UNAVAILABLE` (the answer may have been lost
//   after the decision sealed), is thrown on the spot. So is `FAILED_PRECONDITION` `REFUSAL_UNRECORDED` (a
//   nonce-store fault, or a fail-open fault of the seal verb; `isRetryable`, so `withSessionRetry`
//   re-sends it) and `INVALID_ARGUMENT` `COORDINATION` for a session id already in use (never resent:
//   the remedy is a new id).

import { Code } from "@connectrpc/connect";
import { DeadlineExceededError, ResourceExhaustedError, SeamRpcError, UnavailableError } from "./errors.js";

/** The reason the runtime's shed refusal and per-peer limiter carry on `RESOURCE_EXHAUSTED`. */
export const OVERLOAD_REASON = "QUOTA_EXCEEDED";
/** The reason `IssueChallenge` carried on `UNAVAILABLE` for a full nonce store before seam-runtime#2761; a
 * current runtime sends {@link OVERLOAD_REASON} instead. Kept so an older runtime's refusal is still resent. */
export const CHALLENGE_FULL_REASON = "CHALLENGE_REFUSED";

export const DEFAULT_RESEND_BASE_DELAY_MS = 50;
export const DEFAULT_RESEND_MAX_DELAY_MS = 1000;
export const DEFAULT_RESEND_MAX_ATTEMPTS = 16;

/** How `runDecisionResending` resends an overloaded decision. Every field is optional. */
export interface ResendWhenFull {
  /** `false` switches resending off: one attempt, still bounded by the deadline. Default `true`. */
  enabled?: boolean;
  baseDelayMs?: number;
  maxDelayMs?: number;
  /** Counts the first attempt; a backstop, the deadline is the real bound. */
  maxAttempts?: number;
  /** Milliseconds on a monotonic-enough clock; default `Date.now`. For tests that fake time. */
  now?: () => number;
  /** Default: a `setTimeout` promise. */
  sleep?: (ms: number) => Promise<void>;
  /** In `[0, 1)`; default `Math.random`. */
  random?: () => number;
  /** Observes each resend before its wait. */
  onResend?: (attempt: number, delayMs: number) => void;
}

/** Whether `e` is a refusal for lack of room that admitted nothing: `RESOURCE_EXHAUSTED`
 * `QUOTA_EXCEEDED` (a full nonce store too, since seam-runtime#2761), or a pre-#2761 runtime's
 * `UNAVAILABLE` `CHALLENGE_REFUSED`. Keyed on the reason, never the text. */
export function isOverloaded(e: unknown): boolean {
  if (e instanceof ResourceExhaustedError) return e.reason === OVERLOAD_REASON;
  if (e instanceof UnavailableError) return e.reason === CHALLENGE_FULL_REASON;
  return false;
}

interface Resolved {
  enabled: boolean;
  baseDelayMs: number;
  maxDelayMs: number;
  maxAttempts: number;
  now: () => number;
  sleep: (ms: number) => Promise<void>;
  random: () => number;
  onResend?: (attempt: number, delayMs: number) => void;
}

/** @internal Fill defaults and check the numbers before any wire call. */
export function resolveResend(p: ResendWhenFull = {}): Resolved {
  const r: Resolved = {
    enabled: p.enabled ?? true,
    baseDelayMs: p.baseDelayMs ?? DEFAULT_RESEND_BASE_DELAY_MS,
    maxDelayMs: p.maxDelayMs ?? DEFAULT_RESEND_MAX_DELAY_MS,
    maxAttempts: p.maxAttempts ?? DEFAULT_RESEND_MAX_ATTEMPTS,
    now: p.now ?? Date.now,
    sleep: p.sleep ?? ((ms) => new Promise((done) => setTimeout(done, ms))),
    random: p.random ?? Math.random,
    onResend: p.onResend,
  };
  for (const k of ["baseDelayMs", "maxDelayMs"] as const) {
    if (!Number.isFinite(r[k]) || r[k] < 0) throw new RangeError(`${k} must be finite and non-negative`);
  }
  if (!Number.isInteger(r.maxAttempts) || r.maxAttempts < 1) {
    throw new RangeError("maxAttempts must be an integer of at least 1");
  }
  return r;
}

/** @internal The caller's deadline as an absolute point on `now()`. */
export class Deadline {
  private readonly at: number;
  constructor(
    deadlineMs: number,
    private readonly now: () => number,
  ) {
    if (typeof deadlineMs !== "number" || !Number.isFinite(deadlineMs) || deadlineMs <= 0) {
      throw new RangeError("deadlineMs must be a finite number of milliseconds greater than zero");
    }
    this.at = now() + deadlineMs;
  }
  left(): number {
    return this.at - this.now();
  }
  /** The timeout of the next wire call: the whole milliseconds left (`grpc-timeout` carries digits
   * only). Under one millisecond left, nothing is sent. */
  rpcTimeoutMs = (): number => {
    const left = Math.floor(this.left());
    if (left <= 0) {
      throw new DeadlineExceededError(
        "caller deadline passed before the call was sent",
        Code.DeadlineExceeded,
      );
    }
    return left;
  };
}

/** @internal The wait before attempt `attempt + 1`, or `undefined` when `e` must be thrown. */
export function waitBeforeNext(r: Resolved, e: unknown, attempt: number, deadline: Deadline): number | undefined {
  if (!r.enabled || attempt >= r.maxAttempts || !isOverloaded(e)) return undefined;
  let cap = r.maxDelayMs;
  const hint = (e as SeamRpcError).retryAfter;
  if (hint !== undefined && hint > 0) cap = Math.min(cap, hint * 1000);
  const delay = r.random() * Math.min(cap, r.baseDelayMs * 2 ** (attempt - 1));
  return delay >= deadline.left() ? undefined : delay;
}
