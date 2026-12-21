// Opt-in retry for the runtime's `SESSION_UNAVAILABLE` refusal (seam-runtime k8s P6) — the twin of
// Python's `seam_sdk/retry.py`; read its module docstring for the full rule.
//
// The SDK never retries on its own (D-WRITES-EXCLUDED); this is a helper a caller wraps around a call
// it chooses to retry. It re-invokes `call`, so every attempt is a fresh SDK call: it re-signs its
// credential and, when the ticket is cold, re-admits. By default only `isRetryable` errors are retried — every
// other error, including every other `UNAVAILABLE`, propagates on the first attempt.
//
// The delay before attempt n+1 is `retryAfter + U(0, min(maxDelayMs, baseDelayMs * 2**(n-1)))`. The
// default 40s budget outlasts the runtime's 30s lease TTL, so one lapsed lease is always waited out. It
// bounds the time spent waiting, not the calls: each attempt keeps its own `timeoutMs`. It does NOT
// outlast a tenant move (`TENANT_MOVING`, also `isRetryable`; 5s `RetryInfo`): the source cell drains
// until its live sessions finish, so pass a `budgetMs` sized for that drain. An unrecorded refusal
// (`REFUSAL_UNRECORDED`, also `isRetryable`; `RetryInfo` 1s on most paths, drawn per refusal
// from [0.5s, 1.5s) on Authorize and Admit (seam-runtime FAILOPEN-2); Authorize D3) is retried the
// same way: the runtime could not write the refusal's audit entry and applied nothing, so the retry is
// evaluated afresh. It is never a lease refusal and never an allow. It never retries `VERSION_DRAINED`
// (not `isRetryable`): a reopen is its remedy, and `runDecision` / `openSession` already reopen once by
// themselves. When the next
// delay would overrun the budget, the last error is thrown as-is. Wrap unary calls only.
//
// Stage B arms (runtime 0.162.0), opt-in through `stageBRetryClassifier`; without it nothing changes:
// STEP_GAP re-sends the attached `journal`'s later steps then retries (once as-is with no journal); a
// refused challenge (UNAUTHENTICATED) re-admits through `refreshChallenge`; with `gate: true` only,
// GATE_ANSWER_EXPIRED ("reseal") and GATE_ANSWER_LOST ("newAttempt") re-issue the commit — never the
// Gate outage, which propagates to the caller's fallback. Each arm has its own budget (`armBudget`,
// default 1), so a persistent refusal throws the original typed error. `onRetry` observes every retry.

import {
  finalRefusal,
  gateRetry,
  isConfigStale,
  isRefusedChallenge,
  isRetryable,
  SeamRpcError,
  ResourceExhaustedError,
  stepGap,
  UnavailableError,
} from "./errors.js";
import type { StepCall, StepJournal } from "./steps.js";

/** Total milliseconds a retry loop may spend waiting between attempts. Longer than the 30s lease TTL. */
export const DEFAULT_RETRY_BUDGET_MS = 40_000;

export interface RetryDecision {
  /** Server delay in milliseconds; the helper adds its normal jitter. */
  delayMs: number;
  /** Require a fresh challenge/admission before retrying; at most once per invocation. */
  freshChallenge?: boolean;
  /** The Stage B arm; undefined is a plain retry. Selects the arm's budget; `onRetry` is told it. */
  kind?: "stepGap" | "challenge" | "reseal" | "newAttempt";
  /** STEP_GAP's `last_step_held`: re-send the journal's steps after it before retrying. */
  resendAfter?: number;
}

/** What `onRetry` receives. `"retry"` is every non-Stage-B retry. */
export type RetryKind = "retry" | NonNullable<RetryDecision["kind"]>;
export const RETRY_KINDS: readonly RetryKind[] = Object.freeze([
  "retry",
  "stepGap",
  "challenge",
  "reseal",
  "newAttempt",
]);

const defaultDecision: RetryClassifier = (e) =>
  isRetryable(e) ? { delayMs: Math.max(0, (e as SeamRpcError).retryAfter ?? 0) * 1000 } : undefined;

/** undefined means no retry. Replaces the default classifier when supplied. */
export type RetryClassifier = (error: unknown) => RetryDecision | undefined;

/** Opt-in quota and stale-config backoff, retaining session retries. Missing or negative RetryInfo means
 * zero server delay (jitter still applies). Stateless and safe to share.
 *
 * What it retries, as the runtime answers since seam-runtime#2761: `RESOURCE_EXHAUSTED` `QUOTA_EXCEEDED`
 * (a per-peer limit, an ingress shed, or a full admission nonce store on `IssueChallenge`, which was
 * `UNAVAILABLE` `CHALLENGE_REFUSED`); `FAILED_PRECONDITION` `CONFIG_STALE` ({@link isConfigStale}, wait
 * its 5s hint); and everything {@link isRetryable}, which includes `REFUSAL_UNRECORDED` (a nonce-store
 * fault, or any fail-open fault of `RunDecision` / `OpenSession`; a landed seal is returned again). Each
 * is the same call re-sent; none asks for a fresh challenge first. A session id already in use
 * (`INVALID_ARGUMENT` `COORDINATION`; it was `ALREADY_EXISTS`) is never retried: the remedy is a new id.
 * A runtime from before #2761 may still answer `UNAVAILABLE` `CHALLENGE_REFUSED`; that keeps its one
 * fresh-challenge recovery, which needs `refreshChallenge`. */
export const loadShedRetryClassifier: RetryClassifier = (e) => {
  if (e instanceof ResourceExhaustedError && e.reason === "QUOTA_EXCEEDED") {
    return { delayMs: Math.max(0, e.retryAfter ?? 0) * 1000 };
  }
  if (isConfigStale(e)) return { delayMs: Math.max(0, (e as SeamRpcError).retryAfter ?? 0) * 1000 };
  // Runtime before seam-runtime#2761 only; a current runtime never sends CHALLENGE_REFUSED.
  if (e instanceof UnavailableError && e.reason === "CHALLENGE_REFUSED") {
    return { delayMs: Math.max(0, e.retryAfter ?? 0) * 1000, freshChallenge: true };
  }
  if (isRetryable(e)) return { delayMs: Math.max(0, (e as SeamRpcError).retryAfter ?? 0) * 1000 };
  return undefined;
};

/** A classifier with the Stage B arms ahead of `fallback` (default: `isRetryable`). Pass `gate: true`
 * only around the commit call of an incremental session: a RunDecision re-invoked after a Gate refusal is
 * unspecified at runtime 0.162.0. Stateless and safe to share. */
export function stageBRetryClassifier(
  opts: { gate?: boolean; fallback?: RetryClassifier } = {},
): RetryClassifier {
  const rest = opts.fallback ?? defaultDecision;
  return (e) => {
    const held = stepGap(e);
    if (held !== undefined) return { delayMs: 0, kind: "stepGap", resendAfter: held };
    if (isRefusedChallenge(e)) return { delayMs: 0, freshChallenge: true, kind: "challenge" };
    if (opts.gate) {
      const g = gateRetry(e);
      if (g === "RESEAL") return { delayMs: 0, kind: "reseal" };
      if (g === "NEW_ATTEMPT") return { delayMs: 0, kind: "newAttempt" };
    }
    return rest(e);
  };
}

/** The budget an arm draws on; the two Gate kinds share one. */
function armOf(kind: RetryDecision["kind"]): string | undefined {
  if (kind === "reseal" || kind === "newAttempt") return "gate";
  return kind === "stepGap" ? kind : undefined;
}

export interface SessionRetryOptions {
  classifier?: RetryClassifier;
  /** Obtain a fresh challenge and complete admission, e.g. client.admit(agent).
   * Runs after backoff, at most once. Failure propagates without retrying recovery. */
  refreshChallenge?: () => Promise<unknown>;
  /** Total wait budget across attempts, in ms. Default {@link DEFAULT_RETRY_BUDGET_MS}. */
  budgetMs?: number;
  /** Base of the jittered exponential, in ms. Default 250. */
  baseDelayMs?: number;
  /** Cap on the jittered exponential, in ms. Default 8000. */
  maxDelayMs?: number;
  /** Attempts in all, the first included. Default 10. */
  maxAttempts?: number;
  /** Injected for tests. */
  sleep?: (ms: number) => Promise<void>;
  /** Injected for tests: a draw from [0, 1). */
  random?: () => number;
  /** Stage B: this session's step journal, re-sent from on STEP_GAP. */
  journal?: StepJournal;
  /** Stage B: rounds per arm (STEP_GAP; the Gate re-seal / new attempt). Default 1. */
  armBudget?: number;
  /** Observes each retry before its delay: the arm, and the attempt that failed. */
  onRetry?: (kind: RetryKind, attempt: number) => void;
}

/** Run `call()`, re-invoking it on `SESSION_UNAVAILABLE` with bounded, jittered backoff. `call` makes
 * ONE SDK call, e.g. `withSessionRetry(() => client.submitProposal(...))`. */
export async function withSessionRetry<T>(
  call: () => Promise<T>,
  opts: SessionRetryOptions = {},
): Promise<T> {
  const budgetMs = opts.budgetMs ?? DEFAULT_RETRY_BUDGET_MS;
  const baseDelayMs = opts.baseDelayMs ?? 250;
  const maxDelayMs = opts.maxDelayMs ?? 8_000;
  const maxAttempts = opts.maxAttempts ?? 10;
  const sleep = opts.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const random = opts.random ?? Math.random;
  const armBudget = opts.armBudget ?? 1;
  if (!(armBudget >= 0)) throw new RangeError("armBudget must be non-negative");
  const spent = new Map<string, number>();
  const skip = (call as { step?: StepCall }).step ?? call;
  let waited = 0;
  let recovered = false;
  for (let attempt = 1; ; attempt++) {
    try {
      return await call();
    } catch (e) {
      if (attempt >= maxAttempts || finalRefusal(e) !== undefined) throw e;
      const decision = (opts.classifier ?? defaultDecision)(e);
      if (!decision) throw e;
      if (decision.freshChallenge && (recovered || !opts.refreshChallenge)) throw e;
      const arm = armOf(decision.kind);
      if (arm !== undefined && (spent.get(arm) ?? 0) >= armBudget) throw e;
      if (opts.classifier && (!Number.isFinite(decision.delayMs) || decision.delayMs < 0)) {
        throw new RangeError("retry delayMs must be finite and non-negative");
      }
      const retryAfterMs = decision.delayMs;
      const delay =
        retryAfterMs + random() * Math.min(maxDelayMs, baseDelayMs * 2 ** (attempt - 1));
      if (waited + delay > budgetMs) throw e;
      if (arm !== undefined) spent.set(arm, (spent.get(arm) ?? 0) + 1);
      opts.onRetry?.(decision.kind ?? "retry", attempt);
      await sleep(delay);
      waited += delay;
      if (decision.freshChallenge) {
        recovered = true;
        await opts.refreshChallenge!();
      }
      if (decision.resendAfter !== undefined && opts.journal) {
        try {
          await opts.journal.replay(decision.resendAfter, skip);
        } catch (resend) {
          // A resend refused STEP_GAP again: surface the original refusal.
          if (stepGap(resend) !== undefined) throw e;
          throw resend;
        }
      }
    }
  }
}
