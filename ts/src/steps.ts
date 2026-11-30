// Stage B (runtime 0.162.0) step journal — the twin of Python's `seam_sdk/steps.py`; read its module
// docstring for the full rule.
//
// From SB-F6 the runtime assigns each step its transcript position (`SessionStep.stepNo`) and refuses a
// step past a gap with `STEP_GAP`, naming `last_step_held`. A `StepJournal` keeps this participant's step
// calls as re-invokable thunks with the `stepNo` each reply reported, so `withSessionRetry` can re-send
// the later ones. Opt-in and caller-owned: one journal per session, never kept by the client. A resend
// re-invokes the client method, so it re-signs; the message id is over the payload, so a step the runtime
// already holds answers as a duplicate.
//
// Recorded: an OK reply (with its stepNo, undefined while 0), and an ambiguous transport failure
// (`DeadlineExceededError`, or `UnavailableError` with no Seam reason) as unacked. Never a definitive
// refusal. A reply carrying the seal-ack `locator` or a `decisionId` clears the journal (an `AlreadySealed`
// re-seal carries the first locator, and is success); call `clear()` on cancel or expiry.

import type { SessionStep } from "../gen/seam/api/v1/seam_pb.js";
import { DeadlineExceededError, UnavailableError } from "./errors.js";

/** A step call: zero arguments, ONE SDK call. */
export type StepCall<T = unknown> = () => Promise<T>;

/** A journaled step: calling it sends `step` through its journal. */
export interface JournaledStep<T = unknown> extends StepCall<T> {
  readonly step: StepCall<T>;
}

interface Entry {
  call: StepCall;
  stepNo: number | undefined;
}

function isSessionStep(m: unknown): m is SessionStep {
  return (m as { $typeName?: string } | null)?.$typeName === "seam.api.v1.SessionStep";
}

function ambiguous(e: unknown): boolean {
  if (e instanceof DeadlineExceededError) return true;
  return e instanceof UnavailableError && e.reason === undefined;
}

/** This participant's sent steps in one session, for `withSessionRetry`'s STEP_GAP arm. Not safe to
 * share across sessions. */
export class StepJournal {
  readonly #entries: Entry[] = [];

  get size(): number {
    return this.#entries.length;
  }

  /** Forget every entry: the session sealed or ended. */
  clear(): void {
    this.#entries.length = 0;
  }

  /** Record `call` with its `reply`; `undefined` records it as unacked. A sealed reply clears instead. */
  record(call: StepCall, reply: unknown): void {
    if (isSessionStep(reply) && (reply.locator !== undefined || reply.decisionId !== undefined)) {
      this.clear();
      return;
    }
    const stepNo = isSessionStep(reply) ? reply.stepNo || undefined : undefined;
    const entry = this.#entries.find((e) => e.call === call);
    if (entry === undefined) this.#entries.push({ call, stepNo });
    else if (reply !== undefined) entry.stepNo = stepNo;
  }

  /** Run `call()` and record it by the rules above. Its error, if any, propagates unchanged. */
  async send<T>(call: StepCall<T>): Promise<T> {
    let reply: T;
    try {
      reply = await call();
    } catch (e) {
      if (ambiguous(e)) this.record(call, undefined);
      throw e;
    }
    this.record(call, reply);
    return reply;
  }

  /** A callable that sends `call` through this journal (one entry per step). */
  wrap<T>(call: StepCall<T>): JournaledStep<T> {
    const send = (() => this.send(call)) as StepCall<T> & { step: StepCall<T> };
    Object.defineProperty(send, "step", { value: call, enumerable: true });
    return send;
  }

  /** The calls to re-send after STEP_GAP, in send order: `stepNo > lastStepHeld` or none recorded.
   * `skip` leaves one out (the step about to be retried). */
  resendAfter(lastStepHeld: number, skip?: StepCall): StepCall[] {
    return this.#entries
      .filter((e) => (e.stepNo === undefined || e.stepNo > lastStepHeld) && e.call !== skip)
      .map((e) => e.call);
  }

  /** Re-send `resendAfter` in order, recording each reply. The first error propagates. */
  async replay(lastStepHeld: number, skip?: StepCall): Promise<void> {
    for (const call of this.resendAfter(lastStepHeld, skip)) await this.send(call);
  }
}
