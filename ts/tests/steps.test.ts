// P4 (Stage B, runtime 0.162.0): the step journal and the opt-in retry arms — the twin of
// python/tests/test_steps.py. Each arm runs against a scripted fake server and asserts the exact call
// order; each has a budget-exhaustion test that throws the original typed error; the Gate act-by codes
// never take the outage path; the default helper retries no Stage B refusal.
import { test } from "node:test";
import assert from "node:assert/strict";
import { create } from "@bufbuild/protobuf";
import { Code, ConnectError } from "@connectrpc/connect";

import { SessionStepSchema, type SessionStep } from "../gen/seam/api/v1/seam_pb.js";
import { ChainLocatorSchema } from "../gen/seam/event/v1/seam_event_pb.js";
import * as sdk from "../src/index.js";
import {
  AbortedError,
  DeadlineExceededError,
  FailedPreconditionError,
  RETRY_KINDS,
  StepJournal,
  UnauthenticatedError,
  isGateOutage,
  stageBRetryClassifier,
  toSeamError,
  withSessionRetry,
  type RetryKind,
} from "../src/index.js";

const te = new TextEncoder();
function varint(n: number): number[] {
  const out: number[] = [];
  let v = BigInt(n);
  while (v >= 0x80n) {
    out.push(Number(v & 0x7fn) | 0x80);
    v >>= 7n;
  }
  out.push(Number(v));
  return out;
}
const ld = (num: number, p: Uint8Array | number[]): number[] => [...varint((num << 3) | 2), ...varint(p.length), ...p];

function err(code: Code, reason?: string, metadata: Record<string, string> = {}, message = "refused"): Error {
  const details: { type: string; value: Uint8Array }[] = [];
  if (reason !== undefined) {
    let body = [...ld(1, te.encode(reason)), ...ld(2, te.encode("seam.zer07labs.com"))];
    for (const [k, v] of Object.entries(metadata)) body = [...body, ...ld(3, [...ld(1, te.encode(k)), ...ld(2, te.encode(v))])];
    details.push({ type: "google.rpc.ErrorInfo", value: new Uint8Array(body) });
  }
  const received = details as unknown as ConstructorParameters<typeof ConnectError>[3];
  return toSeamError(new ConnectError(message, code, undefined, received)) as Error;
}
const gap = (held: number) => err(Code.FailedPrecondition, "STEP_GAP", { last_step_held: String(held) });
const expired = () => err(Code.FailedPrecondition, "GATE_ANSWER_EXPIRED");
const lost = () => err(Code.Aborted, "GATE_ANSWER_LOST");
const outage = () => err(Code.Unavailable, "GATE_UNAVAILABLE");
const challenge = () => err(Code.Unauthenticated, undefined, {}, "unknown or already-used admission challenge");
const ambiguous = () => err(Code.DeadlineExceeded);

const step = (stepNo = 0): SessionStep => create(SessionStepSchema, { stepNo });
const sealed = (): SessionStep =>
  create(SessionStepSchema, {
    stepNo: 9,
    locator: create(ChainLocatorSchema, { tenant: "acme", flowId: "pay", env: "live", version: 0, stripe: 1, flowSeq: 4n }),
  });

type Outcome = SessionStep | Error;
class Server {
  readonly log: string[] = [];
  readonly #script: Map<string, Outcome[]>;
  constructor(script: Record<string, Outcome[]>) {
    this.#script = new Map(Object.entries(script).map(([k, v]) => [k, [...v]]));
  }
  step(name: string): () => Promise<SessionStep> {
    return async () => {
      this.log.push(name);
      const o = this.#script.get(name)!.shift()!;
      if (o instanceof Error) throw o;
      return o;
    };
  }
}

const fast = { sleep: async () => {}, random: () => 0 };

async function rejectsWith(p: Promise<unknown>, want: Error): Promise<void> {
  await assert.rejects(p, (got) => got === want);
}

// --- the journal ---

test("the journal records OKs and ambiguous failures, never definitive refusals", async () => {
  const s = new Server({ a: [step(1)], b: [ambiguous()], c: [err(Code.InvalidArgument)], d: [gap(1)], e: [step(0)] });
  const j = new StepJournal();
  const [a, b, c, d, e] = ["a", "b", "c", "d", "e"].map((n) => s.step(n));
  await j.send(a!);
  await assert.rejects(j.send(b!), DeadlineExceededError);
  await assert.rejects(j.send(c!));
  await assert.rejects(j.send(d!), FailedPreconditionError);
  await j.send(e!);
  assert.equal(j.size, 3);
  assert.deepEqual(j.resendAfter(0), [a, b, e]);
  assert.deepEqual(j.resendAfter(1), [b, e]);
  assert.deepEqual(j.resendAfter(99), [b, e]);
});

test("an UNAVAILABLE with a Seam reason is definitive; a reasonless one is unacked", async () => {
  const s = new Server({ a: [outage()], b: [err(Code.Unavailable)] });
  const j = new StepJournal();
  await assert.rejects(j.send(s.step("a")));
  await assert.rejects(j.send(s.step("b")));
  assert.equal(j.size, 1);
});

test("a retried step updates its entry; a sealed reply (locator or decisionId) clears the journal", async () => {
  const s = new Server({ a: [ambiguous(), step(3)], seal: [sealed()], b: [step(1)], dec: [create(SessionStepSchema, { stepNo: 2, decisionId: "dec:x" })] });
  const j = new StepJournal();
  const a = s.step("a");
  await assert.rejects(j.send(a));
  await j.send(a);
  assert.equal(j.size, 1);
  assert.deepEqual(j.resendAfter(3), []);
  await j.send(s.step("seal"));
  assert.equal(j.size, 0);
  await j.send(s.step("b"));
  await j.send(s.step("dec"));
  assert.equal(j.size, 0);
  j.clear();
  assert.equal(j.size, 0);
});

// --- the default is unchanged ---

test("the default helper retries no Stage B refusal", async () => {
  for (const make of [() => gap(3), expired, lost, challenge]) {
    const first = make();
    const s = new Server({ a: [first, step(1)] });
    await rejectsWith(withSessionRetry(s.step("a"), fast), first);
    assert.deepEqual(s.log, ["a"]);
  }
});

test("the classifier without gate does not retry the Gate codes", async () => {
  for (const make of [expired, lost]) {
    const first = make();
    const s = new Server({ a: [first, step(1)] });
    await rejectsWith(withSessionRetry(s.step("a"), { ...fast, classifier: stageBRetryClassifier() }), first);
    assert.deepEqual(s.log, ["a"]);
  }
});

// --- STEP_GAP ---

test("STEP_GAP re-sends the later steps in order, then retries", async () => {
  const s = new Server({ p1: [step(1)], p2: [step(2), step(2)], p3: [ambiguous(), step(3)], p4: [gap(1), step(4)] });
  const j = new StepJournal();
  const [p1, p2, p3, p4] = ["p1", "p2", "p3", "p4"].map((n) => j.wrap(s.step(n)));
  await p1!();
  await p2!();
  await assert.rejects(p3!(), DeadlineExceededError);
  const kinds: [RetryKind, number][] = [];
  const got = await withSessionRetry(p4!, {
    ...fast,
    classifier: stageBRetryClassifier(),
    journal: j,
    onRetry: (k, n) => kinds.push([k, n]),
  });
  assert.equal(got.stepNo, 4);
  assert.deepEqual(s.log, ["p1", "p2", "p3", "p4", "p2", "p3", "p4"]);
  assert.deepEqual(kinds, [["stepGap", 1]]);
  assert.deepEqual(j.resendAfter(4), []);
});

test("the retried step is never re-sent ahead of its own retry", async () => {
  const s = new Server({ p1: [step(1)], p2: [ambiguous(), gap(1), step(2)] });
  const j = new StepJournal();
  const [p1, p2] = ["p1", "p2"].map((n) => j.wrap(s.step(n)));
  await p1!();
  await assert.rejects(p2!(), DeadlineExceededError);
  const got = await withSessionRetry(p2!, { ...fast, classifier: stageBRetryClassifier(), journal: j });
  assert.equal(got.stepNo, 2);
  assert.deepEqual(s.log, ["p1", "p2", "p2", "p2"]);
});

test("STEP_GAP with an empty journal, or none, retries the call once", async () => {
  const s = new Server({ a: [gap(0), step(1)], b: [gap(0), step(1)] });
  const j = new StepJournal();
  await withSessionRetry(j.wrap(s.step("a")), { ...fast, classifier: stageBRetryClassifier(), journal: j });
  await withSessionRetry(s.step("b"), { ...fast, classifier: stageBRetryClassifier() });
  assert.deepEqual(s.log, ["a", "a", "b", "b"]);
});

test("a second STEP_GAP throws the original typed error", async () => {
  const second = gap(1);
  const s = new Server({ p2: [step(2), step(2)], p3: [gap(1), second] });
  const j = new StepJournal();
  const p2 = j.wrap(s.step("p2"));
  await p2();
  await rejectsWith(
    withSessionRetry(j.wrap(s.step("p3")), { ...fast, classifier: stageBRetryClassifier(), journal: j }),
    second,
  );
  assert.deepEqual(s.log, ["p2", "p3", "p2", "p3"]);
});

test("a STEP_GAP on a resend throws the original refusal; a duplicate OK is success", async () => {
  const original = gap(0);
  const s = new Server({ p1: [step(1), gap(0)], p2: [original] });
  const j = new StepJournal();
  await j.wrap(s.step("p1"))();
  await rejectsWith(
    withSessionRetry(j.wrap(s.step("p2")), { ...fast, classifier: stageBRetryClassifier(), journal: j }),
    original,
  );
  assert.deepEqual(s.log, ["p1", "p2", "p1"]);

  const t = new Server({ p1: [step(0), step(1)], p2: [gap(0), step(2)] });
  const k = new StepJournal();
  await k.wrap(t.step("p1"))();
  const got = await withSessionRetry(k.wrap(t.step("p2")), { ...fast, classifier: stageBRetryClassifier(), journal: k });
  assert.equal(got.stepNo, 2);
  assert.deepEqual(t.log, ["p1", "p2", "p1", "p2"]);
});

// --- refused challenge ---

test("a refused challenge re-admits once, then re-invokes; a second throws the original", async () => {
  const admits: string[] = [];
  const refreshChallenge = async () => admits.push("admit");
  const s = new Server({ open: [challenge(), step(1)] });
  await withSessionRetry(s.step("open"), { ...fast, classifier: stageBRetryClassifier(), refreshChallenge });
  assert.deepEqual(s.log, ["open", "open"]);
  assert.deepEqual(admits, ["admit"]);

  const second = challenge();
  const t = new Server({ open: [challenge(), second] });
  await rejectsWith(withSessionRetry(t.step("open"), { ...fast, classifier: stageBRetryClassifier(), refreshChallenge }), second);
  assert.ok(second instanceof UnauthenticatedError);

  const u = new Server({ open: [challenge(), step(1)] });
  await assert.rejects(withSessionRetry(u.step("open"), { ...fast, classifier: stageBRetryClassifier() }));
  assert.deepEqual(u.log, ["open"]);
});

// --- Gate re-seal / new attempt ---

test("a Gate act-by refusal re-issues the commit once, under its own kind", async () => {
  for (const [make, kind] of [[expired, "reseal"], [lost, "newAttempt"]] as const) {
    const s = new Server({ commit: [make(), sealed()] });
    const kinds: RetryKind[] = [];
    const got = await withSessionRetry(s.step("commit"), {
      ...fast,
      classifier: stageBRetryClassifier({ gate: true }),
      onRetry: (k) => kinds.push(k),
    });
    assert.ok(got.locator !== undefined);
    assert.deepEqual(s.log, ["commit", "commit"]);
    assert.deepEqual(kinds, [kind]);
    assert.ok(RETRY_KINDS.includes(kind));
  }
});

test("the Gate arm has one budget across both codes", async () => {
  for (const [first, second] of [[expired, lost], [lost, expired], [lost, lost]]) {
    const last = second!();
    const s = new Server({ commit: [first!(), last] });
    await rejectsWith(withSessionRetry(s.step("commit"), { ...fast, classifier: stageBRetryClassifier({ gate: true }) }), last);
    assert.deepEqual(s.log, ["commit", "commit"]);
  }
});

test("EXPIRED and LOST never take the outage path", async () => {
  const fallback: unknown[] = [];
  const commit = async (s: Server) => {
    try {
      return await withSessionRetry(s.step("commit"), { ...fast, classifier: stageBRetryClassifier({ gate: true }) });
    } catch (e) {
      if (isGateOutage(e)) {
        fallback.push(e);
        return undefined;
      }
      throw e;
    }
  };
  await assert.rejects(commit(new Server({ commit: [expired(), expired()] })), FailedPreconditionError);
  await assert.rejects(commit(new Server({ commit: [lost(), lost()] })), AbortedError);
  assert.deepEqual(fallback, []);
  const s = new Server({ commit: [outage(), sealed()] });
  assert.equal(await commit(s), undefined);
  assert.deepEqual(s.log, ["commit"]);
  assert.equal(fallback.length, 1);
});

test("arm budgets are independent; armBudget 0 disables the budgeted arms; a negative one is refused", async () => {
  const s = new Server({ commit: [gap(0), expired(), sealed()] });
  const kinds: RetryKind[] = [];
  await withSessionRetry(s.step("commit"), { ...fast, classifier: stageBRetryClassifier({ gate: true }), onRetry: (k) => kinds.push(k) });
  assert.deepEqual(kinds, ["stepGap", "reseal"]);

  const t = new Server({ commit: [expired(), sealed()] });
  await assert.rejects(withSessionRetry(t.step("commit"), { ...fast, classifier: stageBRetryClassifier({ gate: true }), armBudget: 0 }));
  await assert.rejects(withSessionRetry(t.step("commit"), { armBudget: -1 }), RangeError);
});

test("the fallback still classifies everything else as a plain retry", async () => {
  const s = new Server({ a: [err(Code.Unavailable, "SESSION_UNAVAILABLE"), step(1)] });
  const kinds: RetryKind[] = [];
  await withSessionRetry(s.step("a"), { ...fast, classifier: stageBRetryClassifier(), onRetry: (k) => kinds.push(k) });
  assert.deepEqual(kinds, ["retry"]);
});

test("the journal and Stage B classifier are public from the package entry point", () => {
  for (const name of ["StepJournal", "stageBRetryClassifier", "RETRY_KINDS"]) assert.ok(name in sdk, name);
});
