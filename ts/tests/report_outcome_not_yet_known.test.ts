// An outcome reported right after its decision arrives once, and a lost reply is noted: the twin of
// python/tests/test_report_outcome_not_yet_known.py. The stub is as strict as the runtime: it records once per
// key and refuses a key that comes back with another body.

import { test } from "node:test";
import assert from "node:assert/strict";
import { Code } from "@connectrpc/connect";
import { SeamClient, SeamRpcError } from "../src/index.js";
import { refusal } from "./session_unavailable.js";

type Report = { decisionId: string; idempotencyKey: string };

class Runtime {
  visibleFrom = 1;
  refuseWith?: Error;
  loseReply = false;
  requests: string[] = [];
  recorded = new Map<string, string>();
  readonly client = SeamClient.connect("http://127.0.0.1:1"); // never dialed

  constructor() {
    (this.client as unknown as { coord: unknown }).coord = {
      reportOutcome: async (init: Report) => {
        const raw = JSON.stringify(init);
        this.requests.push(raw);
        if (this.refuseWith) throw this.refuseWith;
        if (init.decisionId !== "dec:t:s1") throw refusal(Code.NotFound, undefined);
        if (this.requests.length < this.visibleFrom) throw refusal(Code.FailedPrecondition, "RECORD_UNAVAILABLE");
        const known = this.recorded.get(init.idempotencyKey);
        if (known !== undefined && known !== raw) throw refusal(Code.InvalidArgument, "COORDINATION");
        this.recorded.set(init.idempotencyKey, raw);
        if (this.loseReply) throw refusal(Code.DeadlineExceeded, undefined);
        return { recorded: true };
      },
    };
  }

  report = (decisionId = "dec:t:s1") =>
    this.client.reportOutcome(decisionId, true, { idempotencyKey: "review-77", verifiedBy: "qa" });

  async refused(decisionId?: string): Promise<SeamRpcError> {
    const e = await this.report(decisionId).then(
      () => assert.fail("the report was accepted"),
      (e: unknown) => e,
    );
    assert.ok(e instanceof SeamRpcError, String(e));
    return e;
  }
}

test("an outcome reported right after its decision arrives once", async () => {
  const rt = new Runtime();
  rt.visibleFrom = 4;
  assert.equal(await rt.report(), true);
  assert.equal(rt.requests.length, 4);
  assert.equal(new Set(rt.requests).size, 1);
  assert.deepEqual([...rt.recorded.keys()], ["review-77"]);
});

test("the retry ends and the refusal is thrown", async (t) => {
  const rt = new Runtime();
  rt.visibleFrom = Infinity;
  // Every wait passes at once on a fake clock, so the limit is reached without waiting for it.
  let now = 0;
  t.mock.method(performance, "now", () => now);
  t.mock.method(globalThis, "setTimeout", (done: () => void, ms: number) => {
    now += ms;
    queueMicrotask(done);
  });
  const e = await rt.refused();
  assert.deepEqual([e.reason, e.mayHaveHappened], ["RECORD_UNAVAILABLE", false]);
  assert.ok(now > 4_000 && now < 5_000, `waited ${now} ms`);
  assert.ok(rt.requests.length < 30, `${rt.requests.length} attempts`);
  assert.equal(rt.recorded.size, 0);
});

test("an unknown decision is not tried again", async () => {
  const rt = new Runtime();
  const e = await rt.refused("dec:t:nobody");
  assert.deepEqual([e.code, e.mayHaveHappened, rt.requests.length], [Code.NotFound, false, 1]);
});

const OTHERS: [Code, string, boolean][] = [
  // The same status with another reason, and the same reason on another status.
  [Code.FailedPrecondition, "REFUSAL_UNRECORDED", false],
  [Code.Unavailable, "RECORD_UNAVAILABLE", true],
  [Code.ResourceExhausted, "QUOTA_EXCEEDED", false],
  [Code.InvalidArgument, "COORDINATION", false],
  [Code.PermissionDenied, "SUBJECT_KIND_CONFINED", false],
  [Code.Unauthenticated, "IDENTITY", false],
  // The runtime may have written before it failed.
  [Code.Internal, "STORE", true],
  [Code.Unknown, "STORE", true],
  [Code.Aborted, "STORE", true],
];
for (const [code, reason, mayHaveHappened] of OTHERS) {
  test(`${Code[code]} ${reason} is not tried again`, async () => {
    const rt = new Runtime();
    rt.refuseWith = refusal(code, reason);
    const e = await rt.refused();
    assert.deepEqual([e.mayHaveHappened, rt.requests.length], [mayHaveHappened, 1]);
  });
}

test("a lost reply is noted, and the same report again records nothing new", async () => {
  const rt = new Runtime();
  rt.loseReply = true;
  assert.equal((await rt.refused()).mayHaveHappened, true);
  assert.equal(rt.requests.length, 1);
  rt.loseReply = false;
  assert.equal(await rt.report(), true);
  assert.deepEqual([...rt.recorded.keys()], ["review-77"]);
});

test("nothing is noted on an error of another call", () => {
  const e = refusal(Code.DeadlineExceeded, undefined);
  assert.ok(e instanceof SeamRpcError);
  assert.equal("mayHaveHappened" in e, false);
});
