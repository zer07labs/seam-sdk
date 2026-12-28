// An outcome reported right after its decision arrives once, and a lost reply is noted: the twin of
// python/tests/test_report_outcome_not_yet_known.py. The stub is as strict as the runtime: it records once per
// key and refuses a key that comes back with another body.

import { test } from "node:test";
import assert from "node:assert/strict";
import { Code, ConnectError, type Transport } from "@connectrpc/connect";
import { Agent, DeadlineExceededError, OUTCOME_NOT_YET_KNOWN_RETRY_MS, SeamClient, SeamRpcError } from "../src/index.js";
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
  assert.deepEqual([...rt.recorded.keys()], ["review-77"], "it did happen");
  rt.loseReply = false;
  assert.equal(await rt.report(), true);
  assert.deepEqual([...rt.recorded.keys()], ["review-77"]);
});

test("nothing is noted on an error of another call", () => {
  const e = refusal(Code.DeadlineExceeded, undefined);
  assert.ok(e instanceof SeamRpcError);
  assert.equal("mayHaveHappened" in e, false);
});

/** A client over a caller's own transport, which throws plain ConnectErrors. */
function onPlainTransport(errors: ConnectError[]): { client: SeamClient; calls: () => number } {
  let calls = 0;
  const transport = {
    async unary(method: { parent: unknown }) {
      const e = errors[calls++];
      if (e) throw e;
      return { stream: false, service: method.parent, method, header: new Headers(), trailer: new Headers(), message: { recorded: true } };
    },
  } as unknown as Transport;
  return { client: new SeamClient(transport), calls: () => calls };
}
const plain = (code: Code, reason?: string) => {
  const e = new ConnectError("refused", code);
  e.details = (refusal(code, reason) as ConnectError).details;
  return e;
};

test("a caller's own transport gets the retry and the note too", async () => {
  const early = onPlainTransport([plain(Code.FailedPrecondition, "RECORD_UNAVAILABLE")]);
  assert.equal(await early.client.reportOutcome("dec:t:s1", true, { idempotencyKey: "k" }), true);
  assert.equal(early.calls(), 2);

  const lost = onPlainTransport([plain(Code.DeadlineExceeded)]);
  await assert.rejects(lost.client.reportOutcome("dec:t:s1", true, { idempotencyKey: "k" }), (e: unknown) => {
    assert.ok(e instanceof SeamRpcError);
    assert.equal(e.mayHaveHappened, true);
    return true;
  });
  assert.equal(lost.calls(), 1);
});

test("a reply too large to receive may have happened", async () => {
  const rt = new Runtime();
  rt.refuseWith = refusal(Code.ResourceExhausted, undefined); // Connect's own error, without a Seam reason
  assert.equal((await rt.refused()).mayHaveHappened, true);
});

test("an error object that the caller's transport keeps is left as it was", async () => {
  const kept = plain(Code.DeadlineExceeded);
  kept.metadata.set("x-trace", "t1");
  Object.freeze(kept);
  const { client } = onPlainTransport([kept]);
  await assert.rejects(client.reportOutcome("dec:t:s1", true, { idempotencyKey: "k" }), (e: unknown) => {
    assert.ok(e instanceof DeadlineExceededError);
    assert.equal(e.mayHaveHappened, true);
    assert.deepEqual([e.rawMessage, e.metadata.get("x-trace"), e.stack], ["refused", "t1", kept.stack]);
    return true;
  });
  assert.equal("mayHaveHappened" in kept, false);
  assert.equal(kept instanceof SeamRpcError, false);
});

test("a ticket refresh does not start the time limit again", async (t) => {
  const early = refusal(Code.FailedPrecondition, "RECORD_UNAVAILABLE");
  const answers = [early, refusal(Code.Unauthenticated, "IDENTITY"), early];
  let calls = 0;
  let now = 0;
  t.mock.method(performance, "now", () => now);
  const client = SeamClient.connect("http://127.0.0.1:1", { agent: new Agent(new Uint8Array(32)) }); // never dialed
  Object.assign(client as unknown as Record<string, unknown>, {
    ticketFor: async () => new Uint8Array([1]),
    refreshTicket: async () => {
      now += OUTCOME_NOT_YET_KNOWN_RETRY_MS - 10;
      return new Uint8Array([2]);
    },
    coord: {
      reportOutcome: async () => {
        const e = answers[calls++];
        if (e) throw e;
        return { recorded: true }; // a limit that started again would get here
      },
    },
  });
  await assert.rejects(
    client.reportOutcome("dec:t:s1", true, { idempotencyKey: "k" }),
    (e: unknown) => e instanceof SeamRpcError && e.reason === "RECORD_UNAVAILABLE",
  );
  assert.equal(calls, 3);
});
