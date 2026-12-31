// Resend a decision the runtime refused for overload (task `burst/resend-when-full`). The twin of
// python/tests/test_resend_when_full.py — read its docstring for the rule. The runtime sheds before
// reading the body (`RESOURCE_EXHAUSTED` `QUOTA_EXCEEDED` + `RetryInfo` 1s, seam-runtime
// crates/seamd/src/ingress.rs), so nothing was admitted. `runDecisionResending` is the opt-in helper:
// same session id, random growing waits, never past the caller's deadline, only overload resent,
// switchable off. The clock is fake: every wait and every wire call advances it.

import { test } from "node:test";
import assert from "node:assert/strict";
import { create } from "@bufbuild/protobuf";
import type { DescMessage, DescMethodUnary, MessageInitShape } from "@bufbuild/protobuf";
import { Code } from "@connectrpc/connect";
import type { Transport, UnaryResponse } from "@connectrpc/connect";

import { Agent, DEFAULT_TIMEOUT_MS, SeamClient } from "../src/client.js";
import { isOverloaded, type ResendWhenFull } from "../src/resend.js";
import { DeadlineExceededError, ResourceExhaustedError } from "../src/errors.js";
import * as sdk from "../src/index.js";
import { refusal } from "./session_unavailable.js";
import { sid } from "./_sids.js";
import { OpenSessionRequestSchema, RunDecisionRequestSchema } from "../gen/seam/api/v1/seam_pb.js";

const SEED = new Uint8Array(32).fill(7);
const SID = sid("resend");
const DEC = `dec:t:${SID}`;

const overloaded = () => refusal(Code.ResourceExhausted, "QUOTA_EXCEEDED", 1);
const challengeRefused = () => refusal(Code.Unavailable, "CHALLENGE_REFUSED", 1);

interface Sent {
  method: string;
  input: Record<string, unknown>;
  timeoutMs: number | undefined;
  at: number;
}

class Clock {
  now = 1_000_000;
  slept: number[] = [];
  read = () => this.now;
  sleep = async (ms: number) => {
    assert.ok(ms >= 0);
    this.slept.push(ms);
    this.now += ms;
  };
}

/** `refuse[method]` errors are thrown by that verb's next calls, in order; every call costs `latencyMs`. */
function wire(clock: Clock, latencyMs: number | Record<string, number> = 0) {
  const sent: Sent[] = [];
  const refuse: Record<string, Error[]> = {};
  let challenges = 0;
  const transport = {
    async unary<I extends DescMessage, O extends DescMessage>(
      method: DescMethodUnary<I, O>,
      _signal: AbortSignal | undefined,
      timeoutMs: number | undefined,
      _headers: HeadersInit | undefined,
      input: MessageInitShape<I>,
    ): Promise<UnaryResponse<I, O>> {
      sent.push({ method: method.name, input: input as Record<string, unknown>, timeoutMs, at: clock.now });
      clock.now += typeof latencyMs === "number" ? latencyMs : (latencyMs[method.name] ?? 0);
      const next = refuse[method.name]?.shift();
      if (next) throw next;
      let out: Record<string, unknown>;
      if (method.name === "IssueChallenge") {
        challenges += 1;
        out = { receiverAid: "aid:pubkey:ed25519:recv", nonce: `n${challenges}` };
      } else if (method.name === "RunDecision") {
        out = { decisionId: DEC };
      } else if (method.name === "OpenSession") {
        out = { state: "Open" };
      } else {
        throw new Error(`unexpected ${method.name}`);
      }
      return {
        stream: false,
        service: method.parent,
        method,
        header: new Headers(),
        trailer: new Headers(),
        message: create(method.output, out as MessageInitShape<O>),
      };
    },
    async stream() {
      throw new Error("no streams here");
    },
  } as unknown as Transport;
  const decisions = () => sent.filter((s) => s.method === "RunDecision");
  return { transport, sent, refuse, decisions };
}

const policy = (clock: Clock, extra: Partial<ResendWhenFull> = {}): ResendWhenFull => ({
  now: clock.read,
  sleep: clock.sleep,
  random: () => 1,
  ...extra,
});

const run = (client: SeamClient, resend: ResendWhenFull, deadlineMs = 2000) =>
  client.runDecisionResending(new Agent(SEED), SID, ["a", "b"], [["a", "APPROVE"]], { deadlineMs, resend });

const presentationHex = (s: Sent) =>
  Buffer.from((s.input.presentation as { presentationJson: Uint8Array }).presentationJson).toString("hex");

test("the shed refusal is overload and nothing else is", () => {
  assert.ok(isOverloaded(overloaded()));
  assert.ok(isOverloaded(challengeRefused()));
  assert.ok(!isOverloaded(refusal(Code.PermissionDenied, "POLICY_DENIED")));
  assert.ok(!isOverloaded(refusal(Code.Unavailable, undefined)));
  assert.ok(!isOverloaded(refusal(Code.DeadlineExceeded, undefined)));
  assert.ok(!isOverloaded(new Error("plain")));
  assert.equal(sdk.isOverloaded, isOverloaded, "exported from the package root");
});

test("an overloaded decision is resent with the same id after random growing waits", async () => {
  const clock = new Clock();
  const w = wire(clock);
  w.refuse.RunDecision = [overloaded(), overloaded(), overloaded()];
  const draws = [0.5, 0.25, 1.0];
  const client = new SeamClient(w.transport);

  const resp = await run(client, policy(clock, { random: () => draws.shift()!, baseDelayMs: 100 }));

  assert.equal(resp.decisionId, DEC);
  const sent = w.decisions();
  assert.equal(sent.length, 4, "three refusals, then the one that sealed; nothing after");
  assert.equal(new Set(sent.map(presentationHex)).size, 4, "a fresh challenge per attempt");
  const strip = (s: Sent) => ({ ...s.input, presentation: undefined });
  for (const s of sent) assert.deepEqual(strip(s), strip(sent[0]!), "same session id, participants, votes");
  assert.equal(sent[0]!.input.sessionId, SID);
  assert.deepEqual(clock.slept, [50, 50, 400], "U(0,1) x 100, 200, 400");
});

test("the wait window is capped by the server hint", async () => {
  const clock = new Clock();
  const w = wire(clock);
  w.refuse.RunDecision = Array.from({ length: 6 }, overloaded);
  const client = new SeamClient(w.transport);

  await run(client, policy(clock, { baseDelayMs: 400, maxDelayMs: 5000 }), 30_000);

  assert.deepEqual(clock.slept, [400, 800, 1000, 1000, 1000, 1000], "RetryInfo is 1s");
});

test("never sent after the caller's deadline", async () => {
  const clock = new Clock();
  const w = wire(clock, 100);
  w.refuse.RunDecision = Array.from({ length: 100 }, overloaded);
  const client = new SeamClient(w.transport);
  const start = clock.now;
  const deadlineMs = 1000;

  await assert.rejects(run(client, policy(clock, { baseDelayMs: 100 }), deadlineMs), (e) => {
    return e instanceof ResourceExhaustedError && isOverloaded(e);
  });

  assert.ok(w.decisions().length >= 2, "it did resend inside the deadline");
  for (const s of w.sent) {
    const left = start + deadlineMs - s.at;
    assert.ok(left > 0, `${s.method} sent at or after the deadline`);
    assert.equal(s.timeoutMs, left, `${s.method}'s timeout is exactly the time left`);
  }
  assert.ok(clock.now <= start + deadlineMs + 100, "no wait reaches past the deadline");
});

test("a wait that would pass the deadline is not taken", async () => {
  const clock = new Clock();
  const w = wire(clock);
  w.refuse.RunDecision = [overloaded()];
  const client = new SeamClient(w.transport);

  await assert.rejects(run(client, policy(clock, { baseDelayMs: 500 }), 400), ResourceExhaustedError);

  assert.deepEqual(clock.slept, []);
  assert.equal(w.decisions().length, 1);
});

test("a challenge refused for capacity is resent too", async () => {
  const clock = new Clock();
  const w = wire(clock);
  w.refuse.IssueChallenge = [challengeRefused(), overloaded()];
  const client = new SeamClient(w.transport);

  const resp = await run(client, policy(clock));

  assert.equal(resp.decisionId, DEC);
  assert.equal(w.decisions().length, 1);
  assert.equal(clock.slept.length, 2);
});

for (const [name, make] of [
  ["UNAVAILABLE", () => refusal(Code.Unavailable, undefined)],
  ["DEADLINE_EXCEEDED", () => refusal(Code.DeadlineExceeded, undefined)],
  ["PERMISSION_DENIED", () => refusal(Code.PermissionDenied, "POLICY_DENIED")],
] as const) {
  test(`only overload is resent, so one id never makes two decisions: ${name}`, async () => {
    const clock = new Clock();
    const w = wire(clock);
    const err = make();
    w.refuse.RunDecision = [err];
    const client = new SeamClient(w.transport);

    await assert.rejects(run(client, policy(clock)), (e) => e === err);

    assert.equal(w.decisions().length, 1);
    assert.deepEqual(clock.slept, []);
  });
}

test("switched off it sends once inside the deadline", async () => {
  const clock = new Clock();
  const w = wire(clock);
  w.refuse.RunDecision = [overloaded()];
  const client = new SeamClient(w.transport);

  await assert.rejects(run(client, policy(clock, { enabled: false }), 1500), ResourceExhaustedError);

  assert.equal(w.decisions().length, 1);
  assert.deepEqual(clock.slept, []);
  for (const s of w.sent) assert.equal(s.timeoutMs, 1500);
});

test("plain runDecision never resends by itself", async () => {
  const clock = new Clock();
  const w = wire(clock);
  w.refuse.RunDecision = [overloaded()];
  const client = new SeamClient(w.transport);

  await assert.rejects(
    client.runDecision(new Agent(SEED), SID, ["a", "b"], [["a", "APPROVE"]]),
    ResourceExhaustedError,
  );

  assert.equal(w.decisions().length, 1);
  assert.deepEqual(w.sent.map((s) => s.timeoutMs), [DEFAULT_TIMEOUT_MS, DEFAULT_TIMEOUT_MS], "per-RPC timeout unchanged");
});

test("time spent on the challenge stops the decision being sent", async () => {
  const clock = new Clock();
  const w = wire(clock, { IssueChallenge: 1000 });
  const client = new SeamClient(w.transport);

  await assert.rejects(run(client, policy(clock), 1000), DeadlineExceededError);

  assert.deepEqual(w.sent.map((s) => s.method), ["IssueChallenge"]);
});

test("a fractional deadline still puts whole milliseconds on the wire", async () => {
  const clock = new Clock();
  const w = wire(clock, { IssueChallenge: 0.25 });
  const client = new SeamClient(w.transport);

  await run(client, policy(clock), 1500.5);

  assert.deepEqual(w.sent.map((s) => s.timeoutMs), [1500, 1500]);
});

test("a drained reopen after the deadline is not sent", async () => {
  const clock = new Clock();
  const w = wire(clock, { RunDecision: 1000 });
  w.refuse.RunDecision = [refusal(Code.FailedPrecondition, "VERSION_DRAINED")];
  const client = new SeamClient(w.transport);

  await assert.rejects(run(client, policy(clock), 1000), DeadlineExceededError);

  assert.deepEqual(w.sent.map((s) => s.method), ["IssueChallenge", "RunDecision"]);
});

for (const bad of [0, -1, Number.NaN, Number.POSITIVE_INFINITY]) {
  test(`the deadline must be a finite positive number: ${bad}`, async () => {
    const clock = new Clock();
    const w = wire(clock);
    const client = new SeamClient(w.transport);

    await assert.rejects(run(client, policy(clock), bad), RangeError);

    assert.equal(w.sent.length, 0);
  });
}

test("items are sent as given on every attempt of every call; without them none are sent", async () => {
  const amount = (value: object) => ({ value: { case: "decidedAmount" as const, value: { action: "refund", ...value } } });
  const items = [
    { value: { case: "reference" as const, value: { system: "crm", id: "42" } } },
    amount({ number: 125000n, decimals: 2, unit: "EUR" }),
    // "no amount" and 0 are not the same: only the second sends a number.
    amount({}),
    amount({ number: 0n, decimals: 2, unit: "EUR" }),
  ];
  const clock = new Clock();
  const w = wire(clock);
  const client = new SeamClient(w.transport);
  const agent = new Agent(SEED);
  const votes: [string, string][] = [["a", "APPROVE"]];
  await client.runDecision(agent, SID, ["a"], votes, undefined, undefined, { items });
  w.refuse.RunDecision = [overloaded()];
  await client.runDecisionResending(agent, SID, ["a"], votes, { deadlineMs: 5000, resend: policy(clock), items });
  await client.openSession(agent, { sessionId: SID, participants: ["a"], items });

  const runs = w.decisions().map((s) => create(RunDecisionRequestSchema, s.input));
  assert.equal(runs.length, 3);
  const opened = w.sent.find((s) => s.method === "OpenSession")!;
  for (const req of [...runs, create(OpenSessionRequestSchema, opened.input)]) {
    const read = req.items.map((i) => {
      if (i.value.case === "reference") return `${i.value.value.system}/${i.value.value.id}`;
      assert.equal(i.value.case, "decidedAmount");
      const { action, number, decimals, unit } = i.value.value as sdk.pb.DecidedAmount;
      return [action, number, decimals, unit];
    });
    assert.deepEqual(read, [
      "crm/42",
      ["refund", 125000n, 2, "EUR"],
      ["refund", undefined, undefined, undefined],
      ["refund", 0n, 2, "EUR"],
    ]);
  }

  await client.runDecision(agent, SID, ["a"], votes);
  assert.deepEqual(w.decisions().at(-1)!.input.items, []);
});

test("the split unit is sent as given on every attempt; without it none is sent", async () => {
  for (const splitUnit of [undefined, "", "customer-1"]) {
    const clock = new Clock();
    const w = wire(clock);
    const client = new SeamClient(w.transport);
    const agent = new Agent(SEED);
    const votes: [string, string][] = [["a", "APPROVE"]];
    await client.runDecision(agent, SID, ["a"], votes, undefined, undefined, { splitUnit });
    w.refuse.RunDecision = [overloaded()];
    await client.runDecisionResending(agent, SID, ["a"], votes, { deadlineMs: 5000, resend: policy(clock), splitUnit });
    assert.deepEqual(w.decisions().map((s) => create(RunDecisionRequestSchema, s.input).splitUnit), [splitUnit, splitUnit, splitUnit]);
    await client.openSession(agent, { sessionId: SID, participants: ["a"], splitUnit });
    const opened = w.sent.find((s) => s.method === "OpenSession")!;
    assert.equal(create(OpenSessionRequestSchema, opened.input).splitUnit, splitUnit);
  }
});

test("openSession sends the case and the unit as given; without them none is sent", async () => {
  const caseJson = new TextEncoder().encode('{"amount": 120}');
  for (const gateCase of [undefined, new sdk.GateCase("refunds", caseJson)]) {
    for (const unit of [undefined, sdk.GateUnit.businessEvent("r-17")]) {
      const w = wire(new Clock());
      await new SeamClient(w.transport).openSession(new Agent(SEED), { sessionId: SID, participants: ["a"], gateCase, unit });
      const req = create(OpenSessionRequestSchema, w.sent.find((s) => s.method === "OpenSession")!.input);
      assert.deepEqual(req.gateCase?.caseJson, gateCase && caseJson);
      assert.equal(req.unit?.unit.value, unit && "r-17");
    }
  }
});

test("an asserted flow outside sandbox and live is refused before anything is sent", async () => {
  const w = wire(new Clock());
  const client = new SeamClient(w.transport);
  const expectedFlow = { flowId: "fraud", env: "prod" as "live" };
  const votes: [string, string][] = [["a", "APPROVE"]];
  await assert.rejects(client.runDecision(new Agent(SEED), SID, ["a"], votes, undefined, undefined, { expectedFlow }), RangeError);
  await assert.rejects(client.runDecisionResending(new Agent(SEED), SID, ["a"], votes, { deadlineMs: 5000, expectedFlow }), RangeError);
  assert.equal(w.sent.length, 0);
});
