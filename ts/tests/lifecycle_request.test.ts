// L1-sdk-req P3: the request half of the decision lifecycle (L0.5c, dark) — `prepareDecision` and the Gate
// options on `runDecision` / `submitCommit`. Mirrors `python/tests/test_lifecycle_request.py`.
//
// Oracles: seam-runtime `seam.proto` (`RunDecisionRequest` 10-14, `CommitRequest` 6-10, `GateCase`,
// `GateUnit`, `GateAnswer`, `PrepareDecisionRequest`), `docs/specs/decision-lifecycle-api.v1.md` (the
// typed-case grammar, the contract-only refusal) and `decision-lifecycle-rules.v1.md` §2 check 3.

import { test } from "node:test";
import assert from "node:assert/strict";
import { create, toBinary, type DescMessage, type DescMethodUnary, type MessageInitShape } from "@bufbuild/protobuf";
import { Code, ConnectError, type Transport, type UnaryResponse } from "@connectrpc/connect";

import { Agent, SeamClient } from "../src/client.js";
import { gateRefusalField, gateRetryClass, InvalidArgumentError, isLifecycleNotBuilt, toSeamError, UnauthenticatedError } from "../src/errors.js";
import { InvalidSessionIdError, isValidSessionId } from "../src/ids.js";
import { GateAnswer, GateCase, GateUnit, InvalidGateRequestError } from "../src/lifecycle.js";
import {
  CommitRequestSchema,
  GateAnswerSchema,
  PersonDecisionSchema,
  PrepareDecisionResponseSchema,
  RunDecisionRequestSchema,
  VoteRequestSchema,
} from "../gen/seam/api/v1/seam_pb.js";
import { signPersonDecision } from "../src/person_decision.js";
import { sid } from "./_sids.js";

const SEED = new Uint8Array(32).fill(7);
const CRED = new Agent(new Uint8Array(32).fill(3));
const CASE = new GateCase("payments.refund", { amount_band: "high", amount: 120, vip: true });
const DID = "dec:acme:refunds:l:0193a5b2-7c4e-7d10-8f00-000000000001";
const DID2 = "dec:acme:refunds:l:0193a5b2-7c4e-7d10-8f00-000000000002";
const PREP = "0193a5b2-7c4e-7d10-8f00-0000000000aa";
const ASK = "0193a5b2-7c4e-7d10-8f00-0000000000bb";
const COMPACT = new Uint8Array([0xd2, 0x04, 0, 0, 0, 0, 0, 0, 0, 0]);
const GATE_KEYS = ["gateCase", "unit", "prepareId", "preparedAnswer", "decisionId"];
const te = new TextEncoder();

interface Recorded {
  method: string;
  input: Record<string, unknown>;
  headers?: HeadersInit;
}

/** A recording transport: `fail[method]` throws once, `reject[method]` refuses UNAUTHENTICATED that many times. */
function wire() {
  const calls: Recorded[] = [];
  const state = { admits: 0, fail: {} as Record<string, Error>, reject: {} as Record<string, number>, presented: 0 };
  const transport: Transport = {
    async unary<I extends DescMessage, O extends DescMessage>(
      method: DescMethodUnary<I, O>,
      _signal: AbortSignal | undefined,
      _timeoutMs: number | undefined,
      headers: HeadersInit | undefined,
      input: MessageInitShape<I>,
    ): Promise<UnaryResponse<I, O>> {
      calls.push({ method: method.name, input: input as Record<string, unknown>, headers });
      const err = state.fail[method.name];
      if (err) throw err;
      let out: unknown = {};
      if (method.name === "IssueChallenge") out = { receiverAid: "aid:pubkey:ed25519:recv", nonce: "n1" };
      if (method.name === "Admit") {
        state.admits += 1;
        out = { ticket: new Uint8Array([100 + state.admits]), expiresAtMs: BigInt(Date.now() + 60_000) };
      }
      if ((state.reject[method.name] ?? 0) > 0) {
        state.reject[method.name]! -= 1;
        throw toSeamError(new ConnectError("unauthenticated", Code.Unauthenticated));
      }
      if (method.name === "PrepareDecision") out = { decisionId: DID, prepareId: PREP, executeByMs: 1_700_000_000_000n };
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
  };
  return { calls, state, transport, of: (m: string) => calls.filter((c) => c.method === m) };
}

function client(w: ReturnType<typeof wire>): SeamClient {
  const c = new SeamClient(w.transport);
  // The presentation (a spent admission challenge) is counted, not performed.
  (c as unknown as { presentation: () => Promise<unknown> }).presentation = async () => {
    w.state.presented += 1;
    return {};
  };
  (c as unknown as { tickets: Map<string, unknown> }).tickets.set(CRED.aid, {
    ticket: new Uint8Array([9]),
    refreshAtMs: Date.now() + 60_000,
  });
  return c;
}

const run = (c: SeamClient, opts?: Parameters<SeamClient["runDecision"]>[6]) =>
  c.runDecision(new Agent(SEED), sid("s1"), ["a"], [["a", "APPROVE"]], undefined, undefined, opts);
const commit = (c: SeamClient, opts?: Parameters<SeamClient["submitCommit"]>[4]) =>
  c.submitCommit("s1", "c1", "approve", undefined, { credential: CRED, ...opts });
const prepare = (c: SeamClient, gateCase = CASE, opts?: Parameters<SeamClient["prepareDecision"]>[2]) =>
  c.prepareDecision(sid("s1"), gateCase, { credential: CRED, ...opts });

const FULL = {
  gateCase: CASE,
  unit: GateUnit.businessEvent("order-42"),
  prepareId: PREP,
  preparedAnswer: new GateAnswer({ compact: COMPACT }),
  decisionId: DID,
};

// ── (a) absent options keep the bytes ────────────────────────────────────────────────────────────

test("runDecision and submitCommit without Gate options send today's bytes", async () => {
  const w = wire();
  const c = client(w);
  await run(c);
  await commit(c);
  const rd = w.of("RunDecision")[0]!.input;
  const cm = w.of("SubmitCommit")[0]!.input;
  for (const k of GATE_KEYS) {
    assert.equal(k in rd, false, `RunDecision ${k}`);
    assert.equal(k in cm, false, `SubmitCommit ${k}`);
  }
  assert.deepEqual(
    toBinary(CommitRequestSchema, create(CommitRequestSchema, cm)),
    toBinary(CommitRequestSchema, create(CommitRequestSchema, { sessionId: "s1", commitmentId: "c1", action: "approve" })),
  );
  const base = toBinary(RunDecisionRequestSchema, create(RunDecisionRequestSchema, rd));
  const again = toBinary(
    RunDecisionRequestSchema,
    create(RunDecisionRequestSchema, { sessionId: sid("s1"), participants: ["a"], votes: rd.votes as never, presentation: {} }),
  );
  assert.deepEqual(base, again);
  assert.ok(VoteRequestSchema);
});

// ── (b) each option sets exactly its field ───────────────────────────────────────────────────────

for (const verb of ["RunDecision", "SubmitCommit"] as const) {
  test(`${verb}: every Gate option lands in its field`, async () => {
    const w = wire();
    const c = client(w);
    await (verb === "RunDecision" ? run(c, FULL) : commit(c, FULL));
    const schema = verb === "RunDecision" ? RunDecisionRequestSchema : CommitRequestSchema;
    const msg = create(schema as typeof CommitRequestSchema, w.of(verb)[0]!.input as never);
    assert.equal(msg.gateCase?.domain, "payments.refund");
    assert.deepEqual(msg.gateCase?.caseJson, CASE.caseJson);
    assert.deepEqual(msg.unit?.unit, { case: "businessEventId", value: "order-42" });
    assert.equal(msg.prepareId, PREP);
    assert.deepEqual(msg.preparedAnswer?.form, { case: "compact", value: COMPACT });
    assert.equal(msg.decisionId, DID);
  });
}

test("one Gate option sets only its own field", async () => {
  for (const key of ["gateCase", "unit"] as const) {
    const w = wire();
    await commit(client(w), { [key]: FULL[key] });
    const input = w.of("SubmitCommit")[0]!.input;
    assert.deepEqual(GATE_KEYS.filter((k) => k in input), [key]);
  }
});

test("a unitRef unit and a raw full-JSON answer message, re-checked", async () => {
  const w = wire();
  const raw = te.encode('{"answer_jcs":"x"}');
  await commit(client(w), {
    unit: GateUnit.firstDecision(DID2),
    prepareId: PREP,
    decisionId: DID,
    preparedAnswer: create(GateAnswerSchema, { form: { case: "fullJson", value: raw } }),
  });
  const msg = create(CommitRequestSchema, w.of("SubmitCommit")[0]!.input as never);
  assert.deepEqual(msg.unit?.unit, { case: "unitRef", value: DID2 });
  assert.deepEqual(msg.preparedAnswer?.form, { case: "fullJson", value: raw });
});

// ── (c) prepareDecision: the call, the ask ───────────────────────────────────────────────────────

test("prepareDecision mints a fresh UUIDv7 ask per call and sends nothing it was not given", async () => {
  const w = wire();
  const c = client(w);
  const resp = await prepare(c);
  await prepare(c);
  assert.equal(resp.$typeName, PrepareDecisionResponseSchema.typeName);
  assert.equal(resp.prepareId, PREP);
  const [a, b] = w.of("PrepareDecision").map((r) => r.input);
  for (const r of [a!, b!]) {
    assert.ok(isValidSessionId(r.askId), String(r.askId));
    assert.equal(r.sessionId, sid("s1"));
    for (const k of ["unit", "decisionId", "expectedFlow"]) assert.equal(k in r, false, k);
  }
  assert.notEqual(a!.askId, b!.askId);
});

test("prepareDecision carries a given ask, unit and decision id", async () => {
  const w = wire();
  await prepare(client(w), CASE, { unit: GateUnit.firstDecision(DID2), decisionId: DID, askId: ASK });
  const r = w.of("PrepareDecision")[0]!.input;
  assert.equal(r.askId, ASK);
  assert.equal(r.decisionId, DID);
  assert.deepEqual(r.unit, { unit: { case: "unitRef", value: DID2 } });
  assert.equal(r.waitingCaseId, undefined, "not given is not sent");
});

test("prepareDecision names the waiting case", async () => {
  const w = wire();
  await prepare(client(w), CASE, { waitingCaseId: DID2 });
  const r = w.of("PrepareDecision")[0]!.input;
  assert.equal(r.waitingCaseId, DID2);
  assert.equal(r.decisionId, undefined);
});

test("the resend after a refused ticket is the same ask, re-signed under the new ticket", async () => {
  const w = wire();
  w.state.reject.PrepareDecision = 1;
  await prepare(client(w));
  const sent = w.of("PrepareDecision");
  assert.equal(sent.length, 2);
  assert.equal(w.state.admits, 1);
  assert.strictEqual(sent[0]!.input, sent[1]!.input, "the identical init object, so the identical body");
  const tickets = sent.map((s) => (s.headers as Record<string, string>)["x-seam-ticket-bin"]);
  assert.notEqual(tickets[0], tickets[1]);
});

test("prepareDecision without a signer sends unsigned, like submitCommit", async () => {
  const w = wire();
  await new SeamClient(w.transport).prepareDecision(sid("s1"), CASE);
  assert.equal(w.of("PrepareDecision")[0]!.headers, undefined);
});

// ── (d) every refusal happens before any RPC ─────────────────────────────────────────────────────

const REFUSED: Record<string, Record<string, unknown>> = {
  prepare_id_without_decision_id: { prepareId: PREP },
  decision_id_without_prepare_id: { decisionId: DID },
  answer_without_prepare_id: { preparedAnswer: new GateAnswer({ compact: COMPACT }) },
  uppercase_prepare_id: { prepareId: PREP.toUpperCase(), decisionId: DID },
  v4_prepare_id: { prepareId: "0193a5b2-7c4e-4d10-8f00-0000000000aa", decisionId: DID },
  v1_decision_id: { prepareId: PREP, decisionId: `dec:acme:${sid("s1")}` },
  over_cap_decision_id: { prepareId: PREP, decisionId: `dec:${"t".repeat(40)}:${"f".repeat(45)}:l:${PREP}` },
  answer_with_no_form: { prepareId: PREP, decisionId: DID, preparedAnswer: create(GateAnswerSchema, {}) },
};

for (const verb of ["RunDecision", "SubmitCommit"] as const) {
  for (const [name, opts] of Object.entries(REFUSED)) {
    test(`${verb}: ${name} is refused before any RPC, and no challenge is spent`, async () => {
      const w = wire();
      const c = client(w);
      await assert.rejects(verb === "RunDecision" ? run(c, opts) : commit(c, opts), InvalidGateRequestError);
      assert.equal(w.calls.length, 0);
      assert.equal(w.state.presented, 0);
    });
  }
}

test("a wrong type is a TypeError before any RPC", async () => {
  for (const opts of [{ gateCase: { amount: 1 } }, { unit: "order-42" }, { prepareId: 7, decisionId: DID }]) {
    const w = wire();
    await assert.rejects(commit(client(w), opts as never), TypeError);
    assert.equal(w.calls.length, 0);
  }
});

test("prepareDecision refuses before any RPC", async () => {
  const cases: [Parameters<typeof prepare>[2], unknown, new (...a: never[]) => Error][] = [
    [{ askId: "not-a-uuid" }, CASE, InvalidGateRequestError],
    [{ askId: PREP.toUpperCase() }, CASE, InvalidGateRequestError],
    [{ decisionId: `dec:acme:${sid("s1")}` }, CASE, InvalidGateRequestError],
    [{ waitingCaseId: `dec:acme:${sid("s1")}` }, CASE, InvalidGateRequestError],
    [{ unit: GateUnit as never }, CASE, TypeError],
    [{}, ["d", {}], TypeError],
  ];
  for (const [opts, gateCase, type] of cases) {
    const w = wire();
    await assert.rejects(prepare(client(w), gateCase as GateCase, opts), type);
    assert.equal(w.calls.length, 0);
  }
  const w = wire();
  await assert.rejects(client(w).prepareDecision("s1", CASE, { credential: CRED }), InvalidSessionIdError);
  assert.equal(w.calls.length, 0);
});

// ── (e) the runtime's contract-only refusal, mapped ──────────────────────────────────────────────

function varint(n: number): number[] {
  const out: number[] = [];
  while (n >= 0x80) {
    out.push((n & 0x7f) | 0x80);
    n >>>= 7;
  }
  out.push(n);
  return out;
}
const ld = (num: number, p: Uint8Array): number[] => [...varint((num << 3) | 2), ...varint(p.length), ...p];

function notBuilt(field?: string): Error {
  const meta: [string, string][] = [["retry_class", "upgrade"], ...(field ? [["field", field] as [string, string]] : [])];
  const body = [
    ...ld(1, te.encode("GATE_LIFECYCLE_NOT_BUILT")),
    ...ld(2, te.encode("seam.zer07labs.com")),
    ...meta.flatMap(([k, v]) => ld(3, new Uint8Array([...ld(1, te.encode(k)), ...ld(2, te.encode(v))]))),
  ];
  const details = [{ type: "google.rpc.ErrorInfo", value: new Uint8Array(body) }];
  return toSeamError(
    new ConnectError("not built", Code.InvalidArgument, undefined, details as unknown as ConstructorParameters<typeof ConnectError>[3]),
  ) as Error;
}

for (const [verb, field] of [["RunDecision", "unit"], ["SubmitCommit", "gate_case"]] as const) {
  test(`${verb}: a NOT_BUILT refusal names its field`, async () => {
    const w = wire();
    w.state.fail[verb] = notBuilt(field);
    const c = client(w);
    const call = verb === "RunDecision" ? run(c, { unit: FULL.unit }) : commit(c, { gateCase: CASE });
    await assert.rejects(call, (e) => {
      assert.ok(e instanceof InvalidArgumentError);
      assert.equal(isLifecycleNotBuilt(e), true);
      assert.equal(gateRetryClass(e), "upgrade");
      assert.equal(gateRefusalField(e), field);
      return true;
    });
  });
}

test("the NOT_BUILT prepare verb has no field and is never resent", async () => {
  const w = wire();
  w.state.fail.PrepareDecision = notBuilt();
  await assert.rejects(prepare(client(w)), (e) => {
    assert.equal(isLifecycleNotBuilt(e), true);
    assert.equal(gateRefusalField(e), undefined);
    assert.ok(!(e instanceof UnauthenticatedError));
    return true;
  });
  assert.equal(w.of("PrepareDecision").length, 1);
});

// ── the typed-case grammar ───────────────────────────────────────────────────────────────────────

test("the case grammar accepts", () => {
  const ok: Record<string, unknown>[] = [
    {},
    { a: 1.5 },
    { a: Number.MAX_SAFE_INTEGER },
    { a: -Number.MAX_SAFE_INTEGER },
    { a: true, b: false },
    { ["k".repeat(64)]: "v" },
    { A_9: "é ✓" },
    Object.assign(Object.create(null), { a: "x" }),
  ];
  for (const c of ok) new GateCase("d", c as never);
});

test("the case grammar refuses an object", () => {
  const bad: unknown[] = [
    { ["k".repeat(65)]: "v" },
    { "": "v" },
    { "a-b": "v" },
    { é: "v" },
    { a: 2 ** 53 },
    { a: -(2 ** 53) },
    { a: NaN },
    { a: Infinity },
    { a: "" },
    { a: null },
    { a: undefined },
    { a: { b: 1 } },
    { a: [1] },
    { a: "\ud800" },
    { a: 1n },
    { a: new Uint8Array([1]) },
    [],
    new Map([["a", "x"]]),
  ];
  for (const c of bad) assert.throws(() => new GateCase("d", c as never), InvalidGateRequestError, String(c));
});

test("the case grammar refuses bytes", () => {
  const bad = [
    '{"a":1,"a":2}',
    '{"a":1, "a" :2}',
    '{"a":NaN}',
    '{"a":1e400}',
    "[1]",
    '"x"',
    '{"a":"\\ud800"}',
    '{"\\ud800":"x"}',
    '{"a":',
    '{"a":{"b":1}}',
    "﻿{}",
    "[".repeat(100_000),
  ].map((s) => te.encode(s));
  bad.push(new Uint8Array([0xff]));
  for (const raw of bad) assert.throws(() => new GateCase("d", raw), InvalidGateRequestError);
});

test("case bytes are sent exactly as given; an escaped quote in a value is not a key", () => {
  for (const s of ['{ "b" : 2 ,"a":"x" }', '{"a":1.0,"b":-0.0,"c":1e15}', '{"a":"x\\":y","b":"\\\\"}']) {
    const raw = te.encode(s);
    const gc = new GateCase("d", raw);
    assert.deepEqual(gc.caseJson, raw);
    raw[0] = 0x20;
    assert.notDeepEqual(gc.caseJson, raw, "a private copy");
  }
});

test("a Buffer case is copied, and the stored bytes cannot be changed from outside", () => {
  const buf = Buffer.from('{"a":"x"}');
  const gc = new GateCase("d", buf);
  buf.write("12", 5);
  assert.equal(new TextDecoder().decode(gc.caseJson), '{"a":"x"}');
  gc.caseJson[0] = 0x20;
  assert.equal(new TextDecoder().decode(gc.caseJson), '{"a":"x"}');
  const init = gc.toMessageInit();
  (init.caseJson as Uint8Array)[0] = 0x20;
  assert.equal(new TextDecoder().decode(gc.caseJson), '{"a":"x"}');
  const cbuf = Buffer.from(COMPACT);
  const a = new GateAnswer({ compact: cbuf });
  cbuf[0] = 0;
  a.compact![1] = 0;
  assert.deepEqual(a.compact, COMPACT);
});

test("JS-only object shapes: __proto__, getters, symbols and hidden keys", () => {
  // An own __proto__ key (from JSON) is a plain case key and round-trips.
  const fromJson = new GateCase("d", te.encode('{"__proto__":"x"}'));
  assert.equal(new TextDecoder().decode(fromJson.caseJson), '{"__proto__":"x"}');
  assert.throws(() => new GateCase("d", te.encode('{"__proto__":"x","__proto__":"y"}')), InvalidGateRequestError);
  // An escaped spelling of the same key is still a repeat.
  const escaped = String.raw`{"a":1,"\u0061":2}`;
  assert.ok(escaped.includes("\\u0061"), "the bytes carry the escape itself");
  assert.throws(() => new GateCase("d", te.encode(escaped)), InvalidGateRequestError);
  // The object path keeps an own __proto__ key (as JSON.parse makes it) through the copy.
  const own = JSON.parse('{"__proto__":"x","b":"y"}') as Record<string, string>;
  assert.equal(new TextDecoder().decode(new GateCase("d", own).caseJson), '{"__proto__":"x","b":"y"}');
  // null is absent in GateAnswer too.
  assert.deepEqual(new GateAnswer({ fullJson: null, compact: COMPACT } as never).compact, COMPACT);
  // A getter is read once, at the copy.
  let reads = 0;
  const withGetter = {
    get a() {
      reads += 1;
      return reads === 1 ? "x" : "";
    },
  };
  assert.equal(new TextDecoder().decode(new GateCase("d", withGetter as never).caseJson), '{"a":"x"}');
  assert.equal(reads, 1);
  // A symbol or non-enumerable key would vanish in JSON.stringify: refused.
  assert.throws(() => new GateCase("d", { a: "x", [Symbol("s")]: 1 } as never), InvalidGateRequestError);
  const hidden = Object.defineProperty({ a: "x" }, "b", { value: 1, enumerable: false });
  assert.throws(() => new GateCase("d", hidden as never), InvalidGateRequestError);
});

test("null is absent, as Python's None is", async () => {
  const w = wire();
  const c = client(w);
  await commit(c, { gateCase: null, unit: null, prepareId: null, decisionId: null, preparedAnswer: null } as never);
  const input = w.of("SubmitCommit")[0]!.input;
  assert.deepEqual(GATE_KEYS.filter((k) => k in input), []);
  await prepare(c, CASE, { unit: null, decisionId: null, askId: null } as never);
  const r = w.of("PrepareDecision")[0]!.input;
  assert.ok(isValidSessionId(r.askId));
  assert.equal("unit" in r || "decisionId" in r, false);
});

test("an object case is compact UTF-8 JSON, fixed when built", () => {
  const src: Record<string, string | number> = { a: "é", n: 1 };
  const gc = new GateCase("d", src);
  src.a = "changed";
  assert.equal(new TextDecoder().decode(gc.caseJson), '{"a":"é","n":1}');
  assert.ok(Object.isFrozen(gc));
});

test("the domain grammar", () => {
  for (const d of ["", "a b", "x".repeat(129), "d/1", "é"]) {
    assert.throws(() => new GateCase(d, {}), InvalidGateRequestError, d);
  }
  new GateCase("Az09._:-" + "x".repeat(120), {});
  assert.throws(() => new GateCase("d", "{}" as never), TypeError);
});

// ── GateUnit / GateAnswer shapes ─────────────────────────────────────────────────────────────────

test("a bad unit is refused", () => {
  for (const f of [
    () => GateUnit.businessEvent(""),
    () => GateUnit.businessEvent("é".repeat(129)),
    () => GateUnit.businessEvent("\ud800"),
    () => GateUnit.firstDecision(`dec:acme:${sid("s1")}`),
    () => GateUnit.firstDecision("dec:nope"),
  ]) {
    assert.throws(f, InvalidGateRequestError);
  }
  assert.equal(GateUnit.businessEvent("x".repeat(256)).businessEventId, "x".repeat(256));
  assert.throws(() => GateUnit.businessEvent("x".repeat(257)), InvalidGateRequestError);
  assert.throws(() => GateUnit.businessEvent("x".repeat(255) + "é"), InvalidGateRequestError);
  assert.equal(GateUnit.businessEvent("é".repeat(128)).businessEventId, "é".repeat(128));
});

test("a bad answer is refused, and an answer round-trips through its message", () => {
  for (const f of [
    () => new GateAnswer({} as never),
    () => new GateAnswer({ fullJson: te.encode("{}"), compact: COMPACT } as never),
    () => new GateAnswer({ fullJson: new Uint8Array() }),
    () => new GateAnswer({ compact: new Uint8Array([0xd2, 0x01, 1]) }),
    () => GateAnswer.fromMessage(create(GateAnswerSchema, {})),
  ]) {
    assert.throws(f, InvalidGateRequestError);
  }
  for (const a of [new GateAnswer({ compact: COMPACT }), new GateAnswer({ fullJson: te.encode('{"x":1}') })]) {
    const back = GateAnswer.fromMessage(create(GateAnswerSchema, a.toMessageInit()));
    assert.deepEqual([back.fullJson, back.compact], [a.fullJson, a.compact]);
  }
});

// ── (e) a person's decision (person-decision.v1): CommitRequest.person_decisions ────────────────────

const PERSON = signPersonDecision(new Uint8Array(32).fill(5), {
  tenant: "acme",
  namespace: "default",
  decisionId: DID,
  caseDigest: new Uint8Array(32).fill(0xa1),
  action: "approve",
  issuer: "aid:pubkey:ed25519:issuer",
  participant: "reviewer",
  reason: "checked by phone",
  issuedAtMs: 1_000,
  expiresAtMs: 2_000,
});

test("submitCommit carries one person decision with prepareId, as CommitRequest.person_decisions", async () => {
  const w = wire();
  await commit(client(w), { prepareId: PREP, decisionId: DID, personDecisions: [PERSON] });
  const msg = create(CommitRequestSchema, w.of("SubmitCommit")[0]!.input as never);
  assert.equal(msg.personDecisions.length, 1);
  const d = msg.personDecisions[0]!;
  assert.equal(d.participant, "reviewer");
  assert.equal(d.reason, "checked by phone");
  assert.equal(d.proof?.proof.case, "pop");
  const pop = d.proof!.proof.value as { voterAid: string; issuedAtMs: bigint; expiresAtMs: bigint; signature: Uint8Array };
  assert.equal(pop.voterAid, PERSON.voterAid);
  assert.equal(pop.issuedAtMs, 1_000n);
  assert.equal(pop.expiresAtMs, 2_000n);
  assert.deepEqual(pop.signature, PERSON.signature);
});

test("a generated PersonDecision message is carried as given", async () => {
  const w = wire();
  const m = create(PersonDecisionSchema, {
    participant: "reviewer",
    reason: "",
    proof: { proof: { case: "pop", value: { voterAid: PERSON.voterAid, issuedAtMs: 1n, expiresAtMs: 2n, signature: PERSON.signature } } },
  });
  await commit(client(w), { prepareId: PREP, decisionId: DID, personDecisions: [m] });
  const msg = create(CommitRequestSchema, w.of("SubmitCommit")[0]!.input as never);
  assert.equal(msg.personDecisions[0]!.participant, "reviewer");
  assert.equal(msg.personDecisions[0]!.proof?.proof.case, "pop");
});

test("no or empty person decisions send today's bytes", async () => {
  for (const personDecisions of [undefined, null, []]) {
    const w = wire();
    await commit(client(w), { personDecisions });
    assert.equal("personDecisions" in w.of("SubmitCommit")[0]!.input, false);
  }
});

test("a person decision is refused before any RPC without prepareId, or more than one", async () => {
  for (const [opts, rule] of [
    [{ personDecisions: [PERSON] }, "person_decision_without_prepare"],
    [{ prepareId: PREP, decisionId: DID, personDecisions: [PERSON, PERSON] }, "person_decisions_too_many"],
  ] as const) {
    const w = wire();
    await assert.rejects(commit(client(w), opts), (e: unknown) => {
      assert.ok(e instanceof InvalidGateRequestError);
      assert.ok(e.message.includes(`${rule}:`), e.message);
      return true;
    });
    assert.equal(w.calls.length, 0);
  }
  const w = wire();
  const badSig = { ...PERSON, signature: new Uint8Array(63) };
  await assert.rejects(commit(client(w), { prepareId: PREP, decisionId: DID, personDecisions: [badSig] }), RangeError);
  await assert.rejects(
    commit(client(w), { prepareId: PREP, decisionId: DID, personDecisions: [{ participant: "x" } as never] }),
    TypeError,
  );
  assert.equal(w.calls.length, 0);
});
