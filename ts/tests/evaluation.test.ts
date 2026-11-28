// `EvaluationRequest.confidence` is EXPLICIT PRESENCE on the wire (proto `optional double`;
// protobuf-es v2 maps it to `confidence?: number`). Omitting the key is absence — the runtime
// never fabricates a value into the caller's intent. `0` must survive as `0`, never collapse into
// absence. This pins the contract at two levels: the raw proto round-trip (toBinary/fromBinary),
// and the `submitEvaluation` wrapper itself (server-free, via a recording fake Transport, mirroring
// unit_plumbing.test.ts). Also covers `submitObjection`'s severity default, `submitCommit`'s new
// `supersedes` override hint (#141, same explicit-presence shape), and `authorize`'s new
// `subjects` plumbing (A-3/A-4 — signature-neutral, additive to `subject`).

import { test } from "node:test";
import assert from "node:assert/strict";
import { create, toBinary, fromBinary } from "@bufbuild/protobuf";
import type { DescMessage, DescMethodUnary, MessageInitShape } from "@bufbuild/protobuf";
import type { Transport, UnaryResponse } from "@connectrpc/connect";

import { ed25519 } from "@noble/curves/ed25519";

import { Agent, SeamClient } from "../src/client.js";
import { callSigV4Payload } from "../src/crypto.js";
import { AuthorizeVerdict, EvaluationRequestSchema } from "../gen/seam/api/v1/seam_pb.js";

const SEED = new Uint8Array(32).fill(7);

interface Recorded {
  method: string;
  input: Record<string, unknown>;
}

/** Server-free Transport that records the wire method + init object. `Authorize` answers ALLOW
 * (so `authorize()` doesn't throw `UnknownVerdictError` on the fake's zero-valued default);
 * `Admit` answers a non-empty ticket (so the admission round-trip has something to cache).
 * Everything else answers `{}`. */
function fakeTransport(calls: Recorded[]): Transport {
  return {
    async unary<I extends DescMessage, O extends DescMessage>(
      method: DescMethodUnary<I, O>,
      _signal: AbortSignal | undefined,
      _timeoutMs: number | undefined,
      _header: HeadersInit | undefined,
      input: MessageInitShape<I>,
    ): Promise<UnaryResponse<I, O>> {
      calls.push({ method: method.name, input: input as Record<string, unknown> });
      let out: Record<string, unknown> = {};
      if (method.name === "Authorize") out = { verdict: AuthorizeVerdict.ALLOW };
      if (method.name === "Admit") out = { ticket: new Uint8Array([1]), expiresAtMs: 9_999_999_999_999n };
      return {
        stream: false,
        service: method.parent,
        method,
        header: new Headers(),
        trailer: new Headers(),
        message: create(method.output, out as MessageInitShape<O>),
      };
    },
    stream() {
      throw new Error("not used in this suite");
    },
  };
}

// ── Raw proto presence: toBinary/fromBinary round-trip ────────────────────────────────────────

test("EvaluationRequest.confidence: absent stays undefined through a binary round-trip", () => {
  const msg = create(EvaluationRequestSchema, {
    sessionId: "s",
    evaluator: "e",
    proposalId: "p",
    recommendation: "APPROVE",
  });
  const roundTripped = fromBinary(EvaluationRequestSchema, toBinary(EvaluationRequestSchema, msg));
  assert.equal(roundTripped.confidence, undefined);
});

test("EvaluationRequest.confidence: 0 survives a binary round-trip as 0, not absence", () => {
  const msg = create(EvaluationRequestSchema, {
    sessionId: "s",
    evaluator: "e",
    proposalId: "p",
    recommendation: "APPROVE",
    confidence: 0,
  });
  const roundTripped = fromBinary(EvaluationRequestSchema, toBinary(EvaluationRequestSchema, msg));
  assert.equal(roundTripped.confidence, 0);
  assert.notEqual(roundTripped.confidence, undefined);
});

// ── The wrapper itself: submitEvaluation must not `?? 0` the caller's intent ──────────────────

test("submitEvaluation omits confidence when the caller gives none", async () => {
  const calls: Recorded[] = [];
  const client = new SeamClient(fakeTransport(calls));
  await client.submitEvaluation("s", "evaluator-a", "p-1", "APPROVE");
  assert.equal(calls[0]!.method, "SubmitEvaluation");
  assert.ok(!("confidence" in calls[0]!.input), "confidence key must be absent, not undefined-valued");
});

test("submitEvaluation sends confidence 0 when the caller explicitly passes 0", async () => {
  const calls: Recorded[] = [];
  const client = new SeamClient(fakeTransport(calls));
  await client.submitEvaluation("s", "evaluator-a", "p-1", "APPROVE", { confidence: 0 });
  assert.equal(calls[0]!.input.confidence, 0);
});

test("submitEvaluation omits rationaleRef when absent, and sends it when given", async () => {
  const calls: Recorded[] = [];
  const client = new SeamClient(fakeTransport(calls));
  await client.submitEvaluation("s", "evaluator-a", "p-1", "APPROVE");
  assert.ok(!("rationaleRef" in calls[0]!.input));

  calls.length = 0;
  await client.submitEvaluation("s", "evaluator-a", "p-1", "APPROVE", {
    rationaleRef: "sha256:" + "a".repeat(64),
  });
  assert.equal(calls[0]!.input.rationaleRef, "sha256:" + "a".repeat(64));
});

test("submitObjection defaults severity to empty (server applies MACP's `medium` default)", async () => {
  const calls: Recorded[] = [];
  const client = new SeamClient(fakeTransport(calls));
  await client.submitObjection("s", "objector-a", "p-1", "too risky");
  assert.equal(calls[0]!.method, "SubmitObjection");
  assert.equal(calls[0]!.input.severity, "");
  assert.equal(calls[0]!.input.reason, "too risky");

  calls.length = 0;
  await client.submitObjection("s", "objector-a", "p-1", "too risky", { severity: "high" });
  assert.equal(calls[0]!.input.severity, "high");
});

test("submitCommit omits supersedes when absent, and sends it when given (#141)", async () => {
  const calls: Recorded[] = [];
  const client = new SeamClient(fakeTransport(calls));
  await client.submitCommit("s", "c-1", "approve");
  assert.equal(calls[0]!.method, "SubmitCommit");
  assert.ok(!("supersedes" in calls[0]!.input), "supersedes key must be absent, not undefined-valued");

  calls.length = 0;
  await client.submitCommit("s", "c-2", "approve", undefined, { supersedes: "c-1" });
  assert.equal(calls[0]!.input.supersedes, "c-1");
});

// ── `subjects` plumbing on `authorize` (A-3/A-4) ────────────────────────────────────────────────

test("authorize sends subjects, never the reserved singular subject, and signs them (call_sig v4)", async () => {
  const agent = new Agent(SEED);

  const calls1: Recorded[] = [];
  await new SeamClient(fakeTransport(calls1)).authorize(agent, "tool", { k: 1 }, {
    subjects: ["a", "b"],
  });
  const withSubjects = calls1.find((c) => c.method === "Authorize")!;
  assert.deepEqual(withSubjects.input.subjects, ["a", "b"]);
  // `AuthorizeRequest.subject` (field 8) is reserved since runtime 0.120.0 (deep-cleanup 3.3 S3-O4).
  assert.ok(!("subject" in withSubjects.input), "the reserved subject key must not be sent");

  const calls2: Recorded[] = [];
  await new SeamClient(fakeTransport(calls2)).authorize(agent, "tool", { k: 1 });
  const withoutSubjects = calls2.find((c) => c.method === "Authorize")!;
  assert.deepEqual(withoutSubjects.input.subjects, []);

  // call_sig (v3 #197, kept by v4 #2076) signs `subjects`, so it must change the signature (A-3 pinned
  // the opposite under v2). The signature must also verify over the v4 payload rebuilt from the WIRE
  // request, the way the runtime checks it.
  assert.notDeepEqual(withoutSubjects.input.callSig, withSubjects.input.callSig);
  const w = withSubjects.input as Record<string, any>;
  assert.equal(w.decision, undefined, "no decision passed, none sent");
  const payload = callSigV4Payload({
    ticket: w.ticket,
    toolInputDigest: w.toolInputDigest,
    toolName: w.toolName,
    agentId: w.agentId,
    subjects: w.subjects,
    clientRequestId: w.clientRequestId,
    sessionId: w.sessionId,
    features: w.features,
    decision: w.decision,
  });
  assert.ok(ed25519.verify(w.callSig, payload, ed25519.getPublicKey(SEED)));
});

test("authorize sends a decision as a present field, snapshotted, and signs it (call_sig v4)", async () => {
  const agent = new Agent(SEED);
  const data = Uint8Array.from([0, 1, 2]);
  const calls: Recorded[] = [];
  await new SeamClient(fakeTransport(calls)).authorize(agent, "tool", { k: 1 }, {
    decision: { outcome: "approved", data },
  });
  data[0] = 9; // a caller mutating its buffer afterwards cannot reach what was signed or sent
  const w = calls.find((c) => c.method === "Authorize")!.input as Record<string, any>;
  assert.equal(w.decision.outcome, "approved");
  assert.deepEqual(Array.from(w.decision.data), [0, 1, 2]);
  const payload = callSigV4Payload({
    ticket: w.ticket,
    toolInputDigest: w.toolInputDigest,
    toolName: w.toolName,
    agentId: w.agentId,
    subjects: w.subjects,
    clientRequestId: w.clientRequestId,
    sessionId: w.sessionId,
    features: w.features,
    decision: { outcome: w.decision.outcome, data: w.decision.data },
  });
  assert.ok(ed25519.verify(w.callSig, payload, ed25519.getPublicKey(SEED)));
});

test("authorize refuses an invalid decision before any round trip", async () => {
  const agent = new Agent(SEED);
  const bad: unknown[] = [
    { outcome: "", data: new Uint8Array(0) }, // empty is NOT "no decision"
    { outcome: "Approved", data: new Uint8Array(0) },
    { outcome: "a".repeat(65), data: new Uint8Array(0) },
    { outcome: "user@example.com", data: new Uint8Array(0) },
    { outcome: "ok", data: new Uint8Array(65537) },
    { outcome: "ok", data: [1, 2] },
  ];
  for (const decision of bad) {
    const calls: Recorded[] = [];
    await assert.rejects(
      new SeamClient(fakeTransport(calls)).authorize(agent, "tool", { k: 1 }, { decision: decision as any }),
    );
    assert.equal(calls.length, 0, `no RPC for ${JSON.stringify(decision).slice(0, 60)}`);
  }
  const calls: Recorded[] = [];
  await new SeamClient(fakeTransport(calls)).authorize(agent, "tool", { k: 1 }, {
    decision: { outcome: "a".repeat(64), data: new Uint8Array(65536) },
  });
  assert.ok(calls.some((c) => c.method === "Authorize"), "the limits themselves are accepted");
});
