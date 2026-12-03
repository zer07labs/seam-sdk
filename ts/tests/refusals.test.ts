// Stage B (runtime 0.162.0) refusal classification: the Gate codes, STEP_GAP and the refused admission
// challenge. Mirrors python/tests/test_refusals.py: every decision keys on `ErrorInfo.reason` in the Seam
// domain, never on the gRPC status alone.
import { test } from "node:test";
import assert from "node:assert/strict";
import { Code, ConnectError } from "@connectrpc/connect";

import * as sdk from "../src/index.js";
import {
  AbortedError,
  FailedPreconditionError,
  GATE_REFUSAL_REASONS,
  InternalError,
  REFUSED_CHALLENGE_TEXTS,
  SeamRpcError,
  UnauthenticatedError,
  UnavailableError,
  gateRefusal,
  gateRetry,
  isGateOutage,
  isRefusedChallenge,
  isRetryable,
  refusedChallengeHint,
  stepGap,
  toSeamError,
} from "../src/errors.js";

const DOMAIN = "seam.zer07labs.com";
const KEY = "grpc-status-details-bin";
const te = new TextEncoder();

function varint(n: number): number[] {
  let v = BigInt(n);
  const out: number[] = [];
  for (;;) {
    const b = Number(v & 0x7fn);
    v >>= 7n;
    if (v) out.push(b | 0x80);
    else {
      out.push(b);
      return out;
    }
  }
}
const cat = (...parts: (Uint8Array | number[])[]) =>
  new Uint8Array(parts.flatMap((p) => Array.from(p)));
const ld = (num: number, payload: Uint8Array) =>
  cat(varint((num << 3) | 2), varint(payload.length), payload);
const vi = (num: number, value: number) => cat(varint(num << 3), varint(value));
const anyOf = (typeName: string, value: Uint8Array) =>
  cat(ld(1, te.encode(`type.googleapis.com/${typeName}`)), ld(2, value));

function errorInfo(reason: string, metadata: Record<string, string> = {}, domain = DOMAIN): Uint8Array {
  let body = cat(ld(1, te.encode(reason)), ld(2, te.encode(domain)));
  for (const [k, v] of Object.entries(metadata)) {
    body = cat(body, ld(3, cat(ld(1, te.encode(k)), ld(2, te.encode(v)))));
  }
  return anyOf("google.rpc.ErrorInfo", body);
}

/** A refusal as the runtime sends it: the status trailer carrying `details`. */
function refusal(code: Code, message: string, ...details: Uint8Array[]): unknown {
  const blob = cat(vi(1, code), ld(2, te.encode(message)), ...details.map((d) => ld(3, d)));
  const md = new Headers({ [KEY]: Buffer.from(blob).toString("base64") });
  return toSeamError(new ConnectError(message, code, md));
}
const gate = (code: Code, reason: string, domain = DOMAIN) =>
  refusal(code, "gate refused", errorInfo(reason, {}, domain));

// The runtime's frozen table (seam-traits GateRefusalCode::ALL; seamd grpc.rs to_status): UNAVAILABLE →
// UNAVAILABLE, ANSWER_LOST → ABORTED, INVALID_CASE and LIFECYCLE_NOT_BUILT → INVALID_ARGUMENT, every other
// code → FAILED_PRECONDITION. [reason, status, retry, retry class]
const GATE_TABLE: [string, Code, sdk.GateRetry | undefined, sdk.GateRetryClass][] = [
  ["GATE_DISAGREES", Code.FailedPrecondition, undefined, "comply"],
  ["GATE_ESCALATE", Code.FailedPrecondition, undefined, "escalate"],
  ["GATE_UNAVAILABLE", Code.Unavailable, undefined, "retry_later"],
  ["GATE_INVALID_RESPONSE", Code.FailedPrecondition, undefined, "retry_later"],
  ["GATE_REJECTED", Code.FailedPrecondition, undefined, "fix_input"],
  ["GATE_STALE_ANSWER", Code.FailedPrecondition, undefined, "fallback"],
  ["PAUSED", Code.FailedPrecondition, undefined, "wait"],
  ["INVALID_CASE", Code.InvalidArgument, undefined, "fix_input"],
  ["GATE_ANSWER_EXPIRED", Code.FailedPrecondition, "RESEAL", "reask"],
  ["GATE_ANSWER_LOST", Code.Aborted, "NEW_ATTEMPT", "reask"],
  ["GATE_LIFECYCLE_NOT_BUILT", Code.InvalidArgument, undefined, "upgrade"],
];

test("the published Gate reasons are the runtime's eleven, in its declaration order", () => {
  assert.deepEqual(
    [...GATE_REFUSAL_REASONS],
    GATE_TABLE.map(([r]) => r),
  );
  assert.ok(Object.isFrozen(GATE_REFUSAL_REASONS));
  assert.ok(Object.isFrozen(REFUSED_CHALLENGE_TEXTS));
});

test("each Gate code classifies by its reason under its own status and under any other", () => {
  for (const [reason, status, retry, cls] of GATE_TABLE) {
    for (const s of [status, Code.FailedPrecondition, Code.Aborted, Code.Unavailable, Code.Internal]) {
      const e = gate(s, reason);
      assert.equal(gateRefusal(e), reason, `${reason} under ${Code[s]}`);
      assert.equal(gateRetry(e), retry, `${reason} under ${Code[s]}`);
      assert.equal(sdk.gateRetryClass(e), cls, `${reason} under ${Code[s]}`);
      assert.equal(sdk.isLifecycleNotBuilt(e), reason === "GATE_LIFECYCLE_NOT_BUILT");
      assert.equal(isGateOutage(e), reason === "GATE_UNAVAILABLE", `${reason} under ${Code[s]}`);
    }
  }
});

test("GATE_ANSWER_LOST arrives as the new AbortedError, not InternalError", () => {
  const e = gate(Code.Aborted, "GATE_ANSWER_LOST");
  assert.ok(e instanceof AbortedError);
  assert.ok(e instanceof SeamRpcError);
  assert.ok(!(e instanceof InternalError));
  assert.equal(isRetryable(e), false, "the remedy is a re-issued commit, not a transport retry");
});

test("the act-by codes are never the outage class, and only UNAVAILABLE is", () => {
  const expired = gate(Code.FailedPrecondition, "GATE_ANSWER_EXPIRED");
  const lost = gate(Code.Aborted, "GATE_ANSWER_LOST");
  const outage = gate(Code.Unavailable, "GATE_UNAVAILABLE");
  assert.ok(expired instanceof FailedPreconditionError);
  assert.ok(outage instanceof UnavailableError);
  assert.equal(isGateOutage(expired), false);
  assert.equal(isGateOutage(lost), false);
  assert.equal(isGateOutage(outage), true);
  assert.equal(isRetryable(expired), false);
});

test("an unknown GATE_ code is still a Gate refusal, with no retry and no outage", () => {
  const e = gate(Code.FailedPrecondition, "GATE_SOMETHING_NEW");
  assert.equal(gateRefusal(e), "GATE_SOMETHING_NEW");
  assert.equal(gateRetry(e), undefined);
  assert.equal(isGateOutage(e), false);
});

test("the retry class vocabulary is the runtime's eight words", () => {
  assert.deepEqual(
    [...sdk.GATE_RETRY_CLASSES],
    ["comply", "escalate", "retry_later", "fix_input", "reask", "fallback", "wait", "upgrade"],
  );
  assert.ok(Object.isFrozen(sdk.GATE_RETRY_CLASSES));
});

const gateMeta = (code: Code, reason: string, metadata: Record<string, string>) =>
  refusal(code, "gate refused", errorInfo(reason, metadata));

test("a known code's class comes from the table, never the wire", () => {
  const e = gateMeta(Code.FailedPrecondition, "GATE_DISAGREES", { retry_class: "upgrade" });
  assert.equal(sdk.gateRetryClass(e), "comply");
});

test("an unknown GATE_ code takes the wire class only when it is a known word", () => {
  assert.equal(sdk.gateRetryClass(gateMeta(Code.FailedPrecondition, "GATE_NEW", { retry_class: "wait" })), "wait");
  assert.equal(sdk.gateRetryClass(gateMeta(Code.FailedPrecondition, "GATE_NEW", { retry_class: "nope" })), undefined);
  assert.equal(sdk.gateRetryClass(gateMeta(Code.FailedPrecondition, "GATE_NEW", {})), undefined);
});

test("PAUSED and INVALID_CASE are recognised by exact match only", () => {
  for (const reason of ["PAUSED_X", "paused", "INVALID_CASES", "XINVALID_CASE", "SESSION_UNAVAILABLE"]) {
    const e = gateMeta(Code.FailedPrecondition, reason, { retry_class: "wait" });
    assert.equal(gateRefusal(e), undefined, reason);
    assert.equal(sdk.gateRetryClass(e), undefined, reason);
  }
});

test("the field a lifecycle refusal names, and none for the verb or a non-Gate error", () => {
  const field = gateMeta(Code.InvalidArgument, "GATE_LIFECYCLE_NOT_BUILT", { retry_class: "upgrade", field: "gate_case" });
  assert.equal(sdk.gateRefusalField(field), "gate_case");
  const verb = gateMeta(Code.InvalidArgument, "GATE_LIFECYCLE_NOT_BUILT", { retry_class: "upgrade" });
  assert.equal(sdk.gateRefusalField(verb), undefined);
  assert.equal(sdk.isLifecycleNotBuilt(verb), true);
  assert.equal(sdk.gateRefusalField(gateMeta(Code.InvalidArgument, "GATE_X", { field: "" })), undefined);
  assert.equal(sdk.gateRefusalField(gateMeta(Code.InvalidArgument, "OTHER", { field: "gate_case" })), undefined);
  const foreign = refusal(Code.InvalidArgument, "x", errorInfo("GATE_LIFECYCLE_NOT_BUILT", { field: "unit" }, "example.com"));
  assert.equal(sdk.isLifecycleNotBuilt(foreign), false);
  assert.equal(sdk.gateRefusalField(foreign), undefined);
  for (const v of [undefined, null, new Error("GATE_LIFECYCLE_NOT_BUILT"), {}]) {
    assert.equal(sdk.gateRetryClass(v), undefined);
    assert.equal(sdk.gateRefusalField(v), undefined);
    assert.equal(sdk.isLifecycleNotBuilt(v), false);
  }
});

test("an ABORTED with no reason, a foreign domain, or a non-RPC value is no Gate refusal", () => {
  const bare = toSeamError(new ConnectError("aborted", Code.Aborted));
  assert.ok(bare instanceof AbortedError);
  assert.equal(gateRefusal(bare), undefined);
  assert.equal(gateRetry(bare), undefined);
  const foreign = gate(Code.Aborted, "GATE_ANSWER_LOST", "example.com");
  assert.equal(gateRefusal(foreign), undefined);
  assert.equal(gateRetry(foreign), undefined);
  for (const v of [undefined, null, "GATE_ANSWER_LOST", new Error("GATE_ANSWER_LOST"), {}]) {
    assert.equal(gateRefusal(v), undefined);
    assert.equal(isGateOutage(v), false);
    assert.equal(stepGap(v), undefined);
    assert.equal(isRefusedChallenge(v), false);
    assert.equal(refusedChallengeHint(v), undefined);
  }
});

test("STEP_GAP yields last_step_held only for a canonical decimal u32", () => {
  const gap = (md: Record<string, string>, reason = "STEP_GAP") =>
    refusal(Code.FailedPrecondition, "step gap", errorInfo(reason, md));
  const table: [Record<string, string>, number | undefined][] = [
    [{ last_step_held: "0" }, 0],
    [{ last_step_held: "7" }, 7],
    [{ last_step_held: "4294967295" }, 4294967295],
    [{ last_step_held: "4294967296" }, undefined],
    [{ last_step_held: "99999999999" }, undefined],
    [{ last_step_held: "07" }, undefined],
    [{ last_step_held: "-1" }, undefined],
    [{ last_step_held: "+1" }, undefined],
    [{ last_step_held: " 7" }, undefined],
    [{ last_step_held: "7 " }, undefined],
    [{ last_step_held: "1e3" }, undefined],
    [{ last_step_held: "0x10" }, undefined],
    [{ last_step_held: "" }, undefined],
    [{ last_step_held: "٣" }, undefined],
    [{}, undefined],
    [{ other: "7" }, undefined],
  ];
  for (const [md, want] of table) assert.equal(stepGap(gap(md)), want, JSON.stringify(md));
  assert.equal(stepGap(gap({ last_step_held: "7" }, "NOT_STEP_GAP")), undefined);
});

test("a refused challenge is the Unauthenticated class; the runtime text is a hint only", () => {
  for (const text of REFUSED_CHALLENGE_TEXTS) {
    const e = toSeamError(new ConnectError(text, Code.Unauthenticated));
    assert.ok(e instanceof UnauthenticatedError);
    assert.equal(isRefusedChallenge(e), true);
    assert.equal(refusedChallengeHint(e), text);
  }
  const statusOnly = toSeamError(new ConnectError("ticket refused", Code.Unauthenticated));
  assert.equal(isRefusedChallenge(statusOnly), true);
  assert.equal(refusedChallengeHint(statusOnly), undefined);
  const wrongStatus = toSeamError(new ConnectError(REFUSED_CHALLENGE_TEXTS[0]!, Code.PermissionDenied));
  assert.equal(isRefusedChallenge(wrongStatus), false);
  assert.equal(refusedChallengeHint(wrongStatus), undefined);
});

test("the Stage B classifiers are public from the package entry point", () => {
  for (const name of [
    "AbortedError",
    "GATE_ANSWER_EXPIRED_REASON",
    "GATE_ANSWER_LOST_REASON",
    "GATE_REFUSAL_REASONS",
    "GATE_UNAVAILABLE_REASON",
    "GATE_STALE_ANSWER_REASON",
    "GATE_PAUSED_REASON",
    "GATE_INVALID_CASE_REASON",
    "GATE_LIFECYCLE_NOT_BUILT_REASON",
    "GATE_RETRY_CLASSES",
    "gateRetryClass",
    "gateRefusalField",
    "isLifecycleNotBuilt",
    "DECISION_ID_V2_MAX",
    "DECISION_ID_V2_PARTS_MAX",
    "DECISION_ID_TOO_LONG",
    "GateCase",
    "GateUnit",
    "GateAnswer",
    "InvalidGateRequestError",
    "REFUSED_CHALLENGE_TEXTS",
    "STEP_GAP_REASON",
    "gateRefusal",
    "gateRetry",
    "isGateOutage",
    "isRefusedChallenge",
    "refusedChallengeHint",
    "stepGap",
  ]) {
    assert.ok(name in sdk, name);
  }
});
