// Stage B session, decision and flow ids (`src/ids.ts`), checked against the shared vectors
// `conformance/sdk_id_vectors.json` every SDK language loads. Mirrors `python/tests/test_ids.py`.

import { test } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";

import * as sdk from "../src/index.js";
import {
  InvalidDecisionIdError,
  InvalidFlowIdError,
  InvalidSessionIdError,
  decisionIdForSession,
  formatDecisionId,
  isReservedFlowId,
  isValidSessionId,
  newSessionId,
  parseDecisionId,
  sessionIdUnixMs,
  uuid7From,
  validateFlowId,
  validateSessionId,
} from "../src/ids.js";

interface Why {
  id: string;
  why: string;
}
const V = JSON.parse(
  readFileSync(new URL("../../conformance/sdk_id_vectors.json", import.meta.url), "utf8"),
) as {
  uuid7_construction: { cases: { unix_ms: number; rand_hex: string; uuid: string }[]; refused_unix_ms: number[] };
  session_ids: { valid: string[]; invalid: Why[] };
  flow_ids: { caller_valid: string[]; caller_invalid: Why[] };
  decision_ids: {
    valid: {
      id: string;
      form: 1 | 2;
      tenant: string;
      session_id: string;
      flow_id?: string;
      env?: string;
      version?: number;
    }[];
    invalid: Why[];
  };
};

test("uuid7 construction is byte-exact", () => {
  for (const c of V.uuid7_construction.cases) {
    assert.equal(uuid7From(c.unix_ms, Buffer.from(c.rand_hex, "hex")), c.uuid, c.uuid);
  }
});

test("uuid7 refuses a clock outside 48 bits", () => {
  for (const ms of V.uuid7_construction.refused_unix_ms) {
    assert.throws(() => uuid7From(ms, new Uint8Array(10)), RangeError);
  }
});

test("a minted id is a v7 of now", () => {
  const before = Date.now();
  const sid = newSessionId();
  const after = Date.now();
  assert.equal(validateSessionId(sid), sid);
  const ms = sessionIdUnixMs(sid);
  assert.ok(before <= ms && ms <= after);
});

test("minted ids differ", () => {
  const ids = new Set(Array.from({ length: 1000 }, () => newSessionId()));
  assert.equal(ids.size, 1000);
});

test("valid session ids", () => {
  for (const sid of V.session_ids.valid) {
    assert.equal(validateSessionId(sid), sid);
    assert.ok(isValidSessionId(sid));
  }
});

test("invalid session ids are refused without echoing the id", () => {
  for (const { id, why } of V.session_ids.invalid) {
    assert.equal(isValidSessionId(id), false, why);
    assert.throws(
      () => validateSessionId(id),
      (e: unknown) => e instanceof InvalidSessionIdError && (id === "" || !e.message.includes(id)),
      why,
    );
  }
});

test("a crypto.randomUUID() (v4) is refused", () => {
  assert.throws(() => validateSessionId(randomUUID()), InvalidSessionIdError);
});

test("a non-string session id is refused, not a TypeError", () => {
  for (const bad of [undefined, null, 7, {}]) {
    assert.equal(isValidSessionId(bad), false);
    assert.throws(() => validateSessionId(bad as unknown as string), InvalidSessionIdError);
  }
});

test("caller flow ids", () => {
  for (const fid of V.flow_ids.caller_valid) {
    assert.equal(validateFlowId(fid), fid);
    assert.equal(isReservedFlowId(fid), false);
  }
  for (const { id, why } of V.flow_ids.caller_invalid) {
    assert.throws(() => validateFlowId(id), InvalidFlowIdError, why);
    assert.equal(isReservedFlowId(id), why === "reserved", why);
  }
});

test("valid decision ids parse to their form and round-trip", () => {
  for (const c of V.decision_ids.valid) {
    const got = parseDecisionId(c.id);
    assert.equal(got.tenant, c.tenant, c.id);
    assert.equal(got.sessionId, c.session_id, c.id);
    if (c.form === 2) {
      assert.deepEqual(got, {
        form: 2,
        tenant: c.tenant,
        flowId: c.flow_id,
        env: c.env,
        version: c.version,
        sessionId: c.session_id,
      });
    } else {
      assert.equal("form" in got, false, c.id);
    }
    assert.equal(formatDecisionId(got), c.id);
  }
});

test("invalid decision ids are refused", () => {
  for (const { id, why } of V.decision_ids.invalid) {
    assert.throws(() => parseDecisionId(id), InvalidDecisionIdError, why);
  }
});

test("the v1 builder keeps the legacy session rule", () => {
  const v4 = "8f14e45f-ceea-467a-9575-6c2b2a1f8d3e";
  assert.equal(decisionIdForSession("acme", v4), `dec:acme:${v4}`);
  assert.equal(decisionIdForSession("acme", "A".repeat(22)), `dec:acme:${"A".repeat(22)}`);
  assert.throws(() => decisionIdForSession("acme", "short"), InvalidDecisionIdError);
  assert.throws(() => decisionIdForSession("ac.me", v4), InvalidDecisionIdError);
});

test("the helpers are exported from the package root", () => {
  for (const name of [
    "newSessionId",
    "validateSessionId",
    "isValidSessionId",
    "sessionIdUnixMs",
    "validateFlowId",
    "isReservedFlowId",
    "parseDecisionId",
    "formatDecisionId",
    "decisionIdForSession",
    "InvalidSessionIdError",
    "InvalidDecisionIdError",
    "InvalidFlowIdError",
    "DEFAULT_FLOW_ID",
    "CONTROL_FLOW_ID",
    "locatorOf",
    "stepPosition",
    "MalformedLocatorError",
  ]) {
    assert.ok(name in sdk, name);
  }
});

test("the commitment binding reads the session of either decision-id form", async () => {
  // `verifyCommitment` binds every sealed voter record to the decision id's session: from SB-F3 the
  // runtime mints v2 ids, whose session is the last part, not everything after the tenant.
  const { decisionOf } = await import("../src/_decision.js");
  const v4 = randomUUID();
  const v7 = sdk.newSessionId();
  const cases: [string, readonly [string, string] | undefined][] = [
    [`dec:acme:${v4}`, ["acme", v4]],
    ["dec:acme:any-legacy-session", ["acme", "any-legacy-session"]],
    [`dec:acme:payments:l:${v7}`, ["acme", v7]],
    [`dec:acme:payments:s3:${v7}`, ["acme", v7]],
    [`dec:acme:payments:s0:${v7}`, undefined], // a malformed v2 is not read as v1
    [`dec:acme:payments:s${"1".repeat(5000)}:${v7}`, undefined],
    ["nope", undefined],
  ];
  for (const [did, want] of cases) assert.deepEqual(decisionOf(did), want, did.slice(0, 60));
  assert.equal("decisionOf" in sdk, false, "decisionOf stays internal");
});
