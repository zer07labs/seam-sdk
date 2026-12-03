// The v2 decision-id length cap (seam-types `DECISION_ID_V2_MAX` / `DECISION_ID_V2_PARTS_MAX`, L0.5c Q3),
// against the hub's `conformance/v7/decision_ref_vectors.json` `decision_id_cap` group. Mirrors
// `python/tests/test_decision_id_cap_vectors.py`.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import * as sdk from "../src/index.js";
import {
  DECISION_ID_TOO_LONG,
  DECISION_ID_V2_MAX,
  DECISION_ID_V2_PARTS_MAX,
  InvalidDecisionIdError,
  parseDecisionId,
} from "../src/ids.js";

const CAP = JSON.parse(
  readFileSync(new URL("../../conformance/v7/decision_ref_vectors.json", import.meta.url), "utf8"),
).decision_id_cap as {
  parts_max: number;
  id_max: number;
  cases: { name: string; decision_id: string; parts_len: number; id_len: number; expect: string }[];
};
const UUID = "0193a5b2-7c4e-7d10-8f00-000000000001";

const refusal = (id: string): string => {
  try {
    parseDecisionId(id);
  } catch (e) {
    assert.ok(e instanceof InvalidDecisionIdError, String(e));
    return e.reason;
  }
  return "accept";
};

test("the cap constants are the vectors' and the runtime's", () => {
  assert.equal(DECISION_ID_V2_MAX, 128);
  assert.equal(DECISION_ID_V2_PARTS_MAX, 85);
  assert.equal(CAP.parts_max, DECISION_ID_V2_PARTS_MAX);
  assert.equal(CAP.id_max, DECISION_ID_V2_MAX);
  for (const name of ["DECISION_ID_V2_MAX", "DECISION_ID_V2_PARTS_MAX", "DECISION_ID_TOO_LONG"]) {
    assert.ok(name in sdk, name);
  }
});

test("hub decision_id_cap vectors", () => {
  assert.equal(CAP.cases.length, 4);
  for (const c of CAP.cases) {
    assert.equal(c.decision_id.length, c.id_len, c.name);
    const got = refusal(c.decision_id);
    if (c.expect === "accept") assert.equal(got, "accept", c.name);
    else {
      assert.equal(c.expect, DECISION_ID_TOO_LONG, c.name);
      assert.ok(got.startsWith(DECISION_ID_TOO_LONG), `${c.name}: ${got}`);
    }
  }
});

test("the boundary under every placement width: l, s1 and s4294967295", () => {
  for (const placement of ["l", "s1", "s4294967295"]) {
    const room = DECISION_ID_V2_PARTS_MAX - placement.length;
    const at = `dec:${"t".repeat(40)}:${"f".repeat(room - 40)}:${placement}:${UUID}`;
    const over = `dec:${"t".repeat(40)}:${"f".repeat(room - 39)}:${placement}:${UUID}`;
    assert.equal(at.length, DECISION_ID_V2_MAX, placement);
    assert.equal(refusal(at), "accept", placement);
    assert.ok(refusal(over).startsWith(DECISION_ID_TOO_LONG), placement);
  }
});

test("the cap is checked last, in the runtime's order", () => {
  // A bad session part on an over-cap id is refused for the session part, not the length.
  const bad = `dec:${"t".repeat(40)}:${"f".repeat(50)}:l:0193A5B2-7C4E-7D10-8F00-000000000001`;
  assert.ok(refusal(bad).startsWith("session part:"), refusal(bad));
});

test("a v1 id has no cap", () => {
  const v1 = `dec:${"t".repeat(100)}:${UUID}`;
  assert.equal(refusal(v1), "accept");
});
