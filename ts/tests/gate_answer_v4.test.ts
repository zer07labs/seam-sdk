// The shared examples of decision-api's answer v4 (`conformance/answer-v4/vectors.json`). Mirrors
// `python/tests/test_gate_answer_v4.py`.
//
// Read here: `answers` (both forms) and `compact_only`. `questions`, `against_question` and `admission` are what
// decision-api and the runtime check before a seal; the SDK never holds that question.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  GateAnswerRefusedError,
  readCompactGateAnswerV4,
  readGateAnswerV4,
  type GateAnswerContext,
  type GateAnswerKey,
  type GateAnswerV4,
} from "../src/index.js";

type Row = Record<string, any>;
const VEC = JSON.parse(readFileSync(new URL("../../conformance/answer-v4/vectors.json", import.meta.url), "utf8"));
const bytes = (h: string) => new Uint8Array(Buffer.from(h, "hex"));
const KEYS: GateAnswerKey[] = VEC.keys.map((k: Row) => ({
  keyId: k.key_id,
  publicKey: bytes(k.public_key),
  notBeforeMs: k.not_before_ms,
  notAfterMs: k.not_after_ms,
}));
const context = (c: Row): GateAnswerContext => ({
  tenant: c.tenant,
  env: c.env,
  flowId: c.flow_id,
  domain: c.domain,
  attemptId: c.attempt_id,
});

function check(row: Row, read: () => GateAnswerV4): void {
  if (!row.accept) {
    assert.throws(read, (e) => e instanceof GateAnswerRefusedError && (assert.equal(e.rule, row.rule), true));
    return;
  }
  const got = read();
  assert.deepEqual({ reference: got.reference, binds: got.binds, option: got.option }, row.result);
  assert.deepEqual(got.full, row.full);
  assert.deepEqual(got.answer, JSON.parse(row.full.answer_jcs));
}

for (const row of VEC.answers as Row[]) {
  test(`answers: ${row.name}`, () => {
    check(row, () => readGateAnswerV4(row.full, KEYS));
    if (row.compact !== null) {
      check(row, () => readCompactGateAnswerV4(bytes(row.compact), context(row.context), KEYS));
    }
  });
}

for (const row of VEC.compact_only as Row[]) {
  test(`compact_only: ${row.name}`, () => {
    assert.equal(row.accept, false);
    check(row, () => readCompactGateAnswerV4(bytes(row.compact), context(row.context), KEYS));
  });
}

test("an input that changes while it is read: what binds is what the signature covers", () => {
  const row = (name: string) => (VEC.answers as Row[]).find((r) => r.name === name)!.full;
  const [paused, acts] = [row("no_score_refused_paused"), row("model_inside_limits")];
  for (let turn = 0; turn < 6; turn++) {
    let reads = 0;
    const full = {
      ...paused,
      get answer_jcs() {
        return (reads++ < turn ? paused : acts).answer_jcs;
      },
    };
    let got: GateAnswerV4;
    try {
      got = readGateAnswerV4(full, KEYS);
    } catch (e) {
      assert.ok(e instanceof GateAnswerRefusedError);
      continue;
    }
    assert.equal(got.binds, null);
    assert.deepEqual(got.full, paused);
  }
});
