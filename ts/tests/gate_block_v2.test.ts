// The Gate body v2 and the block in it: every row of `conformance/v7/gate_block_v2_vector.json` (`cases` and
// `refusals`), and which answer may be read out of a block, over `conformance/answer-v4/vectors.json`.
//
// Every refusal asserts its rule name. A missing vector file throws at load, failing the run (never a skip).

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  CommitmentRefusedError,
  GATE_BLOCK_MAX_LEN,
  GATE_DIGEST_DOMAIN_V2,
  GateBlockRefusedError,
  compactAnswerFacts,
  decodeGateBodyV2,
  gateDigestV2,
  sealableAnswer,
} from "../src/index.js";

type Row = Record<string, any>;
const load = (name: string) =>
  JSON.parse(readFileSync(new URL(`../../conformance/${name}`, import.meta.url), "utf8"));
const FRAMING = load("v7/gate_block_v2_vector.json");
const ANSWERS = load("answer-v4/vectors.json");

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const unhex = (s: string) => new Uint8Array(Buffer.from(s, "hex"));
const cat = (...parts: Uint8Array[]) => new Uint8Array(Buffer.concat(parts));
const compact = (name: string) => unhex((ANSWERS.answers as Row[]).find((r) => r.name === name)!.compact);
const facts = (name: string) => compactAnswerFacts(compact(name));

function assertRule(fn: () => unknown, rule: string, what: string) {
  assert.throws(
    fn,
    (e: unknown) =>
      e instanceof GateBlockRefusedError && e instanceof CommitmentRefusedError && e.rule === rule,
    `${what}: expected refusal ${rule}`,
  );
}

test("the framing file is the one this reader knows", () => {
  assert.equal(FRAMING.gate_digest_domain, GATE_DIGEST_DOMAIN_V2);
  assert.equal(FRAMING.max_block_payload_len, GATE_BLOCK_MAX_LEN);
  assert.ok(FRAMING.cases.length > 0 && FRAMING.refusals.length > 0);
});

test("only an answer v4 under its own tag is read", () => {
  const ok = compact("agent_chooses");
  const read = (tag: number, payload: Uint8Array) => sealableAnswer({ status: "answered", tag, payload });
  assert.deepEqual(read(0x04, ok), ok);
  for (const [tag, rule] of [
    [0x02, "gate_block_tag_retired"],
    [0x03, "gate_block_tag_retired"],
    [0x05, "gate_block_tag_unassigned"],
    [0x7f, "gate_block_tag_unassigned"],
    [0xff, "gate_block_tag_test"],
  ] as const)
    assertRule(() => read(tag, ok), rule, `tag ${tag}`);
  for (const bad of ["d202", "d2", "04d2", "00"]) assertRule(() => read(0x04, unhex(bad)), "gate_block_tag04_prefix", bad);
});

test("a compact form is read when its form alone is right", () => {
  for (const row of ANSWERS.compact_only as Row[]) {
    const p = unhex(row.compact);
    if (["compact_tag", "compact_form"].includes(row.rule)) assertRule(() => compactAnswerFacts(p), "answer_unreadable", row.name);
    else compactAnswerFacts(p);
  }
});

test("the facts of an answer", () => {
  assert.equal(facts("agent_chooses").instruction, "delegate");
  assert.equal(facts("model_inside_limits").instruction, "option");
  assert.equal(facts("model_inside_limits").explore_arm, null);
  assert.equal(facts("certificate_asks_a_person").instruction, "escalate");
  assert.equal(facts("no_score_refused_paused").instruction, "refuse");
  const draw = (name: string) => [facts(name).explore_arm, facts(name).revealed_draw];
  assert.deepEqual(draw("model_inside_limits_explores"), ["explore", true]);
  assert.deepEqual(draw("explore_skipped"), ["explore", false]);
  assert.deepEqual(draw("control_arm"), ["control", false]);
  // Refused as an answer, but its form is right: a record's own rules see what it says.
  assert.equal(facts("automate_by_exploration").by_exploration, true);
  assert.equal(facts("business_event").unit_source, "business_event_id");
  assert.equal(facts("business_event").unit_key_id, "56828f3a");
});

test("framing cases decode and digest", () => {
  for (const row of FRAMING.cases as Row[]) {
    const body = unhex(row.gate_body);
    const g = decodeGateBodyV2(body);
    const d = row.decoded;
    assert.equal(g.status, d.status, row.name);
    assert.equal(g.timeout_ms, BigInt(d.timeout_ms), row.name);
    assert.equal(g.on_outage, d.on_outage, row.name);
    assert.equal(g.requested_at_ms, BigInt(d.requested_at_ms), row.name);
    if (g.status === "answered") {
      assert.equal(g.tag, d.block_tag, row.name);
      assert.equal(g.payload.length, d.block_payload_len, row.name);
      // The framing vector's 0xFF fixture block is never sealable.
      assertRule(() => sealableAnswer(g), "gate_block_tag_test", row.name);
    } else {
      assertRule(() => sealableAnswer(g), "gate_block_not_answered", row.name);
      assert.equal(g.reason, d.reason, row.name);
      assert.equal(g.given_up_at_ms, BigInt(d.given_up_at_ms), row.name);
    }
    assert.equal(hex(gateDigestV2(body)), row.gate_digest_v2, row.name);
  }
});

test("framing refusals", () => {
  for (const row of FRAMING.refusals as Row[]) {
    let body: Uint8Array;
    if ("gate_body" in row) body = unhex(row.gate_body);
    else {
      assert.ok("gate_body_prefix" in row, `${row.name}: no body`);
      body = cat(unhex(row.gate_body_prefix), new Uint8Array(row.zero_fill));
    }
    assertRule(() => decodeGateBodyV2(body), row.rule, row.name);
  }
});
