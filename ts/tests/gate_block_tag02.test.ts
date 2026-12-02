// The Gate body v2 and its tag-0x02 block: every row of both v2 vectors (decision lifecycle L1-R).
//
// * `conformance/v7/gate_block_tag02_vectors.json` (hub group `gate_block_tag02_vectors`, produced by
//   seam-runtime's independent stdlib generator `scripts/gate_block_tag02_vectors.py`): `blocks` (decode,
//   digest, tag rule, answer binding), `mutations` (the binding rule's negatives), `q1` (the v2-only prefix
//   bytes: `escalate` and reasons 7/8/10, sealed and refused) and `tag_rule` (only 0x02 seals).
// * `conformance/v7/gate_block_v2_vector.json` (`cases` and `refusals`: the 0xFF framing vector).
//
// Unlike the v1 gate vector, these rows pin the rule name: every refusal asserts it. A missing vector file
// throws at load, failing the run (never a skip).

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  CommitmentRefusedError,
  GATE_BLOCK_MAX_LEN,
  GATE_BLOCK_TAG_DECISION_API_V2,
  GATE_DIGEST_DOMAIN_V2,
  GateBlockRefusedError,
  type GateSealFacts,
  checkAnswerBinding,
  compactAnswerFacts,
  decodeGateBodyV2,
  gateDigestV2,
  sealableAnswer,
} from "../src/index.js";

type Row = Record<string, any>;
const load = (name: string) =>
  JSON.parse(readFileSync(new URL(`../../conformance/v7/${name}`, import.meta.url), "utf8"));
const TAG02 = load("gate_block_tag02_vectors.json");
const FRAMING = load("gate_block_v2_vector.json");
const BLOCKS: Record<string, Row> = Object.fromEntries((TAG02.blocks as Row[]).map((b) => [b.case, b]));

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const unhex = (s: string) => new Uint8Array(Buffer.from(s, "hex"));
const cat = (...parts: Uint8Array[]) => new Uint8Array(Buffer.concat(parts));

function seal(s: Row): GateSealFacts {
  return {
    case_digest: unhex(s.case_digest),
    unit_source: s.unit.source,
    unit_digest: unhex(s.unit.digest),
    unit_key_id: s.unit.key_id ?? null,
    policy_digest: unhex(s.policy_digest),
    domain: s.domain,
    prepare_id: s.prepare_id,
    exploration: s.exploration,
  };
}

function assertRule(fn: () => unknown, rule: string, what: string) {
  assert.throws(
    fn,
    (e: unknown) =>
      e instanceof GateBlockRefusedError && e instanceof CommitmentRefusedError && e.rule === rule,
    `${what}: expected refusal ${rule}`,
  );
}

test("every section is accounted for", () => {
  const lists = Object.entries(TAG02)
    .filter(([, v]) => Array.isArray(v))
    .map(([k]) => k)
    .sort();
  assert.deepEqual(lists, ["blocks", "mutations", "tag_rule"]);
  assert.deepEqual(Object.keys(TAG02.q1).sort(), ["given_up_at_ms", "refused", "sealed"]);
  assert.equal(TAG02.gate_digest_domain, GATE_DIGEST_DOMAIN_V2);
  assert.equal(FRAMING.gate_digest_domain, GATE_DIGEST_DOMAIN_V2);
  assert.equal(TAG02.block_tag, GATE_BLOCK_TAG_DECISION_API_V2);
  assert.equal(TAG02.blocks.length, 24);
  assert.equal(TAG02.mutations.length, 10);
  assert.equal(FRAMING.max_block_payload_len, GATE_BLOCK_MAX_LEN);
  for (const s of [TAG02.q1.sealed, TAG02.q1.refused, TAG02.tag_rule, FRAMING.cases, FRAMING.refusals])
    assert.ok(s.length > 0);
});

test("blocks: every block decodes, digests and binds", () => {
  for (const row of TAG02.blocks as Row[]) {
    const body = unhex(row.gate_body);
    const g = decodeGateBodyV2(body);
    assert.equal(g.status, "answered", row.case);
    if (g.status !== "answered") continue;
    assert.equal(g.timeout_ms, BigInt(TAG02.timeout_ms), row.case);
    assert.equal(g.requested_at_ms, BigInt(TAG02.requested_at_ms), row.case);
    assert.equal(g.on_outage, row.on_outage, row.case);
    assert.equal(g.tag, TAG02.block_tag, row.case);
    assert.equal(g.payload.length, row.block_payload_len, row.case);
    assert.equal(hex(gateDigestV2(body)), row.gate_digest_v2, row.case);
    const answer = sealableAnswer(g);
    assert.deepEqual(answer, g.payload, row.case);
    assert.equal(row.expect, "bound", row.case);
    const facts = checkAnswerBinding(answer, seal(row.seal));
    // The walker's reading equals the generator's independent JSON reading, field by field.
    const s = row.seal;
    assert.deepEqual(facts, compactAnswerFacts(answer), row.case);
    assert.equal(hex(facts.inputs_hash), s.case_digest, row.case);
    assert.equal(facts.unit_source, s.unit.source, row.case);
    assert.equal(hex(facts.unit_digest), s.unit.digest, row.case);
    assert.equal(facts.unit_key_id, s.unit.key_id ?? null, row.case);
    assert.equal(hex(facts.policy_digest), s.policy_digest, row.case);
    assert.equal(facts.prepare_id, s.prepare_id, row.case);
    assert.equal(facts.explore, s.exploration, row.case);
  }
});

test("mutations: every binding mutation is refused with its rule", () => {
  for (const m of TAG02.mutations as Row[]) {
    const payload =
      "payload" in m
        ? unhex(m.payload)
        : sealableAnswer(decodeGateBodyV2(unhex(BLOCKS[m.case].gate_body)));
    assertRule(() => checkAnswerBinding(payload, seal(m.seal)), m.rule, m.name);
  }
});

test("q1.sealed: the v2-only prefix bytes decode and digest; never sealable", () => {
  for (const row of TAG02.q1.sealed as Row[]) {
    const body = unhex(row.gate_body);
    const g = decodeGateBodyV2(body);
    const what = `${row.on_outage}-${row.reason}`;
    assert.equal(g.status, "unavailable", what);
    if (g.status !== "unavailable") continue;
    assert.equal(g.on_outage, row.on_outage, what);
    assert.equal(g.reason, row.reason, what);
    assert.equal(g.given_up_at_ms, BigInt(TAG02.q1.given_up_at_ms), what);
    assert.equal(g.timeout_ms, BigInt(TAG02.timeout_ms), what);
    assert.equal(g.requested_at_ms, BigInt(TAG02.requested_at_ms), what);
    assert.equal(hex(gateDigestV2(body)), row.gate_digest_v2, what);
    assertRule(() => sealableAnswer(g), "gate_block_not_answered", what);
  }
});

test("q1.refused: decode and digest both refuse with the row's rule", () => {
  for (const row of TAG02.q1.refused as Row[]) {
    const body = unhex(row.gate_body);
    assertRule(() => decodeGateBodyV2(body), row.rule, `${row.name} decode`);
    assertRule(() => gateDigestV2(body), row.rule, `${row.name} digest`);
  }
});

test("tag_rule: only tag 0x02 seals", () => {
  for (const row of TAG02.tag_rule as Row[]) {
    const g = decodeGateBodyV2(unhex(row.gate_body));
    assert.equal(g.status, "answered");
    if (g.status !== "answered") continue;
    assert.equal(g.tag, row.tag);
    if (row.expect === "sealable") assert.deepEqual(sealableAnswer(g), g.payload);
    else assertRule(() => sealableAnswer(g), row.expect, `tag 0x${row.tag.toString(16)}`);
  }
});

test("a tag-0x02 payload without the compact prefix is refused", () => {
  for (const bad of ["d203", "d2", "02d2", "00"]) {
    const body = unhex(TAG02.tag_rule[0].gate_body.slice(0, 40) + bad);
    assertRule(() => sealableAnswer(decodeGateBodyV2(body)), "gate_block_tag02_prefix", bad);
  }
});

test("compact walker refusals", () => {
  const p = unhex(BLOCKS.certified_automate.gate_body.slice(40));
  const policy = unhex(BLOCKS.certified_automate.seal.policy_digest);
  // Offset 52 = prefix(2) + presence(2) + ask_id(16) + inputs_hash(32): the unit source byte (no prepare_id).
  assert.equal(p[52], 0);
  const at = Buffer.from(p).indexOf(Buffer.from(policy));
  assert.ok(at > 0, "policy digest located in the payload");
  const cases: [Uint8Array, string][] = [
    [p.subarray(0, 6), "truncated inside ask_id"],
    [p.subarray(0, at + 31), "truncated inside policy_digest"],
    [cat(p.subarray(0, 52), Uint8Array.of(5), p.subarray(53)), "unknown unit source"],
  ];
  for (const [bad, why] of cases) assertRule(() => compactAnswerFacts(bad), "answer_unreadable", why);
});

test("compact walker refuses an over-long varint and an empty string", () => {
  const p = unhex(BLOCKS.business_event_unit.gate_body.slice(40));
  assert.equal(p[52], 1); // business_event_id: digest(32) then the key id string
  const at = 53 + 32;
  const overlong = cat(p.subarray(0, at), new Uint8Array(8).fill(0x80), p.subarray(at + 1));
  assertRule(() => compactAnswerFacts(overlong), "answer_unreadable", "over-long varint");
  const empty = cat(p.subarray(0, at), Uint8Array.of(0), p.subarray(at + 1));
  assertRule(() => compactAnswerFacts(empty), "answer_unreadable", "empty string");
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
