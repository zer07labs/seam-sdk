// Gate body v3 (record format v7): every row of `conformance/v7/gate_block_v3_vector.json`, the v2/v3
// dispatcher, the answer facts `checkSealKind` reads, and `checkSealKind` rule by rule. Mirrors
// `python/tests/test_gate_block_v3.py`.
//
// The vector is seam-runtime's (`seam_types::gate_v3`): `cases` decode and digest under `seam-gate-digest:v2`;
// `refusals` each name the first rule a strict decoder hits; `v2_reader_refuses` is a v3 body a v2-only
// reader must refuse by its version byte. A missing vector file throws at load (never a skip).

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  GATE_BODY_V3,
  GateBlockRefusedError,
  SEAL_KINDS,
  checkSealKind,
  compactAnswerFacts,
  decodeGateBodyV2,
  decodeGateBodyV3,
  decodeGateSealBody,
  gateSealDigest,
  sealableAnswer,
  type GateAnswerFacts,
  type SealKind,
} from "../src/index.js";

type Row = Record<string, any>;
const load = (name: string) => JSON.parse(readFileSync(new URL(`../../conformance/v7/${name}`, import.meta.url), "utf8"));
const V3 = load("gate_block_v3_vector.json");
const TAG02: Record<string, Row> = Object.fromEntries((load("gate_block_tag02_vectors.json").blocks as Row[]).map((b) => [b.case, b]));

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const unhex = (s: string) => new Uint8Array(Buffer.from(s, "hex"));

const REC = "dec:acme:flow_1:l:019b0c4e-8f00-7abc-8def-0123456789ab";
const OTHER = "dec:acme:flow_1:l:019b0c4e-8f00-7abc-8def-0123456789ac";
const FOREIGN = "dec:other:flow_1:l:019b0c4e-8f00-7abc-8def-0123456789ac";

function refusedWith(rule: string) {
  return (e: unknown) => {
    assert.ok(e instanceof GateBlockRefusedError, `expected GateBlockRefusedError, got ${String(e)}`);
    assert.equal(e.rule, rule);
    return true;
  };
}

function refusalBody(row: Row): Uint8Array {
  if ("gate_body" in row) return unhex(row.gate_body);
  const prefix = unhex(row.gate_body_prefix);
  const out = new Uint8Array(prefix.length + row.zero_fill);
  out.set(prefix);
  return out;
}

test("the vector is the one this reader knows", () => {
  assert.equal(V3.gate_digest_domain, "seam-gate-digest:v2");
  assert.equal(V3.version, GATE_BODY_V3);
  assert.deepEqual(Object.fromEntries(Object.entries(V3.seal_kinds).map(([k, v]) => [Number(k), v])), { ...SEAL_KINDS });
  assert.ok(V3.cases.length >= 9 && V3.refusals.length >= 20);
});

for (const c of V3.cases as Row[]) {
  test(`v3 case ${c.name} decodes and digests`, () => {
    const raw = unhex(c.gate_body);
    const got = decodeGateBodyV3(raw);
    const want = c.decoded;
    assert.equal(got.timeout_ms, BigInt(want.timeout_ms));
    assert.equal(got.on_outage, want.on_outage);
    assert.equal(got.requested_at_ms, BigInt(want.requested_at_ms));
    assert.equal(got.seal_kind, want.seal_kind);
    assert.equal(got.unit_ref, want.unit_ref);
    assert.equal(got.tag, want.block_tag);
    assert.equal(got.payload.length, want.block_payload_len);
    assert.equal(hex(gateSealDigest(raw)), c.gate_digest_v2);
    const sealed = decodeGateSealBody(raw);
    assert.equal(sealed.version, 3);
    assert.equal(sealed.seal_kind, want.seal_kind);
    assert.equal(sealed.unit_ref, want.unit_ref);
    assert.equal(sealed.answered, true);
    assert.deepEqual(sealed.raw, raw);
    assert.equal(hex(sealed.digest), c.gate_digest_v2);
  });
}

for (const row of V3.refusals as Row[]) {
  test(`v3 refusal ${row.name} names ${row.rule}`, () => {
    const raw = refusalBody(row);
    assert.throws(() => decodeGateBodyV3(raw), refusedWith(row.rule));
    // The dispatcher refuses the same body: by its version byte, or as v3 would.
    if (raw[0] === GATE_BODY_V3) assert.throws(() => decodeGateSealBody(raw), refusedWith(row.rule));
    else assert.throws(() => decodeGateSealBody(raw), GateBlockRefusedError);
    assert.throws(() => gateSealDigest(raw), GateBlockRefusedError);
  });
}

test("a v2-only reader refuses a v3 body", () => {
  const row = V3.v2_reader_refuses;
  assert.throws(() => decodeGateBodyV2(unhex(row.gate_body)), refusedWith(row.rule));
});

test("the dispatcher refuses any other version", () => {
  for (const first of [[], [0x00], [0x01], [0x04], [0xff]]) {
    const body = new Uint8Array([...first, ...new Array(40).fill(1)]);
    assert.throws(() => decodeGateSealBody(body), refusedWith("gate_seal_body_unknown_version"));
  }
  assert.throws(() => decodeGateSealBody(new Uint8Array(0)), refusedWith("gate_seal_body_unknown_version"));
});

test("the dispatcher reads every v2 body", () => {
  for (const [name, b] of Object.entries(TAG02)) {
    const raw = unhex(b.gate_body);
    const sealed = decodeGateSealBody(raw);
    assert.equal(sealed.version, 2, name);
    assert.equal(sealed.unit_ref, null);
    assert.equal(sealed.seal_kind, sealed.answered ? "answer" : null);
    assert.equal(hex(sealed.digest), b.gate_digest_v2, name);
  }
});

// ── the facts checkSealKind reads, over the tag-0x02 blocks ──────────────────────────────────────────

const facts = (name: string): GateAnswerFacts =>
  compactAnswerFacts(sealableAnswer(decodeGateBodyV2(unhex(TAG02[name]!.gate_body))));

test("the instruction and draw facts", () => {
  assert.equal(facts("advise_own_rule").instruction, "delegate");
  assert.equal(facts("certified_automate").instruction, "option");
  assert.equal(facts("held_route").instruction, "escalate");
  assert.equal(facts("route_rule").instruction, "escalate");
  assert.equal(facts("refused_paused").instruction, "refuse");
  const draw = facts("exploration_automate");
  assert.equal(draw.explore_arm, "explore");
  assert.equal(draw.revealed_draw, true);
  const control = facts("control_arm");
  assert.equal(control.explore_arm, "control");
  assert.equal(control.revealed_draw, false);
  assert.equal(facts("certified_automate").explore_arm, null);
  assert.deepEqual(
    Object.keys(TAG02).filter((n) => facts(n).revealed_draw),
    ["exploration_automate"],
  );
});

test("an instruction byte off the closed table is unreadable", () => {
  // The instruction byte of `certified_automate` (`option`, index 1) is the one position where 2 reads
  // `escalate` and 4 is refused: the table is closed.
  const payload = sealableAnswer(decodeGateBodyV2(unhex(TAG02.certified_automate!.gate_body)));
  const with_ = (i: number, v: number) => {
    const p = Uint8Array.from(payload);
    p[i] = v;
    return p;
  };
  const read = (p: Uint8Array): GateAnswerFacts | string => {
    try {
      return compactAnswerFacts(p);
    } catch (e) {
      return e instanceof GateBlockRefusedError ? e.rule : "other";
    }
  };
  const hits = [...payload.keys()].filter((i) => {
    if (payload[i] !== 1) return false;
    const two = read(with_(i, 2));
    return typeof two !== "string" && two.instruction === "escalate" && read(with_(i, 4)) === "answer_unreadable";
  });
  assert.equal(hits.length, 1);
});

// ── checkSealKind, rule by rule ──────────────────────────────────────────────────────────────────────

const ESCALATE = "held_route";
const DELEGATE = "certified_automate";

const REFUSALS: [SealKind, string | null, string, string, string][] = [
  ["person_decided", null, "", ESCALATE, "seal_empty_action"],
  ["person_decided", null, "refund", DELEGATE, "seal_person_decided_not_escalate"],
  ["person_decided", OTHER, "refund", ESCALATE, "gate_v3_person_decided_unit_ref"],
  ["answer", null, "refund", ESCALATE, "seal_answer_on_escalate"],
  ["answer", null, "", DELEGATE, "seal_empty_action"],
  ["explore_prepared", null, "refund", "exploration_automate", "seal_prepared_with_action"],
  ["explore_prepared", null, "", DELEGATE, "seal_prepared_not_drawn"],
  ["explore_prepared", OTHER, "", "exploration_automate", "seal_prepared_with_unit_ref"],
  ["explore_refused", null, "refund", DELEGATE, "seal_refused_without_explore"],
  ["explore_refused", null, "", "control_arm", "seal_empty_action"],
  ["gate_disagrees", null, "refund", "control_arm", "seal_disagrees_with_explore"],
  ["answer", REC, "refund", DELEGATE, "seal_unit_ref_self"],
  ["answer", FOREIGN, "refund", DELEGATE, "seal_unit_ref_tenant"],
];

for (const [kind, unitRef, action, f, rule] of REFUSALS) {
  test(`checkSealKind ${kind} over ${f} (unit_ref ${unitRef ?? "none"}, action ${JSON.stringify(action)}) refuses ${rule}`, () => {
    assert.throws(() => checkSealKind(kind, REC, unitRef, action, facts(f)), refusedWith(rule));
  });
}

test("person_decided with explore is refused", () => {
  const f = { ...facts(ESCALATE), explore_arm: "control" as const };
  assert.throws(() => checkSealKind("person_decided", REC, null, "refund", f), refusedWith("seal_person_decided_with_explore"));
});

test("a decision_id unit must digest to its unit_ref", async () => {
  const { sha256 } = await import("@noble/hashes/sha256");
  const good = { ...facts(DELEGATE), unit_source: "decision_id" as const, unit_digest: sha256(new TextEncoder().encode(OTHER)) };
  checkSealKind("answer", REC, OTHER, "refund", good);
  const bad = { ...good, unit_digest: new Uint8Array(32) };
  assert.throws(() => checkSealKind("answer", REC, OTHER, "refund", bad), refusedWith("seal_unit_ref_mismatch"));
});

const ACCEPTS: [SealKind, string | null, string, string][] = [
  ["person_decided", null, "refund", ESCALATE],
  ["answer", OTHER, "refund", "seal_path_business_event_ok"],
  ["explore_prepared", null, "", "exploration_automate"],
  ["explore_refused", null, "refund", "control_arm"],
  ["gate_disagrees", null, "refund", DELEGATE],
];

for (const [kind, unitRef, action, f] of ACCEPTS) {
  test(`checkSealKind accepts ${kind} over ${f}`, () => {
    checkSealKind(kind, REC, unitRef, action, facts(f));
  });
}
