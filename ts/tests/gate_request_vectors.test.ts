// L5-dx-sdk — `conformance/gate_request_vectors.json` replayed against the TS request half. The same file is
// replayed by Python (the reference), Go, Java and Kotlin, so a port that drifts fails its own suite.
// Outcomes only: each port words its own reason.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import {
  GateAnswer,
  GateCase,
  GateUnit,
  InvalidGateRequestError,
  gateFields,
  prepareRequestInit,
} from "../src/lifecycle.js";

type Case = { case_utf8?: string; case_hex?: string; case_object?: Record<string, never>; ok: boolean; why: string };
type IdVec = { id: string; ok: boolean; why: string };
type Vectors = {
  domain: { valid: string[]; invalid: string[] };
  case: { domain: string; cases: Case[] };
  unit: { business_event: IdVec[]; first_decision: IdVec[] };
  answer: { form: "full_json" | "compact"; hex: string; ok: boolean; why: string }[];
  fields: { prepare_id?: string; decision_id?: string; answer?: boolean; ok: boolean; why: string }[];
  prepare: { decision_id?: string; ask_id?: string; ok: boolean; why: string }[];
};

const V: Vectors = JSON.parse(
  readFileSync(new URL("../../conformance/gate_request_vectors.json", import.meta.url), "utf8"),
);
const SESSION = "01890a5d-ac96-774b-bcce-b302099a8057";

function accepted(fn: () => unknown): boolean {
  try {
    fn();
  } catch (e) {
    if (e instanceof InvalidGateRequestError) return false;
    throw e;
  }
  return true;
}

function caseInput(c: Case): Uint8Array | Record<string, never> {
  if (c.case_utf8 !== undefined) return new TextEncoder().encode(c.case_utf8);
  if (c.case_hex !== undefined) return Uint8Array.from(Buffer.from(c.case_hex, "hex"));
  return c.case_object as Record<string, never>;
}

test("domain vectors", () => {
  for (const d of V.domain.valid) assert.equal(new GateCase(d, new Uint8Array([0x7b, 0x7d])).domain, d);
  for (const d of V.domain.invalid) assert.equal(accepted(() => new GateCase(d, new Uint8Array([0x7b, 0x7d]))), false, d);
});

test("case vectors", () => {
  for (const c of V.case.cases) {
    assert.equal(accepted(() => new GateCase(V.case.domain, caseInput(c))), c.ok, c.why);
    if (c.ok && c.case_object === undefined) {
      assert.deepEqual(new GateCase(V.case.domain, caseInput(c)).caseJson, caseInput(c), c.why);
    }
  }
});

test("unit vectors", () => {
  for (const u of V.unit.business_event) assert.equal(accepted(() => GateUnit.businessEvent(u.id)), u.ok, u.why);
  for (const u of V.unit.first_decision) assert.equal(accepted(() => GateUnit.firstDecision(u.id)), u.ok, u.why);
});

test("answer vectors", () => {
  for (const a of V.answer) {
    const raw = Uint8Array.from(Buffer.from(a.hex, "hex"));
    const form = a.form === "full_json" ? { fullJson: raw } : { compact: raw };
    assert.equal(accepted(() => new GateAnswer(form)), a.ok, a.why);
  }
});

test("field-pairing vectors", () => {
  const answer = new GateAnswer({ compact: new Uint8Array([0xd2, 0x02]) });
  for (const f of V.fields) {
    const opts = {
      ...(f.prepare_id !== undefined ? { prepareId: f.prepare_id } : {}),
      ...(f.decision_id !== undefined ? { decisionId: f.decision_id } : {}),
      ...(f.answer ? { preparedAnswer: answer } : {}),
    };
    assert.equal(accepted(() => gateFields(opts)), f.ok, f.why);
  }
});

test("prepare vectors", () => {
  const gc = new GateCase("payments", new Uint8Array([0x7b, 0x7d]));
  for (const p of V.prepare) {
    const opts = {
      ...(p.decision_id !== undefined ? { decisionId: p.decision_id } : {}),
      ...(p.ask_id !== undefined ? { askId: p.ask_id } : {}),
    };
    assert.equal(accepted(() => prepareRequestInit(SESSION, gc, opts)), p.ok, p.why);
    if (p.ok) {
      const init = prepareRequestInit(SESSION, gc, opts);
      assert.ok(init.askId);
      if (p.ask_id !== undefined) assert.equal(init.askId, p.ask_id);
    }
  }
});
