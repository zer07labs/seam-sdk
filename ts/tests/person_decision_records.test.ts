// person-decision.v1 over runtime-minted records: every case of `conformance/v7/person_decision_records.json`
// (minted by seam-runtime's own `crates/seam-verify/tests/common/person.rs`), read as a reader reads it —
// the person-aware voter re-check, then the seal-kind cross-check and the reader rule (`checkPersonRoute`).
// Mirrors `python/tests/test_person_decision_records.py`; the TCT envelope and the
// v7 digest of the same records are checked in `commitment_proof.test.ts`.
//
// Each case expects a `route` or a `rule`. The voter failures keep the runtime's names (`BadSignature`);
// the two records whose person decision names another session are the reader rule's
// `person_decision_content_mismatch`.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  CommitmentRefusedError,
  PersonRouteRefusedError,
  checkPersonRoute,
  checkSealKind,
  commitmentVotersFailure,
  compactAnswerFacts,
  decodeGateSealBody,
  explanationDigest,
  parseDecisionId,
  sealableAnswer,
  verifyCommitmentVoters,
  verifyVoterRecord,
  type ExplanationEntryInput,
  type PersonRoute,
} from "../src/index.js";
import { gateAnswerWord } from "../src/gate_facts.js";

type Row = Record<string, any>;
const RECORDS = JSON.parse(readFileSync(new URL("../../conformance/v7/person_decision_records.json", import.meta.url), "utf8"));
const CASES: Record<string, Row> = Object.fromEntries((RECORDS.cases as Row[]).map((c) => [c.name, c]));
const ISSUER: string = RECORDS.issuer_aid;
const DECISION: string = RECORDS.decision_id;
const BOUND = parseDecisionId(DECISION);
const SESSION = [BOUND.tenant, BOUND.sessionId] as const;

const word = (v: unknown, prefix: string) => (typeof v === "string" && v.startsWith(prefix) ? v.slice(prefix.length).toLowerCase() : v);

/** seamd's proof JSON entry as the snake_case entry the voter check and the reader rule read. */
function entryOf(e: Row): ExplanationEntryInput {
  const vv = e.voter_verification;
  return {
    kind: word(e.kind, "EXPLANATION_KIND_") as string,
    participant: e.participant ?? "",
    proposal_id: e.proposal_id ?? "",
    value: e.value ?? "",
    reason: e.reason ?? "",
    confidence: e.confidence ?? null,
    rationale_ref: e.rationale_ref ?? null,
    voter_verification:
      vv === undefined || vv === null
        ? null
        : { ...vv, method: word(vv.method, "VOTER_VERIFICATION_") as string, signer_certificate: vv.signer_certificate ?? [] },
  };
}

interface Read {
  gate: Uint8Array;
  action: string;
  explanation: ExplanationEntryInput[];
}

function recordOf(proof: Row): Read {
  return { gate: Uint8Array.from(proof.gate_v2), action: proof.action, explanation: (proof.explanation ?? []).map(entryOf) };
}

/** The reader: the person-aware voter check (a person decision's session is the reader rule's to check),
 * the seal-kind cross-check of a non-person kind, then the reader rule. Returns the route or throws the rule. */
function read(r: Read, decisionId: string | null = DECISION, namespace?: string): PersonRoute {
  const failure = commitmentVotersFailure(r.explanation, ISSUER, decisionId === null ? null : SESSION, {
    personReader: true,
    bindPersonToDecision: false,
  });
  if (failure !== null) throw new CommitmentRefusedError(failure);
  const gate = decodeGateSealBody(r.gate);
  if (decisionId !== null && gate.seal_kind !== null && gate.seal_kind !== "person_decided" && gate.body.status === "answered") {
    let facts;
    try {
      facts = compactAnswerFacts(sealableAnswer(gate.body));
    } catch {
      facts = null;
    }
    if (facts !== null) checkSealKind(gate.seal_kind, decisionId, gate.unit_ref, r.action, facts);
  }
  return checkPersonRoute(gate, r, decisionId, { namespace });
}

function ruleOf(f: () => unknown): string {
  try {
    f();
  } catch (e) {
    assert.ok(e instanceof CommitmentRefusedError, `expected a CommitmentRefusedError, got ${String(e)}`);
    return e.rule;
  }
  return "<passed>";
}

test("the file is the one this reader knows", () => {
  assert.equal(Object.keys(CASES).length, 17);
  assert.equal(RECORDS.namespace, "default");
  assert.notEqual(RECORDS.other_decision_id, DECISION);
});

for (const c of RECORDS.cases as Row[]) {
  const want = c.expect;
  test(`record ${c.name} reads as the runtime reads it (${want.verified ? `route ${want.route}` : want.rule})`, () => {
    const r = recordOf(c.proof);
    // The explanation digest frames the `person_decision` kind word as sealed.
    assert.equal(Buffer.from(explanationDigest(r.explanation)).toString("hex"), Buffer.from(c.proof.explanation_digest).toString("hex"));
    assert.equal(Buffer.from(r.gate).toString("hex"), c.gate_body);
    if (want.verified) {
      assert.equal(read(r), want.route);
      assert.equal(gateAnswerWord(decodeGateSealBody(r.gate)), want.gate_answer);
    } else {
      const rule = ruleOf(() => read(r));
      assert.equal(rule, want.rule);
      assert.ok(want.rule_any_of.includes(rule));
    }
  });
}

test("a person_decided seal without a decision is unchecked", () => {
  const r = recordOf(CASES.valid!.proof);
  assert.equal(ruleOf(() => read(r, null)), "seal_person_decided_unchecked");
  for (const bad of [null, undefined, "dec:acme:s1", "not-an-id"])
    assert.equal(ruleOf(() => checkPersonRoute(r.gate, r, bad)), "seal_person_decided_unchecked");
});

test("the expected namespace binds the person decision", () => {
  const r = recordOf(CASES.valid!.proof);
  assert.equal(read(r, DECISION, "default"), "person_decided");
  assert.equal(ruleOf(() => read(r, DECISION, "other")), "person_decision_content_mismatch");
});

test("a record with no route needs no decision", () => {
  const r = recordOf(CASES.gate_disagrees_route_null!.proof);
  assert.equal(read(r, null), null);
});

// ── the pieces, on their own ─────────────────────────────────────────────────────────────────────────

test("the plain voter check fails closed on a person decision", () => {
  const entries = recordOf(CASES.valid!.proof).explanation;
  assert.ok(verifyVoterRecord(entries[0]!));
  assert.ok(!verifyCommitmentVoters(entries, ISSUER));
  assert.equal(commitmentVotersFailure(entries, ISSUER), "PersonDecisionUnchecked");
  assert.ok(verifyCommitmentVoters(entries, ISSUER, undefined, { personReader: true }));
  assert.ok(verifyCommitmentVoters(entries, ISSUER, SESSION, { personReader: true }));
});

test("the person-aware check binds the record's session unless the reader rule does", () => {
  const entries = recordOf(CASES.a_record_naming_another_session!.proof).explanation;
  assert.equal(commitmentVotersFailure(entries, ISSUER, SESSION, { personReader: true }), "WrongDecision");
  assert.equal(commitmentVotersFailure(entries, ISSUER, SESSION, { personReader: true, bindPersonToDecision: false }), null);
});

test("a person decision without its record is missing", () => {
  const e = { ...recordOf(CASES.valid!.proof).explanation[0]!, voter_verification: null };
  assert.equal(commitmentVotersFailure([e], ISSUER, null, { personReader: true }), "Missing");
  assert.ok(!verifyCommitmentVoters([e], ISSUER, undefined, { personReader: true }));
});

test("an edited reason fails the person framing", () => {
  const e = { ...recordOf(CASES.valid!.proof).explanation[0]!, reason: "edited" };
  assert.ok(!verifyVoterRecord(e));
});

test("checkPersonRoute directly", () => {
  const r = recordOf(CASES.valid!.proof);
  assert.equal(checkPersonRoute(r.gate, r, DECISION), "person_decided");
  assert.equal(checkPersonRoute(decodeGateSealBody(r.gate), r, DECISION), "person_decided");
  assert.equal(ruleOf(() => checkPersonRoute(null, r, DECISION)), "person_decision_without_route");
  assert.equal(checkPersonRoute(null, { ...r, explanation: [] }, null), null);
  assert.throws(() => checkPersonRoute(null, r, DECISION), PersonRouteRefusedError);
});

test("the Gate body is read in every byte form, and nothing else reads as an ungated record", () => {
  // kind_6_without_an_entry: a person_decided seal with no entry, so a gate that is read refuses and a
  // gate that is dropped would pass as ungated (`null`).
  const proof = CASES.kind_6_without_an_entry!.proof;
  const r = recordOf(proof);
  const bytes: number[] = proof.gate_v2;
  for (const [name, g] of [
    ["Uint8Array", r.gate],
    ["Buffer", Buffer.from(bytes)],
    ["number[]", bytes],
    ["ArrayBuffer", Uint8Array.from(bytes).buffer],
    ["decoded", decodeGateSealBody(r.gate)],
  ] as const)
    assert.equal(ruleOf(() => checkPersonRoute(g as never, r, DECISION)), "route_without_person", name);
  const decoded = decodeGateSealBody(r.gate);
  for (const [name, g] of [
    ["hex string", Buffer.from(bytes).toString("hex")],
    ["base64 string", Buffer.from(bytes).toString("base64")],
    ["{}", {}],
    ["a number", 6],
    ["a list that is not bytes", [...bytes.slice(0, -1), 256]],
    ["raw that is not bytes", { ...decoded, raw: bytes }],
    ["a decoded body claiming another kind", { ...decoded, seal_kind: "answer" }],
  ] as const)
    assert.throws(() => checkPersonRoute(g as never, r, DECISION), TypeError, name);
});

for (const [name, edit, rule] of [
  ["proposal_id", { proposal_id: "p1" }, "person_decision_malformed"],
  ["confidence", { confidence: 0.5 }, "person_decision_malformed"],
  ["rationale_ref", { rationale_ref: "r" }, "person_decision_malformed"],
  ["no_record", { voter_verification: null }, "person_decision_malformed"],
] as const) {
  test(`a malformed person entry (${name}) is ${rule}`, () => {
    const r = recordOf(CASES.valid!.proof);
    const c = { ...r, explanation: [{ ...r.explanation[0]!, ...edit }] };
    assert.equal(ruleOf(() => checkPersonRoute(r.gate, c, DECISION)), rule);
  });
}
