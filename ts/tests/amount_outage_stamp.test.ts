// The decided amount, a person's decision in an outage and the rights stamp, replayed from the shared examples;
// then whole v8 proofs (`conformance/v8/proof_cases.json`), each with the one result every language gives it.

import { strict as assert } from "node:assert";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import * as seam from "../src/index.js";

type Row = Record<string, any>;

const load = (name: string): Row => JSON.parse(readFileSync(new URL(`../../conformance/${name}`, import.meta.url), "utf8"));
const AMOUNT = load("v8/amount-vectors.json");
const STAMP = load("v8/stamp-vectors.json");
const GATE = load("gate-v4/vectors.json");
const PROOFS = load("v8/proof_cases.json");

const bin = (h: string): Uint8Array => new Uint8Array(Buffer.from(h, "hex"));
/** The same bytes as a caller may have them: a Node Buffer that starts in the middle of a larger one. */
const inBuffer = (h: string): Uint8Array => Buffer.concat([Buffer.alloc(9, 0xa5), Buffer.from(h, "hex")]).subarray(9);
const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");
/** A result as the examples write it: bytes as hex. `big` is how they write a 64-bit number. */
const plain = (v: unknown, big: (n: bigint) => unknown): unknown =>
  JSON.parse(JSON.stringify(v, (_k, x) => (x instanceof Uint8Array ? hex(x) : typeof x === "bigint" ? big(x) : x)));

function replay(section: string, cases: Row[], count: number, big: (n: bigint) => unknown, run: (c: Row, bin: (h: string) => Uint8Array) => unknown): void {
  for (const [form, bytes] of [["", bin], [", in a Buffer", inBuffer]] as const) test(`${section}: ${count} cases${form}`, () => {
    assert.equal(cases.length, count);
    for (const c of cases) {
      let got: unknown;
      try {
        got = { result: plain(run(c, bytes), big) };
      } catch (e) {
        if (!(e instanceof seam.CommitmentRefusedError)) throw e;
        got = { rule: e.rule };
      }
      // Compared as text, so that a number past 2^53 is not said to be another one.
      assert.deepEqual(got, c.accept ? { result: c.result } : { rule: c.rule }, c.name);
    }
  });
}

replay("amount items", AMOUNT.items, 65, String, (c, bin) => seam.decodeItemsBody(bin(c.body)));

test("the currency table is the examples'", () => {
  assert.equal(Object.keys(AMOUNT.currencies).length, 165);
  for (const [code, decimals] of Object.entries(AMOUNT.currencies)) assert.equal(seam.currencyDecimals(code), decimals, code);
  assert.equal(seam.currencyDecimals("XTS"), null);
});

replay("Gate body v4", GATE.bodies, 51, Number, (c, bin) => {
  const { status: _, ...body } = seam.decodeGateBodyV4(bin(c.body));
  return { seal_kind: 7, ...body, gate_digest: seam.gateSealDigest(bin(c.body)) };
});

test("the person signs for the case: 8 cases", () => {
  assert.equal(GATE.person.length, 8);
  for (const c of GATE.person) {
    const e = c.entry;
    const content = seam.personDecisionContent(e.tenant, e.namespace, c.decision_id, bin(c.case_digest), c.action);
    const same = hex(content) === e.content_digest;
    const signed = seam.personDecisionSigned(
      e.issuer, e.audience, e.principal, e.participant, content, e.issued_at_ms, e.expires_at_ms, e.reason,
    );
    const good = seam.personDecisionSignatureOk(e.principal, signed, bin(e.signature));
    assert.equal(same && good, c.accept, c.name);
    if (c.accept) assert.deepEqual({ content: hex(content), signed: hex(signed) }, c.result);
    else assert.equal(same, c.rule !== "person_decision_content_mismatch", c.name);
  }
});

test("the name of a document: 5 cases", () => {
  assert.equal(STAMP.context_hash.length, 5);
  for (const c of STAMP.context_hash) assert.equal(seam.contextName(bin(c.content)), c.ctx_ref, c.name);
});

replay("stamp state", STAMP.stamp_state, 21, Number, (c, bin) =>
  seam.stampState(c.contexts, c.envelope === null ? null : bin(c.envelope)),
);

test("whole proofs: 8 cases", () => {
  assert.equal(PROOFS.cases.length, 8);
  for (const c of PROOFS.cases) {
    const read = () =>
      seam.verifyCommitmentProof(PROOFS.issuer_aid, JSON.stringify(c.proof), {
        decisionId: PROOFS.decision_id,
        nowS: PROOFS.now_s,
      });
    if (c.expect !== "verified") {
      assert.throws(read, (e) => e instanceof seam.CommitmentProofRefusedError && e.rule === c.expect, c.name);
      continue;
    }
    const r = read();
    const { decidedAmount: d, outage: o } = r;
    const got = {
      route: r.route,
      amount: d && (d.amount === null ? "none" : seam.formatAmount(d.amount)),
      outage: o && { reason: o.reason, case_digest: hex(o.case_digest) },
      contexts: r.contexts,
    };
    assert.deepEqual(got, c.report, c.name);
    assert.equal(r.participant !== null, r.route !== null, c.name);
    assert.equal(seam.stampState(r.contexts, bin(PROOFS.stamp)), r.contexts ? "not_in_record" : "look_elsewhere", c.name);
  }
});
