// `conformance/v7/commitment_proof_cases.json`: edited copies of the runtime-minted v7 records, each with
// the one result every language's reader gives it.

import { strict as assert } from "node:assert";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import * as seam from "../src/index.js";
import { proofOf, type Row } from "./person_records.js";

const FILE: Row = JSON.parse(
  readFileSync(new URL("../../conformance/v7/commitment_proof_cases.json", import.meta.url), "utf8"),
);

const STATED_BY: Row = JSON.parse(
  readFileSync(new URL("../../conformance/v7/stated_by.json", import.meta.url), "utf8"),
);

test("the case file is whole", () => {
  assert.equal(FILE.cases.length, 179);
});

// Every case is read as text and as a parsed value. `raw` is member text a parsed value cannot carry (a doubled
// name, `1.0`), so those cases exist as text only.
const FORMS = (FILE.cases as Row[]).flatMap((c) =>
  ("raw" in c ? ["text"] : ["text", "parsed"]).map((form) => ({ c, form })),
);

for (const { c, form } of FORMS) {
  test(`every language gives this record the same result: ${c.name} (${form})`, () => {
    // A null in the case is a value of its own, so the case's member wins whenever it is there.
    const ask = (k: string) => (k in c ? c[k] : FILE.defaults[k]);
    const proof: Row = { ...proofOf(c.record), ...c.set };
    for (const member of c.remove ?? []) delete proof[member];
    if ("token" in c) proof.signed_artifact = [...Buffer.from(c.token, "utf8")];
    const text = JSON.stringify(proof);
    const given = "raw" in c ? `{${c.raw},${text.slice(1)}` : form === "text" ? text : proof;
    let result: string;
    let route: unknown;
    try {
      const report = seam.verifyCommitmentProof(ask("issuer_aid"), given, {
        decisionId: ask("decision_id"),
        namespace: ask("namespace"),
        nowS: ask("now_s"),
      });
      result = "verified";
      route = report.route;
      if (c.name in STATED_BY) assert.deepEqual(report.statedBy, STATED_BY[c.name]);
    } catch (e) {
      assert.ok(e instanceof seam.CommitmentProofRefusedError, `not a refusal: ${String(e)}`);
      result = e.rule;
    }
    assert.equal(result, c.expect);
    if (result === "verified") assert.equal(route, c.route);
  });
}

test("a parsed proof holds only what JSON text can", () => {
  let deep: unknown = {};
  for (let i = 0; i < 127; i++) deep = { x: deep };
  const bad = [deep, { x: NaN }, { x: Infinity }, { x: "\ud800" }, { "\ud800": 1 }, { x: undefined }];
  for (const value of bad)
    assert.throws(
      () => seam.verifyCommitmentProof("aid:x", { extra: value }),
      (e: unknown) => e instanceof seam.CommitmentProofRefusedError && e.rule === "proof_malformed",
    );
});
