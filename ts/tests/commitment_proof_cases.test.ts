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

test("the case file is not empty", () => {
  assert.ok(FILE.cases.length > 0);
});

for (const c of FILE.cases as Row[]) {
  test(`every language gives this record the same result: ${c.name}`, () => {
    // A null in the case is a value of its own, so the case's member wins whenever it is there.
    const ask = (k: string) => (k in c ? c[k] : FILE.defaults[k]);
    const proof: Row = { ...proofOf(c.record), ...c.set };
    for (const member of c.remove ?? []) delete proof[member];
    if ("token" in c) proof.signed_artifact = [...Buffer.from(c.token, "utf8")];
    // `raw` is member text no serializer writes (a doubled name, `1.0`), so that proof is read as text.
    const given = "raw" in c ? `{${c.raw},${JSON.stringify(proof).slice(1)}` : proof;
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
    } catch (e) {
      assert.ok(e instanceof seam.CommitmentProofRefusedError, `not a refusal: ${String(e)}`);
      result = e.rule;
    }
    assert.equal(result, c.expect);
    if (result === "verified") assert.equal(route, c.route);
  });
}
