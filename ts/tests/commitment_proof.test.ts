// `verifyCommitmentProof` over the records the runtime minted: every rule of a sealed record, from the
// token's signature to the person who decided, in one call. A failure names its rule.

import { strict as assert } from "node:assert";
import { test } from "node:test";

import * as seam from "../src/index.js";
import {
  CASES,
  commitmentOf,
  DECISION,
  ISSUER,
  NAMESPACE,
  NOW_S,
  OTHER,
  proofOf,
  type Row,
  tokenOf,
} from "./person_records.js";

const verify = (proof: unknown, opts: seam.CommitmentProofOptions = {}) =>
  seam.verifyCommitmentProof(ISSUER, proof, { decisionId: DECISION, nowS: NOW_S, ...opts });

/** The rule the reader refuses with. Any other error is a failure of the reader. */
const refusal = (f: () => unknown): string => {
  try {
    f();
  } catch (e) {
    assert.ok(e instanceof seam.CommitmentProofRefusedError, `not a refusal: ${String(e)}`);
    return e.rule;
  }
  return "accepted";
};

for (const c of CASES) {
  test(`the record reads as the runtime reads it: ${c.name}`, () => {
    if (!c.expect.verified) {
      const rule = refusal(() => verify(c.proof));
      assert.equal(rule, c.expect.rule);
      if (c.expect.rule_any_of) assert.ok(c.expect.rule_any_of.includes(rule));
      return;
    }
    const report = verify(c.proof);
    assert.equal(report.verified, true);
    assert.equal(report.route, c.expect.route ?? null);
    assert.equal(report.decisionId, DECISION);
    assert.equal(report.digestVersion, "v7");
  });
}

test("the valid record reports the person and the action", () => {
  const proof = proofOf("valid");
  const report = verify(proof);
  assert.equal(report.participant, proof.explanation[0].participant);
  assert.equal(report.personAction, proof.action);
  assert.equal(report.personAction, proof.explanation[0].value);
  assert.equal(report.votersVerified, 1);
  assert.equal(report.sealKind, "person_decided");
  assert.equal(report.gateAnswer, "read");
});

test("a person-decided record is refused without a decision id", () => {
  assert.equal(
    refusal(() => verify(proofOf("valid"), { decisionId: undefined })),
    "seal_person_decided_unchecked",
  );
});

test("a record is refused when its token names another decision", () => {
  assert.equal(
    refusal(() => verify(proofOf("valid"), { decisionId: OTHER })),
    "record_v7_decision_binding",
  );
});

test("the expected namespace is checked against the person's record", () => {
  assert.equal(verify(proofOf("valid"), { namespace: NAMESPACE }).verified, true);
  assert.equal(
    refusal(() => verify(proofOf("valid"), { namespace: "other" })),
    "person_decision_content_mismatch",
  );
});

test("a record with no route needs no decision id", () => {
  const report = verify(proofOf("gate_disagrees_route_null"), { decisionId: undefined });
  assert.equal(report.route, null);
  assert.equal(report.decisionId, null);
});

test("a wrapped proof is read, and its issuer must be the pinned one", () => {
  const commitment = proofOf("valid");
  assert.equal(verify({ commitment, issuer_aid: ISSUER }).verified, true);
  assert.equal(
    refusal(() => verify({ commitment, issuer_aid: "aid:pubkey:other" })),
    "issuer_mismatch",
  );
});

test("an edited commitment breaks the digest", () => {
  const proof = proofOf("gate_disagrees_route_null");
  proof.authority = "edited";
  assert.equal(
    refusal(() => verify(proof)),
    "commitment_digest_mismatch",
  );
});

test("an expired token is refused", () => {
  const proof = proofOf("valid");
  const { exp } = JSON.parse(
    Buffer.from(tokenOf(proof).split(".")[1], "base64url").toString("utf8"),
  );
  assert.equal(
    refusal(() => verify(proof, { nowS: exp + 31 })),
    "tct_expired",
  );
  assert.equal(verify(proof, { nowS: exp + 30 }).verified, true);
});

test("a token from the future is refused", () => {
  const proof = proofOf("valid");
  const { iat } = JSON.parse(Buffer.from(tokenOf(proof).split(".")[1], "base64url").toString("utf8"));
  assert.equal(
    refusal(() => verify(proof, { nowS: iat - 31 })),
    "tct_not_yet_valid",
  );
  assert.equal(verify(proof, { nowS: iat - 30 }).verified, true);
});

test("the plain voter check refuses a person decision it cannot bind", () => {
  const entries = commitmentOf(proofOf("valid")).explanation!;
  assert.equal(seam.verifyVoterRecord(entries[0]), true);
  assert.equal(seam.verifyCommitmentVoters(entries, ISSUER), false);
  assert.equal(seam.commitmentVotersFailure(entries, ISSUER, null, { personReader: true }), null);
});

test("a person decision without its signed record is refused", () => {
  const [entry] = commitmentOf(proofOf("valid")).explanation!;
  const bare = [{ ...entry, voter_verification: null }];
  assert.notEqual(seam.commitmentVotersFailure(bare, ISSUER, null, { personReader: true }), null);
});

test("an edited reason breaks the person's signature", () => {
  const [entry] = commitmentOf(proofOf("valid")).explanation!;
  assert.equal(seam.verifyVoterRecord({ ...entry, reason: "edited" }), false);
});

const routeRule = (f: () => unknown): string => {
  try {
    f();
  } catch (e) {
    assert.ok(e instanceof seam.PersonRouteRefusedError);
    return e.rule;
  }
  return "accepted";
};

const routeInputs = () => {
  const c = commitmentOf(proofOf("valid"));
  const gate = seam.decodeGateSealBody(Uint8Array.from(c.gate_v2 as number[]));
  return { gate, c: { action: c.action, explanation: c.explanation! } };
};

test("the person route is read from the seal and the entry together", () => {
  const { gate, c } = routeInputs();
  assert.equal(seam.checkPersonRoute(gate, c, DECISION), "person_decided");
  assert.equal(
    routeRule(() => seam.checkPersonRoute(null, c, DECISION)),
    "person_decision_without_route",
  );
  assert.equal(seam.checkPersonRoute(null, { ...c, explanation: [] }, null), null);
});

for (const edit of [
  { proposal_id: "p1" },
  { confidence: 0.5 },
  { rationale_ref: "r" },
  { voter_verification: null },
]) {
  test(`a malformed person entry is refused: ${Object.keys(edit)[0]}`, () => {
    const { gate, c } = routeInputs();
    const explanation = [{ ...c.explanation[0], ...edit }];
    assert.equal(
      routeRule(() => seam.checkPersonRoute(gate, { ...c, explanation }, DECISION)),
      "person_decision_malformed",
    );
  });
}

for (const c of CASES) {
  test(`verifyTct without a decision agrees with the proof reader: ${c.name}`, () => {
    const jws = tokenOf(c.proof);
    const { ext } = JSON.parse(Buffer.from(jws.split(".")[1], "base64url").toString("utf8"));
    assert.equal(seam.selectCommitmentVersion(JSON.stringify(ext)), "v7");
    const want = refusal(() => verify(c.proof, { decisionId: undefined })) === "accepted";
    assert.equal(seam.verifyTct(ISSUER, jws, commitmentOf(c.proof), NOW_S), want);
    if (c.proof.explanation.some((e: Row) => e.kind === "person_decision")) assert.equal(want, false);
  });
}

// The entries are mandatory under v7. A record served without them is read as having none, so its
// published digest no longer matches and a person decision cannot be hidden by dropping it.
for (const name of ["entry_on_gate_disagrees", "entry_on_a_delegate_answer", "valid"]) {
  for (const strip of ["absent", "null"]) {
    test(`stripped entries are refused: ${name}, ${strip}`, () => {
      const proof = proofOf(name);
      if (strip === "absent") delete proof.explanation;
      else proof.explanation = null;
      assert.equal(
        refusal(() => verify(proof)),
        "explanation_digest_mismatch",
      );
    });
  }
}

const VV = ["explanation", 0, "voter_verification"];
/** The rule is `proof_malformed` unless a third item names another. */
const WRONG_TYPES: [(string | number)[], unknown, string?][] = [
  [["action"], null],
  [["action"], 7],
  [["id"], ["x"]],
  [["supersedes"], 0],
  [["committer"], 1],
  [["env"], 2 ** 64],
  [["env"], true],
  [["selection"], 0],
  [["selection"], "00"],
  [["selection"], [0]],
  [["explanation"], "x"],
  [["explanation"], {}],
  [["explanation", 0], "x"],
  [["explanation", 0, "kind"], 1],
  [["explanation", 0, "participant"], 5],
  [["explanation", 0, "confidence"], "0.5"],
  [["explanation", 0, "confidence"], true],
  [["explanation", 0, "rationale_ref"], 1],
  [VV, "x"],
  [[...VV, "method"], null],
  [[...VV, "issued_at_ms"], [0]],
  [[...VV, "issued_at_ms"], "1", "explanation_digest_mismatch"],
  [[...VV, "issued_at_ms"], 1.5],
  [[...VV, "issued_at_ms"], true],
  [[...VV, "accepted_at_ms"], 2 ** 64],
  [[...VV, "accepted_at_ms"], -1],
  [[...VV, "issuer"], 0],
  [[...VV, "content_digest"], {}],
  [["gate_v2"], { body: [] }, "gate_seal_body_unknown_version"],
  [["gate_v2"], 3],
  [["signed_artifact"], 0],
];
for (const [path, value, rule = "proof_malformed"] of WRONG_TYPES) {
  test(`a value of the wrong type is refused: ${path.join(".")} = ${JSON.stringify(value)}`, () => {
    const proof = proofOf("valid");
    let at: any = proof;
    for (const key of path.slice(0, -1)) at = at[key];
    assert.equal(verify(proof).verified, true);
    at[path[path.length - 1]] = value;
    assert.equal(
      refusal(() => verify(proof)),
      rule,
    );
  });
}

for (const proof of [null, [], "x", 0, undefined, { commitment: { id: 1, explanation_digest: [0] } }]) {
  test(`a proof that is not a record is refused: ${JSON.stringify(proof)}`, () => {
    assert.equal(
      refusal(() => verify(proof)),
      "proof_malformed",
    );
  });
}

for (const field of ["namespace", "tenant"] as const) {
  test(`text that is not valid Unicode is refused in the person's ${field}`, () => {
    const { gate, c } = routeInputs();
    const [entry] = c.explanation;
    const voter_verification = { ...entry.voter_verification!, [field]: "a\ud800b" };
    const explanation = [{ ...entry, voter_verification }];
    assert.equal(
      routeRule(() => seam.checkPersonRoute(gate, { ...c, explanation }, DECISION)),
      "person_decision_content_mismatch",
    );
  });
}

test("a proof is read from its text or its bytes, and says the same", () => {
  const proof = proofOf("valid");
  const text = JSON.stringify(proof);
  const report = verify(proof);
  assert.deepEqual(verify(text), report);
  assert.deepEqual(verify(` \n${text}\t`), report);
  assert.deepEqual(verify(new TextEncoder().encode(text)), report);
  for (const bad of [
    `{"id":"x",${text.slice(1)}`,
    `{"\\u0069d":"x",${text.slice(1)}`,
    `${text}x`,
    `\ufeff${text}`,
    text.replaceAll('"', "'"),
    `{"x":"\\ud800",${text.slice(1)}`,
    `{"x":1e999,${text.slice(1)}`,
    `{"x":NaN,${text.slice(1)}`,
    `{"x":01,${text.slice(1)}`,
    `{"x":[1,],${text.slice(1)}`,
    new Uint8Array([...new TextEncoder().encode(text), 0xff]),
  ])
    assert.equal(
      refusal(() => verify(bad)),
      "proof_malformed",
    );
});

test("a proof nests to 127 levels and no further", () => {
  const text = JSON.stringify(proofOf("valid"));
  const nested = (levels: number) => `{"x":${"[".repeat(levels - 1)}${"]".repeat(levels - 1)},${text.slice(1)}`;
  assert.equal(verify(nested(127)).verified, true);
  for (const levels of [128, 5000, 1_000_000])
    assert.equal(
      refusal(() => verify(nested(levels))),
      "proof_malformed",
      String(levels),
    );
});

test("a parsed number that may be rounded is refused, and a bigint is not", () => {
  const at = (v: unknown) => {
    const proof = proofOf("valid");
    proof.explanation[0].voter_verification.accepted_at_ms = v;
    return refusal(() => verify(proof));
  };
  const own = proofOf("valid").explanation[0].voter_verification.accepted_at_ms as number;
  assert.equal(at(BigInt(own)), "accepted");
  assert.equal(at(String(own)), "accepted");
  for (const v of [2 ** 53, -0, NaN, Infinity, own + 0.5, 2n ** 64n, -1n, `0${own}`, `+${own}`, ""])
    assert.equal(at(v), "proof_malformed", String(v));
});

test("a clock that is not a number accepts no token", () => {
  const proof = proofOf("valid");
  assert.equal(verify(proof).verified, true);
  for (const nowS of [NaN, Infinity, -Infinity])
    assert.equal(
      refusal(() => verify(proof, { nowS })),
      "proof_malformed",
    );
});
