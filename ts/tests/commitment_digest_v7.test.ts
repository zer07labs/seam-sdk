// The v7 commitment digest, replayed from the runtime's own vectors. A v7 record is a flow record that
// carries a version-2 or version-3 Gate seal body: it hashes under its own domain, and three fields are
// written differently from v6 (4 `supersedes`, 6 `trust_basis`, 10 the Gate block).

import { strict as assert } from "node:assert";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import * as reader from "../src/commitment_reader.js";
import * as seam from "../src/index.js";

const load = (name: string): any =>
  JSON.parse(readFileSync(new URL(`../../conformance/${name}`, import.meta.url), "utf8"));
const VEC = load("v7/commitment_digest_v7_vector.json");
const SIGNED = load("v7/commitment_digest_v7_signed_vector.json");
const RECORDS = load("v7/person_decision_records.json");

const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");

/** One vector case as the served commitment it describes. */
const commitmentOf = (c: any): seam.Commitment => ({
  ...c.commitment,
  explanation_digest: c.explanation_digest,
  selection_digest: c.selection_digest,
  governing_doc_sha256: c.governing_doc_sha256,
  env: c.env,
  ...(c.gate_body ? { gate_v2: c.gate_body } : { gate_digest_v2: c.gate_digest_v2 }),
});

/** The rule a call refuses with, or null when it refuses nothing. */
const ruleOf = (f: () => unknown): string | null => {
  try {
    f();
    return null;
  } catch (e) {
    if (e instanceof seam.CommitmentRefusedError) return e.rule;
    throw e;
  }
};

const GATED = VEC.cases.find((c: any) => c.gate_body && c.env);
const project = (changes: Record<string, unknown>) =>
  seam.commitmentDigestUnder("v7", { ...commitmentOf(GATED), ...changes } as seam.Commitment);

test("the vector file has every case, and names the domains this SDK uses", () => {
  assert.deepEqual(
    [VEC.cases.length, VEC.negatives.length, VEC.statement_selection.length],
    [9, 4, 5],
  );
  assert.equal(seam.COMMITMENT_DIGEST_DOMAIN_V7, VEC.commitment_digest_domain);
  assert.equal(VEC.gate_digest_domain, "seam-gate-digest:v2");
});

for (const c of VEC.cases) {
  test(`v7 digest recomputes: ${c.name}`, () => {
    const commitment = commitmentOf(c);
    assert.equal(hex(reader.v7Field4(commitment.supersedes)), c.field_4);
    assert.equal(
      hex(reader.v7Field6(commitment.trust_basis ?? "", commitment.committer ?? "")),
      c.field_6,
    );
    if (c.gate_body) {
      assert.equal(hex(seam.gateDigestV2(Buffer.from(c.gate_body, "hex"))), c.gate_digest_v2);
    }
    assert.equal(seam.seamCommitmentDigestV7(commitment), c.commitment_digest);
  });
}

test("a hash-only holder gets the same digest from the Gate digest alone", () => {
  const { gate_v2: _body, ...rest } = commitmentOf(GATED);
  assert.equal(
    seam.seamCommitmentDigestV7({ ...rest, gate_digest_v2: GATED.gate_digest_v2 }),
    GATED.commitment_digest,
  );
  assert.throws(
    () => seam.seamCommitmentDigestV7({ ...commitmentOf(GATED), gate_digest_v2: GATED.gate_digest_v2 }),
    /exclusive/,
  );
});

for (const n of VEC.negatives) {
  test(`v7 refuses: ${n.name}`, () => {
    const commitment = {
      ...n.commitment,
      governing_doc_sha256: n.governing_doc_sha256,
      env: n.env,
    } as seam.Commitment;
    assert.equal(ruleOf(() => seam.seamCommitmentDigestV7(commitment)), n.rule);
  });
}

for (const s of VEC.statement_selection) {
  test(`the signed statement picks the version: ${s.name}`, () => {
    const select = () =>
      s.ext === undefined ? seam.selectCommitmentVersionFromStatement(s.statement) : seam.selectCommitmentVersion(s.ext);
    // The frozen v7 file uses v8 as its unknown domain. It now names a version, and still not v7.
    if (s.name === "domain_v8") assert.equal(select(), "v8");
    else if (s.expect === "refused") assert.equal(ruleOf(select), s.rule);
    else assert.equal(select(), s.expect);
  });
}

test("a version-1 Gate body is refused under v7", () => {
  const v1 = `01${GATED.gate_body.slice(2)}`;
  assert.equal(
    ruleOf(() => seam.seamCommitmentDigestV7({ ...commitmentOf(GATED), gate_v2: v1 })),
    "v7_refuses_gate_body_v1",
  );
});

test("a served v7 commitment recomputes the published digest", () => {
  assert.equal(project({}), GATED.commitment_digest);
});

const PROJECTION_REFUSALS: [string, Record<string, unknown>, string][] = [
  ["the Gate body is missing", { gate_v2: null }, "v7_gate_v2_missing"],
  ["both Gate members are present", { gate_body: [1] }, "gate_v1_and_v2"],
  ["only the version-1 member is present", { gate_v2: null, gate_body: [1] }, "v7_refuses_gate_body_v1"],
  ["the environment is missing", { env: null }, "v7_env_missing"],
  ["the environment is unknown", { env: "prod" }, "env_not_sandbox_or_live"],
  ["the Gate body names an unknown version", { gate_v2: `04${"00".repeat(30)}` }, "gate_seal_body_unknown_version"],
  ["trailer bytes are present", { trailers: new Uint8Array([0x0a, 1, 0x78]) }, "v7_trailers_not_read"],
];
for (const [name, changes, rule] of PROJECTION_REFUSALS) {
  test(`a served v7 commitment is refused when ${name}`, () => {
    assert.equal(ruleOf(() => project(changes)), rule);
  });
}

test("v5 and v6 refuse a version-2 Gate body", () => {
  for (const version of ["v5", "v6"] as const) {
    assert.equal(
      ruleOf(() => reader.tctCommitmentDigest(version, commitmentOf(GATED))),
      "gate_body_v2_outside_v7",
      version,
    );
  }
});

test("a person-decided seal is refused until the signed person entry is checked", () => {
  const valid = RECORDS.cases.find((c: any) => c.name === "valid").proof;
  assert.equal(
    ruleOf(() => seam.commitmentDigestUnder("v7", valid)),
    "seal_person_decided_unchecked",
  );
});

// After every vector token was signed (their `iat` is before it) and before any expires.
const NOW_S = 1_800_000_000;

test("the signed vector file has every case", () => {
  assert.deepEqual([SIGNED.v6_reexpressed.length, SIGNED.v7_signed.length], [3, 5]);
});

for (const c of SIGNED.v7_signed) {
  test(`a signed v7 token names its version, decision and digest: ${c.name}`, () => {
    const { statement, iat, jti } = reader.tctEnvelope(SIGNED.issuer_aid, c.signed_artifact, NOW_S);
    assert.equal(seam.selectCommitmentVersion(JSON.stringify({ [seam.COMMITMENT_EXT_KEY]: statement })), "v7");
    assert.equal(iat, BigInt(Math.floor(c.seal_ms / 1000)));
    assert.equal(jti, seam.tctJti(c.decision_id, c.seal_ms));
    assert.ok(reader.namesDecision(c.decision_id, iat, jti));
    assert.ok(!reader.namesDecision(`${c.decision_id}x`, iat, jti));
    const digest = statement.commitment_digest as string;
    assert.ok(Buffer.from(c.record_v7, "hex").includes(Buffer.from(digest, "utf8")));
  });
}

for (const c of SIGNED.v6_reexpressed) {
  test(`a v6 token stays v6: ${c.name}`, () => {
    const { statement } = reader.tctEnvelope(SIGNED.issuer_aid, c.signed_artifact, NOW_S);
    assert.equal(seam.selectCommitmentVersion(JSON.stringify({ [seam.COMMITMENT_EXT_KEY]: statement })), "v6");
  });
}

test("a token is refused under another issuer", () => {
  assert.equal(
    ruleOf(() => reader.tctEnvelope(RECORDS.issuer_aid, SIGNED.v7_signed[0].signed_artifact, NOW_S)),
    "seal_key_cert_unverified",
  );
});

test("the envelope check gives the same answer as verifyTct on the expiry vectors", () => {
  const exp = load("tct_exp_extended.json");
  for (const c of exp.cases) {
    let accepted = true;
    try {
      reader.tctEnvelope(exp.issuer_aid, c.jws, c.now_s);
    } catch {
      accepted = false;
    }
    assert.equal(accepted, seam.verifyTct(exp.issuer_aid, c.jws, exp.commitment, c.now_s), c.name);
    assert.equal(accepted, c.expect, c.name);
  }
});

// Only v7 carries `gate_v2` and `env`. Ignoring one under another version would digest a different record.
const plain: seam.Commitment = {
  id: "c",
  action: "pay",
  authority: "treasury",
  supersedes: null,
  auth_method: "pinned-key",
  trust_basis: "attested",
  committer: "",
  explanation: [],
};
for (const version of ["v5", "v6"] as const) {
  test(`a ${version} digest refuses the members only v7 carries`, () => {
    assert.match(seam.commitmentDigestUnder(version, plain), /^[0-9a-f]{64}$/);
    assert.equal(
      ruleOf(() => seam.commitmentDigestUnder(version, { ...plain, gate_v2: [1] })),
      "gate_body_v2_outside_v7",
    );
    for (const [member, rule] of [
      [{ env: "live" }, "v5_refuses_env"],
      [{ gate_body: [1] }, "v5_refuses_gate_block"],
    ] as const) {
      const digest = () => seam.commitmentDigestUnder(version, { ...plain, ...member });
      if (version === "v5") assert.equal(ruleOf(digest), rule);
      // v6 has both fields, but takes them as its own argument or from the trailers.
      else assert.throws(digest, /not as commitment members/);
    }
  });
}
