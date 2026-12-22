// `verifyTct` and the client's `verifyDecision` over v7 records. A person-decided record verifies only
// when it is bound to its decision, and no served field can be edited or dropped.

import { strict as assert } from "node:assert";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { ExplanationKind, VoterVerification } from "../gen/seam/api/v1/seam_pb.js";
import {
  type Commitment,
  parseDecisionId,
  SeamClient,
  selectionBody,
  selectionDigest,
  verifyTct,
  type VerifyTctOptions,
} from "../src/index.js";
import {
  CASES,
  commitmentOf,
  DECISION,
  ISSUER,
  NOW_S,
  OTHER,
  proofOf,
  type Row,
  SEAL_MS,
  tokenOf,
} from "./person_records.js";

const BOUND: VerifyTctOptions = { decisionId: DECISION, sealedAtMs: SEAL_MS };

const check = (proof: Row, edits: Partial<Commitment> = {}, opts: VerifyTctOptions = BOUND) =>
  verifyTct(ISSUER, tokenOf(proof), { ...commitmentOf(proof), ...edits }, NOW_S, opts);

for (const c of CASES) {
  test(`verifyTct reads the record as the runtime does: ${c.name}`, () => {
    assert.equal(check(proofOf("valid")), true);
    assert.equal(check(c.proof), c.expect.verified);
  });
}

test("a person-decided record needs its own decision id and seal time", () => {
  const proof = proofOf("valid");
  assert.equal(check(proof), true);
  assert.equal(check(proof, {}, {}), false);
  assert.equal(check(proof, {}, { decisionId: OTHER, sealedAtMs: SEAL_MS }), false);
  assert.equal(check(proof, {}, { decisionId: DECISION, sealedAtMs: SEAL_MS + 1 }), false);
  assert.equal(check(proof, {}, { decisionId: DECISION }), false);
  assert.equal(check(proof, {}, { sealedAtMs: SEAL_MS }), false);
});

test("a tenant and session that disagree with the decision id are refused", () => {
  const { tenant, sessionId } = parseDecisionId(DECISION);
  const own = [tenant, sessionId] as [string, string];
  for (const name of ["valid", "gate_disagrees_route_null"]) {
    const proof = proofOf(name);
    assert.equal(check(proof, {}, { ...BOUND, decision: own }), true, name);
    assert.equal(check(proof, {}, { ...BOUND, decision: ["other", "session"] }), false, name);
  }
});

const EDITS: [string, Partial<Commitment>][] = [
  ["the action is edited", { action: "tampered" }],
  ["the Gate body is missing", { gate_v2: null }],
  ["the environment is missing", { env: null }],
  ["the environment is edited", { env: "sandbox2" }],
  ["the entries are null", { explanation: null }],
  ["the entries are absent", { explanation: undefined }],
  ["the entries are empty", { explanation: [] }],
  ["a version-1 Gate body stands beside it", { gate_body: [1] }],
  ["trailer bytes stand beside it", { trailers: new Uint8Array([0x0a, 1, 0x78]) }],
];
for (const [name, edits] of EDITS) {
  test(`verifyTct refuses a v7 record when ${name}`, () => {
    const proof = proofOf("valid");
    assert.equal(check(proof), true);
    assert.equal(check(proof, edits), false);
  });
}

test("a record with stripped entries is refused when nobody asks about a person", () => {
  const proof = proofOf("entry_on_gate_disagrees");
  for (const explanation of [null, undefined, []]) {
    assert.equal(check(proof, { explanation }), false);
    assert.equal(check(proof, { explanation }, {}), false);
  }
});

// ── the client ──────────────────────────────────────────────────────────────────────────────────────

const bytes = (v: number[] | undefined) => Uint8Array.from(v ?? []);

/** A record as the runtime's response carries it. */
const response = (proof: Row): Row => ({
  issuerAid: ISSUER,
  commitment: {
    id: proof.id,
    action: proof.action,
    authority: proof.authority,
    authMethod: proof.auth_method,
    trustBasis: proof.trust_basis,
    committer: proof.committer,
    supersedes: proof.supersedes ?? undefined,
    signedArtifact: bytes(proof.signed_artifact),
    explanationDigest: bytes(proof.explanation_digest),
    governingDocSha256: proof.governing_doc_sha256 && bytes(proof.governing_doc_sha256),
    env: proof.env ?? undefined,
    gateV2: proof.gate_v2 && { body: bytes(proof.gate_v2) },
    explanation: proof.explanation.map((e: Row) => ({
      kind: ExplanationKind[e.kind.toUpperCase() as keyof typeof ExplanationKind],
      participant: e.participant ?? "",
      proposalId: e.proposal_id ?? "",
      value: e.value ?? "",
      reason: e.reason ?? "",
      confidence: e.confidence ?? undefined,
      rationaleRef: e.rationale_ref ?? undefined,
      voterVerification: e.voter_verification && {
        method: VoterVerification[
          e.voter_verification.method.toUpperCase() as keyof typeof VoterVerification
        ],
        principal: e.voter_verification.principal,
        contentDigest: bytes(e.voter_verification.content_digest),
        issuedAtMs: BigInt(e.voter_verification.issued_at_ms ?? 0),
        expiresAtMs: BigInt(e.voter_verification.expires_at_ms ?? 0),
        signature: bytes(e.voter_verification.signature),
        signerCertificate: bytes(e.voter_verification.signer_certificate),
        tenant: e.voter_verification.tenant,
        namespace: e.voter_verification.namespace,
        sessionId: e.voter_verification.session_id,
        openedAtMillis: BigInt(e.voter_verification.opened_at_millis ?? 0),
        issuer: e.voter_verification.issuer ?? "",
        audience: e.voter_verification.audience ?? "",
        acceptedAtMs: BigInt(e.voter_verification.accepted_at_ms ?? 0),
      },
    })),
  },
});

/** What the client answers when the runtime serves `proof` for `decisionId`, at the seal's own time. */
async function served(proof: Row, decisionId: string, sealedAtMs?: number): Promise<boolean> {
  const client = SeamClient.connect("http://127.0.0.1:1");
  (client as any).getCommitmentProof = async () => response(proof);
  const now = Date.now;
  Date.now = () => NOW_S * 1000;
  try {
    return await client.verifyDecision(decisionId, ISSUER, sealedAtMs === undefined ? {} : { sealedAtMs });
  } finally {
    Date.now = now;
  }
}

for (const c of CASES) {
  test(`the client reads the record as the runtime does: ${c.name}`, async () => {
    assert.equal(await served(proofOf("valid"), DECISION, SEAL_MS), true);
    assert.equal(await served(proofOf("valid"), DECISION), true);
    assert.equal(await served(c.proof, DECISION, SEAL_MS), c.expect.verified);
    assert.equal(await served(c.proof, DECISION), c.expect.verified, "without a seal time");
  });
}

test("the client refuses a v7 record served with v8 items or a requester, as the proof reader does", async () => {
  const client = SeamClient.connect("http://127.0.0.1:1");
  const now = Date.now;
  Date.now = () => NOW_S * 1000;
  try {
    const good = response(proofOf("valid"));
    const digest = new Uint8Array(32).fill(9);
    for (const [name, extra] of [
      ["neither", {}],
      ["items", { items: { digest, criticalTypes: [] } }],
      ["requester", { requester: { digest } }],
    ] as const) {
      (client as any).getCommitmentProof = async () => ({ ...good, commitment: { ...good.commitment, ...extra } });
      assert.equal(await client.verifyDecision(DECISION, ISSUER, { sealedAtMs: SEAL_MS }), name === "neither", name);
    }
  } finally {
    Date.now = now;
  }
});

test("the client refuses a record sealed for another decision", async () => {
  for (const name of ["valid", "gate_disagrees_route_null"]) {
    assert.equal(await served(proofOf(name), DECISION, SEAL_MS), true, name);
    assert.equal(await served(proofOf(name), DECISION), true, name);
    assert.equal(await served(proofOf(name), OTHER, SEAL_MS), false, name);
    assert.equal(await served(proofOf(name), OTHER), false, `${name}, without a seal time`);
  }
});

test("the client refuses a person-decided record whose Gate body was dropped", async () => {
  const proof = proofOf("valid");
  assert.equal(await served(proof, DECISION, SEAL_MS), true);
  assert.equal(await served(proof, DECISION), true);
  delete proof.gate_v2;
  assert.equal(await served(proof, DECISION, SEAL_MS), false);
  assert.equal(await served(proof, DECISION), false);
});

// ── the env and selection rules, through every entry point ──────────────────────────────────────────

const SHARED: Row = JSON.parse(
  readFileSync(new URL("../../conformance/v7/commitment_proof_cases.json", import.meta.url), "utf8"),
);

/** One shared case: its record with the case's members and token, and the decision it is read for. */
function shared(name: string): { proof: Row; decisionId: string } {
  const c = SHARED.cases.find((x: Row) => x.name === name);
  const proof = { ...proofOf(c.record), ...c.set, signed_artifact: [...Buffer.from(c.token)] };
  return { proof, decisionId: c.decision_id ?? SHARED.defaults.decision_id };
}

for (const [name, want] of [
  ["env_sandbox_sandbox_id", true],
  ["env_live_sandbox_id", false],
] as const) {
  test(`the env is the placement's in every entry point: ${name}`, async () => {
    const { proof, decisionId } = shared(name);
    assert.equal(check(proof, {}, { decisionId, sealedAtMs: SEAL_MS }), want);
    assert.equal(await served(proof, decisionId), want);
    assert.equal(await served(proof, decisionId, SEAL_MS), want);
  });
}

test("a selection digest without its block is refused", () => {
  const { proof, decisionId } = shared("selection_object");
  const opts = { decisionId, sealedAtMs: SEAL_MS };
  const selection_digest = selectionDigest(selectionBody(commitmentOf(proof).selection!));
  assert.equal(check(proof, {}, opts), true);
  assert.equal(check(proof, { selection: null, selection_digest }, opts), false);
  assert.equal(check(proof, { selection: null, selection_digest }, {}), false);
});
