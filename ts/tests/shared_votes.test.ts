// The shared examples of `conformance/votes/vectors.json`: enrolments, votes, a person's decisions and whole
// records, signed with Ed25519 and with P-256 keys. The Rust, Go, Python, Java and Kotlin readers replay the
// same file, so one example has one answer in all of them. Twin of python/tests/test_shared_votes.py.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { commitmentVotersFailure, verifyCommitmentVoters, verifyEnrollPop, voteContentDigest } from "../src/crypto.js";

type Row = Record<string, any>;
const VOTES = JSON.parse(readFileSync(new URL("../../conformance/votes/vectors.json", import.meta.url), "utf8")) as Row;
const unhex = (h: string) => new Uint8Array(Buffer.from(h, "hex"));

const FAILURE: Record<string, string | null> = {
  verifies: null,
  signature_not_low_s: "BadSignature",
  signature_not_64_bytes: "BadSignature",
  signature_does_not_verify: "BadSignature",
  outside_its_time: "Malformed",
  session_is_not_the_decisions: "WrongDecision",
  addressed_elsewhere: "WrongIssuer",
  one_key_two_spellings: "KeyInTwoSpellings",
  one_key_two_participants: "KeyOfTwoParticipants",
};

interface Case {
  name: string;
  because: string;
  entries: any[];
  issuer: string;
  decision: [string, string];
}

function record(name: string, c: Row, address: Row, entry: Row, session: string): Case {
  const voter_verification = {
    method: "pop",
    principal: c.pop.voter_aid,
    content_digest: unhex(c.content_digest_hex),
    issued_at_ms: c.pop.issued_at_ms,
    expires_at_ms: c.pop.expires_at_ms,
    signature: unhex(c.signature_hex),
    signer_certificate: new Uint8Array(0),
    accepted_at_ms: c.now_ms,
    ...address,
  };
  return { name, because: c.because, entries: [{ ...entry, voter_verification }], issuer: address.issuer, decision: [address.tenant, session] };
}

const CASES: Case[] = [
  ...(VOTES.votes as Row[]).map((c) => record(`vote:${c.name}`, c, c.target, c.entry, c.target.session_id)),
  ...(VOTES.person_decisions as Row[]).map((c) =>
    record(
      `person:${c.name}`,
      c,
      { ...c.address, tenant: c.content.tenant, namespace: c.content.namespace },
      { kind: "person_decision", participant: c.participant, proposal_id: "", value: c.content.action, reason: c.decision_reason },
      c.content.decision_id.split(":").at(-1),
    ),
  ),
  ...(VOTES.records as Row[]).map((c) => ({
    name: `record:${c.name}`,
    because: c.because,
    issuer: c.issuer,
    decision: [c.tenant, c.session_id] as [string, string],
    entries: (c.entries as Row[]).map((e) => {
      const { content_digest_hex, signature_hex, signer_certificate_hex, ...vv } = e.voter_verification;
      return {
        ...e,
        voter_verification: {
          ...vv,
          content_digest: unhex(content_digest_hex),
          signature: unhex(signature_hex),
          signer_certificate: unhex(signer_certificate_hex),
        },
      };
    }),
  })),
];

for (const c of CASES) {
  test(`shared example ${c.name}: ${c.because}`, () => {
    assert.ok(c.because in FAILURE, `no word for ${c.because}`);
    assert.equal(commitmentVotersFailure(c.entries, c.issuer, c.decision, { personReader: true }), FAILURE[c.because]);
    assert.equal(verifyCommitmentVoters(c.entries, c.issuer, c.decision, { personReader: true }), c.because === "verifies");
  });
}

test("a bad signature comes before the spelling, and a short spelling alone is good", () => {
  const c = CASES.find((x) => x.name === "record:one-key-two-spellings-two-people")!;
  const [long, short] = c.entries;
  const forged = { ...short, voter_verification: { ...short.voter_verification, signature: long.voter_verification.signature } };
  const failure = (entries: any[]) => commitmentVotersFailure(entries, c.issuer, c.decision, { personReader: true });
  assert.equal(failure([long, forged]), "BadSignature");
  assert.equal(failure([short]), null);
});

for (const c of VOTES.votes as Row[]) {
  test(`shared example vote:${c.name}: what the vote is about is rebuilt`, () => {
    const k = c.content;
    const got = voteContentDigest(
      k.mode,
      k.proposal_id,
      k.content,
      k.participants,
      k.on_behalf_of,
      k.context.map((x: Row) => ({ ctxRef: x.ctx_ref, contentHash: x.content_hash })),
      { features: k.features, policy: k.policy ? { policyVersion: k.policy.policy_version, rulesDigest: unhex(k.policy.rules_digest_hex) } : null },
    );
    assert.equal(Buffer.from(got).toString("hex"), c.content_digest_hex);
  });
}

for (const c of VOTES.enrolments as Row[]) {
  test(`shared example enrolment:${c.name}: ${c.because}`, () => {
    const fields = {
      subjectAid: c.subject_aid,
      tenant: c.tenant,
      namespace: c.namespace,
      participantId: c.participant_id,
      issuedAtMs: c.issued_at_ms,
      nonce: c.nonce,
    };
    // Who signed what; how old a proof may be is the runtime's to say.
    assert.equal(verifyEnrollPop(fields, unhex(c.signature_hex)), ["verifies", "outside_its_time"].includes(c.because));
  });
}
