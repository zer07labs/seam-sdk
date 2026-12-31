// The shared examples of `conformance/votes/vectors.json`: enrolments, votes, a person's decisions and whole
// records, signed with Ed25519 and with P-256 keys. The Rust, Go, Python, Java and Kotlin readers replay the
// same file, so one example has one answer in all of them. Twin of python/tests/test_shared_votes.py.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  commitmentVotersFailure,
  selectionBlockDigest,
  verifyCommitmentVoters,
  verifyEnrollPop,
  verifySelection,
  voteContentDigest,
  voteStatementDigest,
  type SelectionBlock,
} from "../src/crypto.js";
import { GateCase, GateUnit } from "../src/lifecycle.js";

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
  ...([...VOTES.votes, ...VOTES.votes_v2] as Row[]).map((c) => record(`vote:${c.name}`, c, c.target, c.entry, c.target.session_id)),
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

const stated = (k: Row) => ({
  gateCase: k.gate_case ? { domain: k.gate_case.domain as string, caseJson: unhex(k.gate_case.case_json_hex) } : null,
  unit: k.unit ? { businessEventId: k.unit.business_event_id, unitRef: k.unit.unit_ref } : null,
});
const statementHex = (k: Row) => {
  const { gateCase, unit } = stated(k);
  return Buffer.from(voteStatementDigest(gateCase, unit)).toString("hex");
};

for (const c of [...VOTES.votes, ...VOTES.votes_v2] as Row[]) {
  test(`shared example vote:${c.name}: what the vote is about is rebuilt`, () => {
    const k = c.content;
    const got = voteContentDigest(
      k.mode,
      k.proposal_id,
      k.content,
      k.participants,
      k.on_behalf_of,
      k.context.map((x: Row) => ({ ctxRef: x.ctx_ref, contentHash: x.content_hash })),
      { features: k.features, policy: k.policy ? { policyVersion: k.policy.policy_version, rulesDigest: unhex(k.policy.rules_digest_hex) } : null, ...stated(k) },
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

for (const c of VOTES.statements as Row[]) {
  test(`shared example statement:${c.name}: ${c.because}`, () => {
    if (c.because === "nothing_stated") assert.throws(() => statementHex(c), /neither/);
    else assert.equal(statementHex(c) === c.statement_digest_hex, c.answer === "good");
  });
}

test("a later call states the same exactly when the statement digest is the same", () => {
  // Where the open stated nothing, the answer hangs on the votes that are there: the runtime's to say.
  const sessions = (VOTES.sessions as Row[]).filter((c) => c.open.gate_case || c.open.unit);
  assert.ok(sessions.length > 0);
  for (const c of sessions) {
    const later = c.later_call.gate_case || c.later_call.unit ? statementHex(c.later_call) : null;
    assert.equal(statementHex(c.open) === later, c.answer === "good", c.name);
  }
});

test("the checked helpers state the same, and a unit without a member is refused", () => {
  const gateCase = new GateCase("refunds", { amount: 120 });
  assert.deepEqual(
    voteStatementDigest(gateCase, GateUnit.businessEvent("r-17")),
    voteStatementDigest({ domain: "refunds", caseJson: gateCase.caseJson }, { businessEventId: "r-17" }),
  );
  assert.throws(() => voteStatementDigest(gateCase, {}), /exactly one/);
});

for (const c of VOTES.selections as Row[]) {
  test(`shared example selection:${c.name}: ${c.because}`, () => {
    const { rules_digest_hex, statement_digest_hex, ...rest } = c.block;
    const block = {
      ...rest,
      rules_digest: unhex(rules_digest_hex),
      statement_digest: statement_digest_hex === null ? null : unhex(statement_digest_hex),
    } as SelectionBlock;
    const entries = (c.entries as Row[]).map((e) => {
      const vv = e.voter_verification;
      return vv ? { ...e, voter_verification: { ...vv, content_digest: unhex(vv.content_digest_hex) } } : e;
    }) as any[];
    const sealed = () => Buffer.from(selectionBlockDigest(block)).toString("hex") === c.selection_digest_hex;
    const checked = () => verifySelection(block, entries, "Release the held payment").result;
    switch (c.because) {
      case "verifies":
        return assert.deepEqual([sealed(), checked()], [true, "verified"]);
      case "selection_digest_does_not_match":
        return assert.deepEqual([sealed(), checked()], [false, "verified"]);
      case "vote_is_for_another_content":
        return assert.deepEqual([sealed(), checked()], [true, "selection_content_link_mismatch"]);
      case "layout_does_not_fit":
        // The version byte is in the sealed bytes, which this SDK does not read; as fields the block has one layout.
        return assert.equal(Number(c.trailer_body_hex.slice(8, 10)) === 2, block.statement_digest === null);
      case "statement_digest_not_32_bytes":
        assert.throws(checked, /statement_digest_not_32/);
        return assert.throws(sealed, /statement_digest_not_32/);
      case "nothing_stated":
        assert.throws(checked, /statement_of_nothing/);
        return assert.throws(sealed, /statement_of_nothing/);
      default:
        assert.fail(`no word for ${c.because}`);
    }
  });
}
