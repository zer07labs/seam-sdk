// The order of a one-call decision's votes. Twin of python/tests/test_one_shot.py.

import { test } from "node:test";
import assert from "node:assert/strict";
import {
  type UnsignedVote,
  SeamClient,
  newSessionId,
  orderOneCallVotes,
  type signVoterPop,
  verifyVoterPop,
  voteContentDigest,
} from "../src/index.js";
import { DECISION_MODE, DEMO_NAMESPACE, DEMO_TENANT, demoVoting } from "./demo_voters.js";

// The runtime's verdict per set of votes (RT-1.5), every order of which must lead with that verdict.
const TABLE: [string[], string][] = [
  [["APPROVE", "APPROVE"], "APPROVE"],
  [["APPROVE", "REJECT"], "APPROVE"],
  [["REJECT", "APPROVE"], "APPROVE"],
  [["ABSTAIN", "APPROVE"], "APPROVE"],
  [["APPROVE", "ABSTAIN"], "APPROVE"],
  [["REJECT", "APPROVE", "APPROVE"], "APPROVE"],
  [["REJECT", "REJECT"], "REJECT"],
  [["REJECT", "ABSTAIN"], "REJECT"],
  [["ABSTAIN", "REJECT"], "REJECT"],
  [["ABSTAIN", "ABSTAIN"], "ABSTAIN"],
];

for (const [values, verdict] of TABLE) {
  test(`the first vote is the verdict: ${values.join(", ")}`, () => {
    const votes = values.map((value, i): UnsignedVote => [`v${i}`, value]);
    const lead = votes[values.indexOf(verdict)]!;
    assert.deepEqual(orderOneCallVotes(votes), [lead, ...votes.filter((v) => v !== lead)]);
  });
}

test("reasons travel and the input stays as it was", () => {
  const votes: UnsignedVote[] = [["a", "ABSTAIN", "away"], ["b", "REJECT"], ["c", "APPROVE", "fine"]];
  const before = [...votes];
  assert.deepEqual(orderOneCallVotes(votes), [votes[2], votes[0], votes[1]]);
  assert.deepEqual(votes, before);
  assert.deepEqual(orderOneCallVotes([]), []);
});

test("a signed vote and an unknown value are refused", () => {
  const signed = ["b", "APPROVE", "", {}] as unknown as UnsignedVote;
  assert.throws(() => orderOneCallVotes([["a", "REJECT"], signed]), /order first, then sign/);
  assert.throws(() => orderOneCallVotes([["a", "approve"]]), /APPROVE, REJECT or ABSTAIN/);
});

test("the demo signer signs every vote over the verdict", async () => {
  const issuer = "aid:pubkey:ed25519:" + "A".repeat(43);
  const client = SeamClient.connect("http://127.0.0.1:1");
  let sent: (readonly [string, string, string, ReturnType<typeof signVoterPop>])[] = [];
  client.issuerAid = async () => issuer;
  client.runDecision = (async (...args: unknown[]) => {
    sent = args[3] as typeof sent;
  }) as unknown as SeamClient["runDecision"];
  const sessionId = newSessionId();
  await demoVoting(client).runDecision(undefined as never, sessionId, ["a", "b"], [["a", "REJECT", "no"], ["b", "APPROVE"]]);
  assert.deepEqual(sent.map((v) => v.slice(0, 3)), [["b", "APPROVE", ""], ["a", "REJECT", "no"]]);
  const digest = voteContentDigest(DECISION_MODE, "p1", "APPROVE", ["a", "b"], [], []);
  const target = { issuer, tenant: DEMO_TENANT, namespace: DEMO_NAMESPACE, sessionId, openedAtMillis: 0n };
  for (const [participant, value, reason, pop] of sent) {
    const entry = { kind: "vote", participant, proposalId: "p1", value, reason };
    assert.ok(verifyVoterPop(target, pop.voterAid, digest, pop.issuedAtMs, pop.expiresAtMs, entry, pop.signature), participant);
  }
});
