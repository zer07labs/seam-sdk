// The order of a one-call decision's votes. Twin of python/tests/test_one_shot.py.

import { test } from "node:test";
import assert from "node:assert/strict";
import { type UnsignedVote, orderOneCallVotes } from "../src/index.js";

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
