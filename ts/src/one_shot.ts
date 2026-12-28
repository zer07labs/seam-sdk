// The order of the votes of a one-call decision (`SeamClient.runDecision`).
//
// In one call, what every voter signs is the FIRST vote's value: it is the content of all their proofs
// (`voteContentDigest`). The runtime therefore refuses the call when the first vote is not the verdict.
// Reordering signed votes cannot repair that, so the order is chosen before anyone signs.

const VERDICTS = ["APPROVE", "REJECT", "ABSTAIN"];

/** One vote before it is signed. */
export type UnsignedVote = readonly [agent: string, value: string] | readonly [agent: string, value: string, reason: string];

/** `votes` with the first vote for the verdict moved to the front; the others keep their order. Each
 * voter signs over `result[0][1]`; add each proof as the fourth element, `[agent, value, reason, proof]`, and
 * send them in this order.
 *
 * The verdict is `APPROVE` when anyone approves, else `REJECT` when anyone rejects, else `ABSTAIN`. Whether the
 * policy then allows it (a split, an abstention) stays the runtime's answer: no order changes a `policy denied`.
 *
 * Throws `RangeError` for a vote that already carries a proof, because its signature names another first vote,
 * and for a value that is not exactly one of the three words. Twin of Python `order_one_call_votes`. */
export function orderOneCallVotes(votes: readonly UnsignedVote[]): UnsignedVote[] {
  const out = [...votes];
  let lead = 0;
  out.forEach((vote, i) => {
    if (!Array.isArray(vote)) throw new TypeError(`votes[${i}] must be [agent, value] or [agent, value, reason]`);
    if (vote.length !== 2 && vote.length !== 3)
      throw new RangeError(`votes[${i}] must be [agent, value] or [agent, value, reason] without a proof: order first, then sign`);
    const rank = VERDICTS.indexOf(vote[1]);
    if (rank < 0) throw new RangeError(`votes[${i}]: value must be APPROVE, REJECT or ABSTAIN`);
    if (rank < VERDICTS.indexOf(out[lead]![1])) lead = i;
  });
  if (lead > 0) out.unshift(...out.splice(lead, 1));
  return out;
}
