"""The order of the votes of a one-call decision (:meth:`seam_sdk.SeamClient.run_decision`).

In one call, what every voter signs is the FIRST vote's value: it is the content of all their proofs
(:func:`seam_sdk.vote_content_digest`). The runtime therefore refuses the call when the first vote is not
the verdict. Reordering signed votes cannot repair that, so the order is chosen before anyone signs.
"""

from __future__ import annotations

from typing import Any, Iterable, Sequence

_VERDICTS = ("APPROVE", "REJECT", "ABSTAIN")


def order_one_call_votes(votes: Iterable[Sequence[Any]]) -> list:
    """``votes`` (``(agent, value)`` or ``(agent, value, reason)``) with the first vote for the verdict moved
    to the front; the others keep their order. Each voter signs over ``result[0][1]``; add each proof
    as the fourth element, ``(agent, value, reason, proof)``, and send them in this order.

    The verdict is ``APPROVE`` when anyone approves, else ``REJECT`` when anyone rejects, else ``ABSTAIN``.
    Whether the policy then allows it (a split, an abstention) stays the runtime's answer: no order changes a
    ``policy denied``.

    Raises ``ValueError`` for a vote that already carries a proof, because its signature names another first
    vote, and for a value that is not exactly one of the three words."""
    out = list(votes)
    for i, vote in enumerate(out):
        if isinstance(vote, (str, bytes)) or not isinstance(vote, Sequence):
            raise TypeError(f"votes[{i}] must be an (agent, value[, reason]) tuple")
        if len(vote) not in (2, 3):
            raise ValueError(
                f"votes[{i}] must be (agent, value[, reason]) without a proof: order first, then sign"
            )
        if vote[1] not in _VERDICTS:
            raise ValueError(f"votes[{i}]: value must be APPROVE, REJECT or ABSTAIN")
    if out:
        lead = min(range(len(out)), key=lambda i: _VERDICTS.index(out[i][1]))
        out.insert(0, out.pop(lead))
    return out
