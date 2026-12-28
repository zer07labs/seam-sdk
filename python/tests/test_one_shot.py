"""The order of a one-call decision's votes, and that the demo signer signs in that order."""

from __future__ import annotations

import pytest
from demo_voters import DECISION_MODE, DEMO_NAMESPACE, DEMO_TENANT, DemoVotingClient

from seam_sdk import (
    SeamClient,
    VoterPop,
    VoterPopTarget,
    order_one_call_votes,
    verify_voter_pop,
    vote_content_digest,
)

# The runtime's verdict per set of votes (RT-1.5), every order of which must lead with that verdict.
TABLE = [
    (["APPROVE", "APPROVE"], "APPROVE"),
    (["APPROVE", "REJECT"], "APPROVE"),
    (["REJECT", "APPROVE"], "APPROVE"),
    (["ABSTAIN", "APPROVE"], "APPROVE"),
    (["APPROVE", "ABSTAIN"], "APPROVE"),
    (["REJECT", "APPROVE", "APPROVE"], "APPROVE"),
    (["REJECT", "REJECT"], "REJECT"),
    (["REJECT", "ABSTAIN"], "REJECT"),
    (["ABSTAIN", "REJECT"], "REJECT"),
    (["ABSTAIN", "ABSTAIN"], "ABSTAIN"),
]


@pytest.mark.parametrize("values, verdict", TABLE, ids=lambda x: str(x))
def test_the_first_vote_is_the_verdict(values, verdict):
    votes = [(f"v{i}", value) for i, value in enumerate(values)]
    got = order_one_call_votes(votes)
    lead = votes[values.index(verdict)]
    assert got == [lead, *(v for v in votes if v is not lead)]


def test_reasons_travel_and_the_input_stays_as_it_was():
    votes = [("a", "ABSTAIN", "away"), ("b", "REJECT"), ("c", "APPROVE", "fine")]
    before = list(votes)
    assert order_one_call_votes(votes) == [votes[2], votes[0], votes[1]]
    assert votes == before
    assert order_one_call_votes([]) == []


def test_a_signed_vote_and_an_unknown_value_are_refused():
    with pytest.raises(ValueError, match="order first, then sign"):
        order_one_call_votes([("a", "REJECT"), ("b", "APPROVE", "", object())])
    with pytest.raises(ValueError, match="APPROVE, REJECT or ABSTAIN"):
        order_one_call_votes([("a", "approve")])
    with pytest.raises(TypeError):
        order_one_call_votes(["ab"])


def test_every_signature_is_over_the_verdict(monkeypatch):
    issuer = "aid:pubkey:ed25519:" + "A" * 43
    sent = {}
    monkeypatch.setattr(DemoVotingClient, "_issuer", lambda self: issuer)
    monkeypatch.setattr(
        SeamClient, "run_decision", lambda self, *a, **k: sent.update(votes=a[3])
    )
    client = DemoVotingClient.__new__(DemoVotingClient)
    client.run_decision(
        None, "s-1", ["a", "b"], [("a", "REJECT", "no"), ("b", "APPROVE")]
    )
    assert [v[:3] for v in sent["votes"]] == [
        ("b", "APPROVE", ""),
        ("a", "REJECT", "no"),
    ]
    digest = vote_content_digest(DECISION_MODE, "p1", "APPROVE", ["a", "b"], [])
    target = VoterPopTarget(
        issuer=issuer,
        tenant=DEMO_TENANT,
        namespace=DEMO_NAMESPACE,
        session_id="s-1",
        opened_at_millis=0,
    )
    for agent, value, reason, pop in sent["votes"]:
        assert isinstance(pop, VoterPop)
        entry = {
            "kind": "vote",
            "participant": agent,
            "proposal_id": "p1",
            "value": value,
            "reason": reason,
        }
        assert verify_voter_pop(
            target,
            pop.voter_aid,
            digest,
            pop.issued_at_ms,
            pop.expires_at_ms,
            entry,
            pop.signature,
        )
