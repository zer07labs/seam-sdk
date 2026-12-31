"""``items=``: what a decision is about, sent as given on every attempt."""

from __future__ import annotations

import pytest

from seam_sdk import Agent, GateCase, GateUnit
from seam_sdk._gen.seam.api.v1 import seam_pb2 as pb

from test_credential_wiring import SEED
from test_resend_when_full import SID, Clock, _FullWire, _policy, h, overloaded  # noqa: F401

ITEMS = [
    pb.DecisionItem(reference=pb.ExternalReference(system="crm", id="42")),
    pb.DecisionItem(
        decided_amount=pb.DecidedAmount(
            action="refund", number=125000, decimals=2, unit="EUR"
        )
    ),
    # "no amount" and 0 are not the same: only the second sends a number.
    pb.DecisionItem(decided_amount=pb.DecidedAmount(action="refund")),
    pb.DecisionItem(
        decided_amount=pb.DecidedAmount(
            action="refund", number=0, decimals=2, unit="EUR"
        )
    ),
]


@pytest.mark.parametrize("call", ["run", "resend", "open"])
def test_items_are_sent_as_given_on_every_attempt(h, call):  # noqa: F811
    clock = Clock()
    wire = _FullWire(clock)
    wire.serve["OpenSession"] = pb.SessionStep(state="Open")
    client = h.client(wire)
    votes = [("a", "APPROVE")]
    given = iter(
        ITEMS
    )  # an iterator can be read once; the second attempt needs them too
    if call == "run":
        h.run(client.run_decision(Agent(SEED), SID, ["a"], votes, items=given))
    elif call == "resend":
        wire.refuse["RunDecision"] = [overloaded()]
        h.run(
            client.run_decision_resending(
                Agent(SEED),
                SID,
                ["a"],
                votes,
                deadline_s=5.0,
                resend=_policy(h, clock),
                items=given,
            )
        )
    else:
        h.run(client.open_session(Agent(SEED), SID, ["a"], items=given))
    sent = [s[1] for s in wire.sent if s[0] in ("RunDecision", "OpenSession")]
    assert len(sent) == (2 if call == "resend" else 1)
    for req in sent:
        assert list(req.items) == ITEMS
        assert [i.decided_amount.HasField("number") for i in req.items[1:]] == [
            True,
            False,
            True,
        ]


def test_without_items_none_are_sent(h):  # noqa: F811
    wire = _FullWire(Clock())
    client = h.client(wire)
    h.run(client.run_decision(Agent(SEED), SID, ["a"], [("a", "APPROVE")]))
    assert not wire.decisions()[0][1].items


@pytest.mark.parametrize("unit", [None, "", "customer-1"])
def test_the_split_unit_is_sent_as_given_on_every_attempt(h, unit):  # noqa: F811
    clock = Clock()
    wire = _FullWire(clock)
    client = h.client(wire)
    votes = [("a", "APPROVE")]
    h.run(client.run_decision(Agent(SEED), SID, ["a"], votes, split_unit=unit))
    wire.refuse["RunDecision"] = [overloaded()]
    h.run(
        client.run_decision_resending(
            Agent(SEED),
            SID,
            ["a"],
            votes,
            deadline_s=5.0,
            resend=_policy(h, clock),
            split_unit=unit,
        )
    )
    sent = [d[1] for d in wire.decisions()]
    assert len(sent) == 3
    for req in sent:
        assert req.HasField("split_unit") == (unit is not None)
        assert req.split_unit == (unit or "")


@pytest.mark.parametrize("unit", [None, "", "customer-1"])
def test_open_session_sends_the_split_unit_as_given(h, unit):  # noqa: F811
    wire = _FullWire(Clock())
    wire.serve["OpenSession"] = pb.SessionStep(state="Open")
    client = h.client(wire)
    given = {} if unit is None else {"split_unit": unit}
    h.run(client.open_session(Agent(SEED), SID, ["a"], **given))
    (req,) = [s[1] for s in wire.sent if s[0] == "OpenSession"]
    assert req.HasField("split_unit") == (unit is not None)
    assert req.split_unit == (unit or "")


CASE = GateCase("refunds", b'{"amount": 120}')
EVENT = GateUnit.business_event("r-17")


@pytest.mark.parametrize("unit", [None, EVENT])
@pytest.mark.parametrize("case", [None, CASE])
def test_open_session_sends_the_case_and_the_unit_as_given(h, case, unit):  # noqa: F811
    wire = _FullWire(Clock())
    wire.serve["OpenSession"] = pb.SessionStep(state="Open")
    client = h.client(wire)
    h.run(client.open_session(Agent(SEED), SID, ["a"], gate_case=case, unit=unit))
    (req,) = [s[1] for s in wire.sent if s[0] == "OpenSession"]
    assert req.HasField("gate_case") == (case is not None)
    assert req.gate_case.case_json == (b'{"amount": 120}' if case else b"")
    assert req.HasField("unit") == (unit is not None)
    assert req.unit.business_event_id == ("r-17" if unit else "")


def test_a_wrong_case_is_refused_before_anything_is_sent(h):  # noqa: F811
    wire = _FullWire(Clock())
    client = h.client(wire)
    with pytest.raises(TypeError, match="gate_case must be a GateCase"):
        h.run(client.open_session(Agent(SEED), SID, ["a"], gate_case={"amount": 120}))
    assert not wire.sent
