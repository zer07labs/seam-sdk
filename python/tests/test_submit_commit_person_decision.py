"""``submit_commit(person_decisions=...)`` (person-decision.v1), both clients: the entry lands in
``CommitRequest.person_decisions`` and every refusal happens before any RPC."""

from __future__ import annotations

import pytest

from seam_sdk import Agent, InvalidGateRequestError, sign_person_decision
from seam_sdk._gen.seam.api.v1 import seam_pb2 as pb
from seam_sdk.client import _EXPLANATION_KIND_WORDS

from test_credential_refresh import _Harness, _Wire
from test_credential_wiring import CRED_SEED
from test_lifecycle_request import DID, PREP, _client

SEED = bytes(range(32))


@pytest.fixture(params=["sync", "aio"])
def h(request):
    harness = _Harness(request.param == "aio")
    yield harness
    harness.close()


def _person(**kw):
    return sign_person_decision(
        SEED,
        tenant="acme",
        namespace="default",
        decision_id=DID,
        case_digest="sha256:" + "ab" * 32,
        action="approve",
        issuer="aid:pubkey:issuer",
        participant="reviewer",
        reason="checked",
        issued_at_ms=1_000,
        expires_at_ms=2_000,
        **kw,
    )


def _commit(h, c, **kw):
    return h.run(
        c.submit_commit("s1", "c1", "approve", credential=Agent(CRED_SEED), **kw)
    )


def test_a_person_decision_lands_in_its_field(h):
    wire = _Wire()
    p = _person()
    _commit(h, _client(h, wire), prepare_id=PREP, decision_id=DID, person_decisions=[p])
    ((_, req, _),) = wire.of("SubmitCommit")
    assert list(req.person_decisions) == [p.to_pb()]
    assert req.person_decisions[0].proof.pop.signature == p.signature


def test_a_generated_person_decision_passes_through(h):
    wire = _Wire()
    m = _person().to_pb()
    _commit(
        h, _client(h, wire), prepare_id=PREP, decision_id=DID, person_decisions=(m,)
    )
    ((_, req, _),) = wire.of("SubmitCommit")
    assert list(req.person_decisions) == [m]


@pytest.mark.parametrize("empty", [None, [], ()])
def test_absent_or_empty_sends_todays_bytes(h, empty):
    wire = _Wire()
    _commit(h, _client(h, wire), person_decisions=empty)
    ((_, req, _),) = wire.of("SubmitCommit")
    want = pb.CommitRequest(session_id="s1", commitment_id="c1", action="approve")
    assert req.SerializeToString() == want.SerializeToString()


@pytest.mark.parametrize(
    "kw,reason",
    [
        (dict(person_decisions=["P"]), "person_decision_without_prepare"),
        (
            dict(prepare_id=PREP, decision_id=DID, person_decisions=["P", "P"]),
            "person_decisions_too_many",
        ),
    ],
    ids=["without_prepare", "too_many"],
)
def test_a_refused_person_decision_reaches_no_rpc(h, kw, reason):
    wire = _Wire()
    c = _client(h, wire)
    p = _person()
    kw = {**kw, "person_decisions": [p for _ in kw["person_decisions"]]}
    with pytest.raises(InvalidGateRequestError) as e:
        _commit(h, c, **kw)
    assert e.value.reason.startswith(reason)
    assert wire.calls == []


@pytest.mark.parametrize(
    "bad", ["P", [object()], [b"x"]], ids=["str", "object", "bytes"]
)
def test_a_wrong_type_reaches_no_rpc(h, bad):
    wire = _Wire()
    with pytest.raises(TypeError):
        _commit(
            h, _client(h, wire), prepare_id=PREP, decision_id=DID, person_decisions=bad
        )
    assert wire.calls == []


def test_the_explanation_kind_word():
    assert (
        _EXPLANATION_KIND_WORDS[pb.EXPLANATION_KIND_PERSON_DECISION]
        == "person_decision"
    )
