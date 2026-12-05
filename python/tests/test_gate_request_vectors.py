"""L5-dx-sdk — ``conformance/gate_request_vectors.json`` replayed against the reference request half
(``seam_sdk._lifecycle``). The same file is replayed by TS, Go, Java and Kotlin, so a port that drifts from this
one fails its own suite. Outcomes only: each port words its own reason."""

from __future__ import annotations

import json
import pathlib

import pytest

from seam_sdk._lifecycle import (
    GateAnswer,
    GateCase,
    GateUnit,
    InvalidGateRequestError,
    gate_fields,
    prepare_request,
)

V = json.loads(
    (
        pathlib.Path(__file__).parents[2] / "conformance" / "gate_request_vectors.json"
    ).read_text(encoding="utf-8")
)
SESSION = "01890a5d-ac96-774b-bcce-b302099a8057"


def _outcome(fn) -> bool:
    try:
        fn()
    except InvalidGateRequestError:
        return False
    return True


def _case_input(c: dict):
    if "case_utf8" in c:
        return c["case_utf8"].encode("utf-8")
    if "case_hex" in c:
        return bytes.fromhex(c["case_hex"])
    return c["case_object"]


@pytest.mark.parametrize("domain", V["domain"]["valid"])
def test_domain_valid(domain: str) -> None:
    assert GateCase(domain, b"{}").domain == domain


@pytest.mark.parametrize("domain", V["domain"]["invalid"])
def test_domain_invalid(domain: str) -> None:
    with pytest.raises(InvalidGateRequestError):
        GateCase(domain, b"{}")


@pytest.mark.parametrize("c", V["case"]["cases"], ids=lambda c: c["why"])
def test_case(c: dict) -> None:
    got = _outcome(lambda: GateCase(V["case"]["domain"], _case_input(c)))
    assert got is c["ok"], c["why"]
    if c["ok"] and "case_object" not in c:
        # The bytes form is sent exactly as given.
        assert GateCase(V["case"]["domain"], _case_input(c)).case_json == _case_input(c)


@pytest.mark.parametrize("u", V["unit"]["business_event"], ids=lambda u: u["why"])
def test_unit_business_event(u: dict) -> None:
    assert _outcome(lambda: GateUnit.business_event(u["id"])) is u["ok"]


@pytest.mark.parametrize("u", V["unit"]["first_decision"], ids=lambda u: u["why"])
def test_unit_first_decision(u: dict) -> None:
    assert _outcome(lambda: GateUnit.first_decision(u["id"])) is u["ok"]


@pytest.mark.parametrize("a", V["answer"], ids=lambda a: a["why"])
def test_answer(a: dict) -> None:
    raw = bytes.fromhex(a["hex"])
    assert _outcome(lambda: GateAnswer(**{a["form"]: raw})) is a["ok"]


ANSWER = GateAnswer(compact=b"\xd2\x02")


@pytest.mark.parametrize("f", V["fields"], ids=lambda f: f["why"])
def test_fields(f: dict) -> None:
    got = _outcome(
        lambda: gate_fields(
            gate_case=None,
            unit=None,
            prepare_id=f.get("prepare_id"),
            prepared_answer=ANSWER if f.get("answer") else None,
            decision_id=f.get("decision_id"),
        )
    )
    assert got is f["ok"]


@pytest.mark.parametrize("p", V["prepare"], ids=lambda p: p["why"])
def test_prepare(p: dict) -> None:
    case = GateCase("payments", b"{}")
    got = _outcome(
        lambda: prepare_request(
            SESSION,
            case,
            unit=None,
            decision_id=p.get("decision_id"),
            ask_id=p.get("ask_id"),
        )
    )
    assert got is p["ok"]
    if p["ok"]:
        req = prepare_request(
            SESSION,
            case,
            unit=None,
            decision_id=p.get("decision_id"),
            ask_id=p.get("ask_id"),
        )
        assert req.ask_id == p.get("ask_id", req.ask_id) and req.ask_id
