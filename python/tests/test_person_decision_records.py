"""person-decision.v1 end to end: every runtime-minted record in ``conformance/v7/person_decision_records.json``
read by :func:`seam_sdk.verify_commitment_proof` from seamd's REST proof JSON, as ``seam-verify commitment
<proof> --issuer <AID> --decision <ID>`` reads it.

Each case is a sealed record (``proof``) and the verdict the runtime's own verifier gives it: a ``route``,
or a ``rule``. The voter failures keep the runtime's names (``BadSignature``); the two records whose
person decision names another session are the reader rule's ``person_decision_content_mismatch``.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from seam_sdk import (
    CommitmentProofRefused,
    PersonRouteRefused,
    check_person_route,
    decode_gate_seal_body,
    verify_commitment_proof,
)
from seam_sdk.crypto import verify_commitment_voters, verify_voter_record
from seam_sdk._commitment_proof import _commitment_of

RECORDS = json.loads(
    (
        Path(__file__).resolve().parents[2]
        / "conformance"
        / "v7"
        / "person_decision_records.json"
    ).read_text()
)
CASES = {c["name"]: c for c in RECORDS["cases"]}
ISSUER = RECORDS["issuer_aid"]
DECISION = RECORDS["decision_id"]
NOW_S = RECORDS["seal_ms"] // 1000


def _verify(proof, **kw):
    kw.setdefault("decision_id", DECISION)
    return verify_commitment_proof(ISSUER, proof, now_s=NOW_S, **kw)


def test_the_file_is_the_one_this_reader_knows():
    assert len(CASES) == 15
    assert RECORDS["namespace"] == "default"
    assert RECORDS["other_decision_id"] != DECISION


@pytest.mark.parametrize("case", RECORDS["cases"], ids=lambda c: c["name"])
def test_every_record_reads_as_the_runtime_reads_it(case):
    want = case["expect"]
    if want["verified"]:
        r = _verify(case["proof"])
        assert r.verified and r.route == want["route"]
        assert r.decision_id == DECISION and r.digest_version == "v7"
    else:
        with pytest.raises(CommitmentProofRefused) as e:
            _verify(case["proof"])
        assert e.value.rule == want["rule"]
        assert e.value.rule in want["rule_any_of"]


def test_the_valid_record_reports_the_person():
    proof = CASES["valid"]["proof"]
    r = _verify(proof)
    entry = proof["explanation"][0]
    assert r.route == "person_decided" and r.seal_kind == "person_decided"
    assert r.participant == entry["participant"]
    assert r.person_action == proof["action"] == entry["value"]
    assert r.voters_verified == 1


def test_a_person_decided_seal_without_a_decision_is_unchecked():
    with pytest.raises(CommitmentProofRefused) as e:
        verify_commitment_proof(ISSUER, CASES["valid"]["proof"], now_s=NOW_S)
    assert e.value.rule == "seal_person_decided_unchecked"


def test_a_record_not_named_by_its_token_is_not_bound():
    with pytest.raises(CommitmentProofRefused) as e:
        _verify(CASES["valid"]["proof"], decision_id=RECORDS["other_decision_id"])
    assert e.value.rule == "record_v7_decision_binding"


def test_the_expected_namespace_binds_the_person_decision():
    assert (
        _verify(CASES["valid"]["proof"], namespace="default").route == "person_decided"
    )
    with pytest.raises(CommitmentProofRefused) as e:
        _verify(CASES["valid"]["proof"], namespace="other")
    assert e.value.rule == "person_decision_content_mismatch"


def test_a_record_with_no_route_needs_no_decision():
    r = verify_commitment_proof(
        ISSUER, CASES["gate_disagrees_route_null"]["proof"], now_s=NOW_S
    )
    assert r.verified and r.route is None and r.decision_id is None


def test_the_wrapped_proof_shape_and_its_issuer():
    proof = CASES["valid"]["proof"]
    assert (
        _verify({"commitment": proof, "issuer_aid": ISSUER}).route == "person_decided"
    )
    with pytest.raises(CommitmentProofRefused) as e:
        _verify({"commitment": proof, "issuer_aid": "aid:pubkey:someone-else"})
    assert e.value.rule == "issuer_mismatch"


def test_an_edited_commitment_breaks_the_digest():
    proof = copy.deepcopy(CASES["gate_disagrees_route_null"]["proof"])
    proof["authority"] = proof["authority"] + "x"
    with pytest.raises(CommitmentProofRefused) as e:
        _verify(proof)
    assert e.value.rule == "commitment_digest_mismatch"


def test_an_expired_token_is_refused():
    with pytest.raises(CommitmentProofRefused) as e:
        verify_commitment_proof(
            ISSUER, CASES["gate_disagrees_route_null"]["proof"], now_s=2**62
        )
    assert e.value.rule == "tct_expired"


# ── the pieces, on their own ─────────────────────────────────────────────────────────────────────────


def test_the_plain_voter_check_fails_closed_on_a_person_decision():
    c = _commitment_of(CASES["valid"]["proof"])
    entries = c["explanation"]
    assert verify_voter_record(entries[0])
    assert not verify_commitment_voters(entries, ISSUER)
    assert verify_commitment_voters(entries, ISSUER, person_reader=True)


def test_a_person_decision_without_its_record_is_missing():
    c = _commitment_of(CASES["valid"]["proof"])
    entry = {**c["explanation"][0], "voter_verification": None}
    assert not verify_commitment_voters([entry], ISSUER, person_reader=True)


def test_an_edited_reason_fails_the_person_framing():
    c = _commitment_of(CASES["valid"]["proof"])
    entry = {**c["explanation"][0], "reason": "edited"}
    assert not verify_voter_record(entry)


def test_check_person_route_directly():
    c = _commitment_of(CASES["valid"]["proof"])
    gate = c["gate_v2"]
    assert check_person_route(gate, c, DECISION) == "person_decided"
    assert (
        check_person_route(decode_gate_seal_body(gate), c, DECISION) == "person_decided"
    )
    for bad in (None, "dec:acme:s1", "not-an-id"):
        with pytest.raises(PersonRouteRefused) as e:
            check_person_route(gate, c, bad)
        assert e.value.rule == "seal_person_decided_unchecked"
    with pytest.raises(PersonRouteRefused) as e:
        check_person_route(None, c, DECISION)
    assert e.value.rule == "person_decision_without_route"
    assert check_person_route(None, {**c, "explanation": []}, None) is None


@pytest.mark.parametrize(
    "edit,rule",
    [
        (dict(proposal_id="p1"), "person_decision_malformed"),
        (dict(confidence=0.5), "person_decision_malformed"),
        (dict(rationale_ref="r"), "person_decision_malformed"),
        (dict(voter_verification=None), "person_decision_malformed"),
    ],
    ids=["proposal_id", "confidence", "rationale_ref", "no_record"],
)
def test_a_malformed_person_entry(edit, rule):
    c = _commitment_of(CASES["valid"]["proof"])
    c["explanation"] = [{**c["explanation"][0], **edit}]
    with pytest.raises(PersonRouteRefused) as e:
        check_person_route(c["gate_v2"], c, DECISION)
    assert e.value.rule == rule
