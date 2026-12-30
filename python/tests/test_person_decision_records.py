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
    assert len(CASES) == 17
    assert RECORDS["namespace"] == "default"
    assert RECORDS["other_decision_id"] != DECISION


@pytest.mark.parametrize("case", RECORDS["cases"], ids=lambda c: c["name"])
def test_every_record_reads_as_the_runtime_reads_it(case):
    want = case["expect"]
    if want["verified"]:
        r = _verify(case["proof"])
        assert r.verified and r.route == want["route"]
        assert r.gate_answer == want["gate_answer"]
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


# ── adversarial review: v7 through verify_tct, stripped entries, type-confused JSON ──────────────────


@pytest.mark.parametrize("name", sorted(CASES))
def test_verify_tct_without_a_decision_never_accepts_a_person_decision(name):
    """``verify_tct`` reads a v7 record by the same rules as ``verify_commitment_proof``, with or without a
    decision id: here without one, so it must agree with the proof reader given none."""
    import base64

    from seam_sdk import select_commitment_version, verify_tct

    proof = CASES[name]["proof"]
    jws = bytes(proof["signed_artifact"]).decode()
    payload = json.loads(base64.urlsafe_b64decode(jws.split(".")[1] + "=="))
    assert select_commitment_version(json.dumps(payload["ext"])) == "v7"
    try:
        want = verify_commitment_proof(ISSUER, proof, now_s=NOW_S).verified
    except CommitmentProofRefused:
        want = False
    assert verify_tct(ISSUER, jws, _commitment_of(proof), now_s=NOW_S) is want
    if any(e["kind"] == "person_decision" for e in proof["explanation"]):
        assert want is False


@pytest.mark.parametrize(
    "name", ["entry_on_gate_disagrees", "entry_on_a_delegate_answer", "valid"]
)
@pytest.mark.parametrize("strip", ["absent", "null"])
def test_stripped_entries_never_hide_a_person_decision(name, strip):
    """The entries are mandatory: without them the published ``explanation_digest`` is compared with the
    EMPTY explanation's (as seam-verify reads it), never trusted alone, so a ``person_decision`` entry on a
    non-kind-6 record cannot be dropped to pass."""
    proof = copy.deepcopy(CASES[name]["proof"])
    if strip == "absent":
        del proof["explanation"]
    else:
        proof["explanation"] = None
    with pytest.raises(CommitmentProofRefused) as e:
        _verify(proof)
    assert e.value.rule == "explanation_digest_mismatch"


def _set(path, value):
    def edit(p):
        o = p
        for k in path[:-1]:
            o = o[k]
        o[path[-1]] = value

    return edit


@pytest.mark.parametrize(
    "path,value",
    [
        (("action",), None),
        (("action",), 7),
        (("id",), ["x"]),
        (("supersedes",), 0),
        (("committer",), 1),
        (("env",), 2**64),
        (("env",), True),
        (("selection",), 0),
        (("explanation",), "x"),
        (("explanation",), {}),
        (("explanation", 0), "x"),
        (("explanation", 0, "kind"), 1),
        (("explanation", 0, "participant"), 5),
        (("explanation", 0, "confidence"), "0.5"),
        (("explanation", 0, "confidence"), True),
        (("explanation", 0, "rationale_ref"), 1),
        (("explanation", 0, "voter_verification"), "x"),
        (("explanation", 0, "voter_verification", "method"), None),
        (("explanation", 0, "voter_verification", "issued_at_ms"), [0]),
        (("explanation", 0, "voter_verification", "issued_at_ms"), "1"),
        (("explanation", 0, "voter_verification", "issued_at_ms"), 1.0),
        (("explanation", 0, "voter_verification", "issued_at_ms"), True),
        (("explanation", 0, "voter_verification", "accepted_at_ms"), 2**64),
        (("explanation", 0, "voter_verification", "accepted_at_ms"), -1),
        (("explanation", 0, "voter_verification", "issuer"), 0),
        (("explanation", 0, "voter_verification", "content_digest"), {}),
        (("gate_v2",), {"body": []}),
        (("gate_v2",), 3),
        (("signed_artifact",), 0),
    ],
)
def test_type_confused_json_refuses_never_raises(path, value):
    proof = copy.deepcopy(CASES["valid"]["proof"])
    _set(path, value)(proof)
    with pytest.raises(CommitmentProofRefused):
        _verify(proof)


@pytest.mark.parametrize("proof", [None, [], "x", 0, {"commitment": {"id": 1}}])
def test_a_proof_that_is_not_an_object_refuses(proof):
    with pytest.raises(CommitmentProofRefused):
        _verify(proof)


@pytest.mark.parametrize("field", ["namespace", "tenant"])
def test_a_lone_surrogate_in_the_person_content_refuses_as_a_mismatch(field):
    import copy

    c = copy.deepcopy(_commitment_of(CASES["valid"]["proof"]))
    entry = c["explanation"][0]
    record = next(v for v in entry.values() if isinstance(v, dict) and field in v)
    record[field] = "a\ud800b"
    with pytest.raises(PersonRouteRefused) as e:
        check_person_route(c["gate_v2"], c, DECISION)
    assert e.value.rule == "person_decision_content_mismatch"
