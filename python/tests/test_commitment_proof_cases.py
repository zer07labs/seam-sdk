"""``conformance/v7/commitment_proof_cases.json``: edited copies of the runtime-minted v7 records, each with
the one result every language's reader gives it. All six suites replay the same file."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from seam_sdk import CommitmentProofRefused, verify_commitment_proof

V7 = Path(__file__).resolve().parents[2] / "conformance" / "v7"
FILE = json.loads((V7 / "commitment_proof_cases.json").read_text())
STATED_BY = json.loads((V7 / "stated_by.json").read_text())
RECORDS = {
    c["name"]: c["proof"]
    for c in json.loads((V7 / "person_decision_records.json").read_text())["cases"]
}


def test_the_case_file_is_whole():
    assert len(FILE["cases"]) == 179


# Every case is read as text and as a parsed value. ``raw`` is member text a parsed value cannot carry (a doubled
# name), so those cases exist as text only.
FORMS = [
    pytest.param(case, form, id=f"{case['name']}-{form}")
    for case in FILE["cases"]
    for form in (("text",) if "raw" in case else ("text", "parsed"))
]


@pytest.mark.parametrize(("case", "form"), FORMS)
def test_every_case_gets_the_result_every_language_gives_it(case, form):
    ask = {**FILE["defaults"], **{k: case[k] for k in FILE["defaults"] if k in case}}
    proof = copy.deepcopy(RECORDS[case["record"]])
    proof.update(case.get("set", {}))
    for member in case.get("remove", []):
        del proof[member]
    if "token" in case:
        proof["signed_artifact"] = list(case["token"].encode())
    if "raw" in case:
        proof = "{" + case["raw"] + "," + json.dumps(proof)[1:]
    elif form == "text":
        proof = json.dumps(proof)
    issuer = ask.pop("issuer_aid")
    if case["expect"] == "verified":
        report = verify_commitment_proof(issuer, proof, **ask)
        assert report.route == case["route"]
        if case["name"] in STATED_BY:
            assert list(report.stated_by) == STATED_BY[case["name"]]
        return
    with pytest.raises(CommitmentProofRefused) as refused:
        verify_commitment_proof(issuer, proof, **ask)
    assert refused.value.rule == case["expect"]


def test_a_parsed_proof_is_held_to_the_same_depth_as_its_text():
    deep: dict = {}
    for _ in range(127):
        deep = {"x": deep}
    with pytest.raises(CommitmentProofRefused) as e:
        verify_commitment_proof("aid:x", deep)
    assert e.value.rule == "proof_malformed" and "nested" in str(e.value)


@pytest.mark.parametrize("value", [float("nan"), float("inf"), "\ud800"])
@pytest.mark.parametrize("place", ["value", "name"])
def test_a_parsed_proof_holds_only_what_json_text_can(value, place):
    member = {"x": value} if place == "value" else {value: 1}
    with pytest.raises(CommitmentProofRefused) as e:
        verify_commitment_proof("aid:x", {"extra": [member]})
    assert e.value.rule == "proof_malformed"
