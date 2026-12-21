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
RECORDS = {
    c["name"]: c["proof"]
    for c in json.loads((V7 / "person_decision_records.json").read_text())["cases"]
}


@pytest.mark.parametrize("case", FILE["cases"], ids=lambda c: c["name"])
def test_every_case_gets_the_result_every_language_gives_it(case):
    ask = {**FILE["defaults"], **{k: case[k] for k in FILE["defaults"] if k in case}}
    proof = copy.deepcopy(RECORDS[case["record"]])
    proof.update(case.get("set", {}))
    for member in case.get("remove", []):
        del proof[member]
    if "token" in case:
        proof["signed_artifact"] = list(case["token"].encode())
    if "raw" in case:
        proof = "{" + case["raw"] + "," + json.dumps(proof)[1:]
    issuer = ask.pop("issuer_aid")
    if case["expect"] == "verified":
        report = verify_commitment_proof(issuer, proof, **ask)
        assert report.route == case["route"]
        return
    with pytest.raises(CommitmentProofRefused) as refused:
        verify_commitment_proof(issuer, proof, **ask)
    assert refused.value.rule == case["expect"]
