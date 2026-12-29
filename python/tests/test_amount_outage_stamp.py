"""The decided amount, a person's decision in an outage and the rights stamp, replayed from the shared
examples; then whole v8 proofs (``conformance/v8/proof_cases.json``), each with the one result every
language's reader gives it."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import seam_sdk
from seam_sdk import CommitmentProofRefused, crypto, stamp_state
from seam_sdk import _items
from test_commitment_v8_vectors import _hexed, _replay

ROOT = Path(__file__).resolve().parents[2] / "conformance"
AMOUNT, STAMP, GATE, PROOFS = (
    json.loads((ROOT / name).read_text())
    for name in (
        "v8/amount-vectors.json",
        "v8/stamp-vectors.json",
        "gate-v4/vectors.json",
        "v8/proof_cases.json",
    )
)


def _each(cases, count):
    assert len(cases) == count
    return pytest.mark.parametrize("case", cases, ids=lambda c: c["name"])


def _items_result(body):
    out = _hexed(_items.decode_items(body))
    for item in out["items"]:
        if item.get("amount"):  # the examples write the number as text
            a = _items.Amount(**item["amount"])
            item["amount"] = {
                **item["amount"],
                "number": str(a.number),
                "money": a.money,
            }
    return out


@_each(AMOUNT["items"], 65)
def test_amount_items(case):
    _replay(case, lambda: _items_result(bytes.fromhex(case["body"])))


def test_the_currency_table():
    assert _items._DECIMALS == AMOUNT["currencies"]


@_each(GATE["bodies"], 51)
def test_gate_body_v4(case):
    def read():
        body = bytes.fromhex(case["body"])
        out = _hexed(seam_sdk.decode_gate_body_v4(body))
        digest = seam_sdk.gate_seal_digest(body).hex()
        return {"seal_kind": 7, **out, "gate_digest": digest}

    _replay(case, read, names={})


@_each(GATE["person"], 8)
def test_the_person_signs_for_the_case(case):
    e = case["entry"]
    content = seam_sdk.person_decision_content(
        e["tenant"],
        e["namespace"],
        case["decision_id"],
        bytes.fromhex(case["case_digest"]),
        case["action"],
    )
    signed = seam_sdk.person_decision_signed(
        e["issuer"],
        e["audience"],
        e["principal"],
        e["participant"],
        content,
        e["issued_at_ms"],
        e["expires_at_ms"],
        e["reason"],
    )
    right = content.hex() == e["content_digest"]
    good = seam_sdk.person_decision_signature_ok(
        e["principal"], signed, bytes.fromhex(e["signature"])
    )
    assert (right and good) is case["accept"]
    if case["accept"]:
        assert case["result"] == {"content": content.hex(), "signed": signed.hex()}
    else:
        assert right is (case["rule"] != "person_decision_content_mismatch")


@_each(STAMP["context_hash"], 5)
def test_the_name_of_a_document(case):
    assert seam_sdk.context_name(bytes.fromhex(case["content"])) == case["ctx_ref"]


@_each(STAMP["stamp_state"], 21)
def test_stamp_state(case):
    shown = None if case["envelope"] is None else bytes.fromhex(case["envelope"])
    _replay(case, lambda: stamp_state(case["contexts"], shown))


@_each(PROOFS["cases"], 8)
def test_whole_proofs(case):
    def read():
        return seam_sdk.verify_commitment_proof(
            PROOFS["issuer_aid"],
            json.dumps(case["proof"]),
            decision_id=PROOFS["decision_id"],
            now_s=PROOFS["now_s"],
        )

    if case["expect"] != "verified":
        with pytest.raises(CommitmentProofRefused) as e:
            read()
        assert e.value.rule == case["expect"]
        return
    got, want = read(), case["report"]
    said = got.decided_amount and str(got.decided_amount.amount or "none")
    outage = got.outage and {
        "reason": got.outage.reason,
        "case_digest": got.outage.case_digest.hex(),
    }
    names = None if got.contexts is None else list(got.contexts)
    assert (got.route, said, outage, names) == tuple(want.values())
    assert (got.participant is not None) is (want["route"] is not None)
    state = stamp_state(got.contexts, bytes.fromhex(PROOFS["stamp"]))
    assert state == ("not_in_record" if names else "look_elsewhere")


def test_a_reader_without_the_person_rule_refuses_an_outage():
    case = next(c for c in PROOFS["cases"] if c["name"] == "outage")
    c = seam_sdk._commitment_proof._commitment_of(case["proof"])
    with pytest.raises(seam_sdk.CommitmentRefused) as e:
        crypto._tct_commitment_digest("v8", c)
    assert e.value.rule == "seal_person_decided_unchecked"
