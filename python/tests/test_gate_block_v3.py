"""Gate body v3 (record format v7): every row of ``conformance/v7/gate_block_v3_vector.json``, the v2/v3
dispatcher, the answer facts ``check_seal_kind`` reads, and ``check_seal_kind`` rule by rule.

The vector is seam-runtime's (``seam_types::gate_v3``): ``cases`` decode and digest under
``seam-gate-digest:v2``; ``refusals`` each name the first rule a strict decoder hits; ``v2_reader_refuses`` is a
v3 body a v2-only reader must refuse by its version byte.
"""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path

import pytest

from seam_sdk import (
    GATE_BODY_V3,
    SEAL_KINDS,
    GateBlockRefused,
    GateBodyV2,
    GateBodyV3,
    check_seal_kind,
    compact_answer_facts,
    decode_gate_body_v2,
    decode_gate_body_v3,
    decode_gate_seal_body,
    gate_seal_digest,
)

V7 = Path(__file__).resolve().parents[2] / "conformance" / "v7"
V3 = json.loads((V7 / "gate_block_v3_vector.json").read_text())
V2_CASES = json.loads((V7 / "gate_block_v2_vector.json").read_text())["cases"]

ANSWERS = {
    r["name"]: r["compact"]
    for r in json.loads((V7.parent / "answer-v4" / "vectors.json").read_text())[
        "answers"
    ]
}

REC = "dec:acme:flow_1:l:019b0c4e-8f00-7abc-8def-0123456789ab"
OTHER = "dec:acme:flow_1:l:019b0c4e-8f00-7abc-8def-0123456789ac"
FOREIGN = "dec:other:flow_1:l:019b0c4e-8f00-7abc-8def-0123456789ac"


def _refusal_body(row: dict) -> bytes:
    if "gate_body" in row:
        return bytes.fromhex(row["gate_body"])
    return bytes.fromhex(row["gate_body_prefix"]) + b"\x00" * row["zero_fill"]


def test_the_vector_is_the_one_this_reader_knows():
    assert V3["gate_digest_domain"] == "seam-gate-digest:v2"
    assert V3["version"] == GATE_BODY_V3
    assert {int(k): v for k, v in V3["seal_kinds"].items()} == SEAL_KINDS
    assert len(V3["cases"]) >= 9 and len(V3["refusals"]) >= 20


@pytest.mark.parametrize("case", V3["cases"], ids=lambda c: c["name"])
def test_every_case_decodes_and_digests(case):
    raw = bytes.fromhex(case["gate_body"])
    got = decode_gate_body_v3(raw)
    want = case["decoded"]
    assert got.timeout_ms == want["timeout_ms"]
    assert got.on_outage == want["on_outage"]
    assert got.requested_at_ms == want["requested_at_ms"]
    assert got.seal_kind == want["seal_kind"]
    assert got.unit_ref == want["unit_ref"]
    assert got.tag == want["block_tag"]
    assert len(got.payload) == want["block_payload_len"]
    assert gate_seal_digest(raw).hex() == case["gate_digest_v2"]
    sealed = decode_gate_seal_body(raw)
    assert sealed.version == 3 and isinstance(sealed.body, GateBodyV3)
    assert sealed.seal_kind == want["seal_kind"] and sealed.unit_ref == want["unit_ref"]
    assert sealed.raw == raw and sealed.digest.hex() == case["gate_digest_v2"]


@pytest.mark.parametrize("row", V3["refusals"], ids=lambda r: r["name"])
def test_every_refusal_names_its_rule(row):
    raw = _refusal_body(row)
    with pytest.raises(GateBlockRefused) as e:
        decode_gate_body_v3(raw)
    assert e.value.rule == row["rule"]
    # The dispatcher refuses the same body: by its version byte, or as v3 would.
    with pytest.raises(GateBlockRefused) as e2:
        decode_gate_seal_body(raw)
    if raw[:1] == bytes([GATE_BODY_V3]):
        assert e2.value.rule == row["rule"]
    with pytest.raises(GateBlockRefused):
        gate_seal_digest(raw)


def test_a_v2_only_reader_refuses_a_v3_body():
    row = V3["v2_reader_refuses"]
    with pytest.raises(GateBlockRefused) as e:
        decode_gate_body_v2(bytes.fromhex(row["gate_body"]))
    assert e.value.rule == row["rule"]


@pytest.mark.parametrize("first", [b"", b"\x00", b"\x01", b"\x04", b"\xff"])
def test_the_dispatcher_refuses_any_other_version(first):
    with pytest.raises(GateBlockRefused) as e:
        decode_gate_seal_body(first + b"\x01" * 40)
    assert e.value.rule == "gate_seal_body_unknown_version"


@pytest.mark.parametrize("row", V2_CASES, ids=lambda r: r["name"])
def test_the_dispatcher_reads_every_v2_body(row):
    raw = bytes.fromhex(row["gate_body"])
    sealed = decode_gate_seal_body(raw)
    assert sealed.version == 2 and isinstance(sealed.body, GateBodyV2)
    assert sealed.unit_ref is None
    assert sealed.seal_kind == ("answer" if sealed.answered else None)
    assert sealed.digest.hex() == row["gate_digest_v2"]


# ── the facts check_seal_kind reads, from the compact forms of the answer v4 examples ──


def _facts(name: str):
    return compact_answer_facts(bytes.fromhex(ANSWERS[name]))


def test_the_instruction_and_draw_facts():
    assert _facts("agent_chooses").instruction == "delegate"
    assert _facts("model_inside_limits").instruction == "option"
    assert _facts("rule_decides").instruction == "option"
    assert _facts("certificate_asks_a_person").instruction == "escalate"
    assert _facts("no_score_refused_paused").instruction == "refuse"
    draw = _facts("model_inside_limits_explores")
    assert draw.explore_arm == "explore" and draw.revealed_draw
    control = _facts("control_arm")
    assert control.explore_arm == "control" and not control.revealed_draw
    assert _facts("model_inside_limits").explore_arm is None
    skipped = _facts("explore_skipped")
    assert skipped.explore_arm == "explore" and not skipped.revealed_draw
    # Refused as an answer, but its form is right: a record's own rules see what it says.
    assert _facts("automate_by_exploration").by_exploration


# ── check_seal_kind, rule by rule ────────────────────────────────────────────────────────────────────


def _with(name: str, **kw):
    return dataclasses.replace(_facts(name), **kw)


ESCALATE = "certificate_asks_a_person"
DELEGATE = "model_inside_limits"


@pytest.mark.parametrize(
    "kind,unit_ref,action,facts,rule",
    [
        ("person_decided", None, "", ESCALATE, "seal_empty_action"),
        (
            "person_decided",
            None,
            "refund",
            DELEGATE,
            "seal_person_decided_not_escalate",
        ),
        (
            "person_decided",
            OTHER,
            "refund",
            ESCALATE,
            "gate_v3_person_decided_unit_ref",
        ),
        ("answer", None, "refund", ESCALATE, "seal_answer_on_escalate"),
        ("answer", None, "", DELEGATE, "seal_empty_action"),
        (
            "explore_prepared",
            None,
            "refund",
            "model_inside_limits_explores",
            "seal_prepared_with_action",
        ),
        ("explore_prepared", None, "", DELEGATE, "seal_prepared_not_drawn"),
        (
            "explore_prepared",
            OTHER,
            "",
            "model_inside_limits_explores",
            "seal_prepared_with_unit_ref",
        ),
        ("explore_refused", None, "refund", DELEGATE, "seal_refused_without_explore"),
        ("explore_refused", None, "", "control_arm", "seal_empty_action"),
        (
            "gate_disagrees",
            None,
            "refund",
            "control_arm",
            "seal_disagrees_with_explore",
        ),
        ("answer", REC, "refund", DELEGATE, "seal_unit_ref_self"),
        ("answer", FOREIGN, "refund", DELEGATE, "seal_unit_ref_tenant"),
    ],
)
def test_check_seal_kind_refuses(kind, unit_ref, action, facts, rule):
    with pytest.raises(GateBlockRefused) as e:
        check_seal_kind(kind, REC, unit_ref, action, _facts(facts))
    assert e.value.rule == rule


def test_person_decided_with_explore_is_refused():
    f = _with(ESCALATE, explore_arm="control")
    with pytest.raises(GateBlockRefused) as e:
        check_seal_kind("person_decided", REC, None, "refund", f)
    assert e.value.rule == "seal_person_decided_with_explore"


def test_a_decision_id_unit_must_digest_to_its_unit_ref():
    import hashlib

    good = _with(
        DELEGATE,
        unit_source="decision_id",
        unit_digest=hashlib.sha256(OTHER.encode()).digest(),
    )
    check_seal_kind("answer", REC, OTHER, "refund", good)
    bad = dataclasses.replace(good, unit_digest=b"\x00" * 32)
    with pytest.raises(GateBlockRefused) as e:
        check_seal_kind("answer", REC, OTHER, "refund", bad)
    assert e.value.rule == "seal_unit_ref_mismatch"


@pytest.mark.parametrize(
    "kind,unit_ref,action,facts",
    [
        ("person_decided", None, "refund", ESCALATE),
        ("answer", OTHER, "refund", "business_event"),
        ("explore_prepared", None, "", "model_inside_limits_explores"),
        ("explore_refused", None, "refund", "control_arm"),
        ("gate_disagrees", None, "refund", DELEGATE),
    ],
)
def test_check_seal_kind_accepts(kind, unit_ref, action, facts):
    check_seal_kind(kind, REC, unit_ref, action, _facts(facts))


def test_the_seal_kind_table_cannot_be_changed():
    with pytest.raises(TypeError):
        SEAL_KINDS[6] = "gate_disagrees"
