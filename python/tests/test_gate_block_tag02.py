"""The Gate body v2, and which answer may be read out of a Gate body.

* ``conformance/v7/gate_block_tag02_vectors.json``: ``blocks`` (decode and digest; each holds an answer v2, which
  nobody reads any more), ``q1`` (the v2-only prefix bytes: ``escalate`` and reasons 7/8/10, sealed and refused)
  and ``tag_rule`` (one body under five tags).
* ``conformance/v7/gate_block_v2_vector.json`` (``cases`` and ``refusals``: the 0xFF framing vector).
* ``conformance/answer-v4/vectors.json``: the compact forms that :func:`seam_sdk.compact_answer_facts` reads.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from seam_sdk import (
    GATE_BLOCK_MAX_LEN,
    GateBlockRefused,
    compact_answer_facts,
    decode_gate_body_v2,
    gate_digest_v2,
    sealable_answer,
)

V7 = Path(__file__).resolve().parents[2] / "conformance" / "v7"
TAG02 = json.loads((V7 / "gate_block_tag02_vectors.json").read_text())
FRAMING = json.loads((V7 / "gate_block_v2_vector.json").read_text())
V4 = json.loads((V7.parent / "answer-v4" / "vectors.json").read_text())


def test_every_section_is_accounted_for():
    assert {k for k, v in TAG02.items() if isinstance(v, list)} == {
        "blocks",
        "mutations",
        "tag_rule",
    }
    assert set(TAG02["q1"]) == {"given_up_at_ms", "sealed", "refused"}
    assert TAG02["gate_digest_domain"] == "seam-gate-digest:v2"
    assert TAG02["block_tag"] == 2
    assert len(TAG02["blocks"]) == 26 and len(TAG02["mutations"]) == 10
    assert FRAMING["max_block_payload_len"] == GATE_BLOCK_MAX_LEN


@pytest.mark.parametrize("row", TAG02["blocks"], ids=lambda r: r["case"])
def test_every_block_decodes_digests_and_is_not_read(row):
    body = bytes.fromhex(row["gate_body"])
    g = decode_gate_body_v2(body)
    assert g.status == "answered"
    assert g.timeout_ms == TAG02["timeout_ms"]
    assert g.requested_at_ms == TAG02["requested_at_ms"]
    assert g.on_outage == row["on_outage"]
    assert g.tag == TAG02["block_tag"]
    assert len(g.payload) == row["block_payload_len"]
    assert gate_digest_v2(body).hex() == row["gate_digest_v2"]
    with pytest.raises(GateBlockRefused) as e:
        sealable_answer(g)
    assert e.value.rule == "gate_block_tag_retired"


@pytest.mark.parametrize(
    "row", TAG02["q1"]["sealed"], ids=lambda r: f"{r['on_outage']}-{r['reason']}"
)
def test_q1_sealed_bodies_decode_and_digest(row):
    body = bytes.fromhex(row["gate_body"])
    g = decode_gate_body_v2(body)
    assert (g.status, g.on_outage, g.reason) == (
        "unavailable",
        row["on_outage"],
        row["reason"],
    )
    assert g.given_up_at_ms == TAG02["q1"]["given_up_at_ms"]
    assert (
        g.timeout_ms == TAG02["timeout_ms"]
        and g.requested_at_ms == TAG02["requested_at_ms"]
    )
    assert gate_digest_v2(body).hex() == row["gate_digest_v2"]
    with pytest.raises(GateBlockRefused) as e:
        sealable_answer(g)
    assert e.value.rule == "gate_block_not_answered"


@pytest.mark.parametrize("row", TAG02["q1"]["refused"], ids=lambda r: r["name"])
def test_q1_refusals(row):
    body = bytes.fromhex(row["gate_body"])
    for fn in (decode_gate_body_v2, gate_digest_v2):
        with pytest.raises(GateBlockRefused) as e:
            fn(body)
        assert e.value.rule == row["rule"]


@pytest.mark.parametrize(
    "tag, rule",
    [
        (0x02, "gate_block_tag_retired"),
        (0x03, "gate_block_tag_retired"),
        (0x05, "gate_block_tag_unassigned"),
        (0x7F, "gate_block_tag_unassigned"),
        (0xFF, "gate_block_tag_test"),
    ],
)
def test_only_an_answer_v4_under_its_own_tag_is_read(tag, rule):
    head = bytes.fromhex(TAG02["tag_rule"][0]["gate_body"])[:19]
    answer = bytes.fromhex(V4["answers"][0]["compact"])
    assert sealable_answer(decode_gate_body_v2(head + b"\x04" + answer)) == answer
    with pytest.raises(GateBlockRefused) as e:
        sealable_answer(decode_gate_body_v2(head + bytes([tag]) + answer))
    assert e.value.rule == rule
    for bad in (b"\xd2\x02" + answer[2:], b"\xd2", b"\x04\xd2", b"\x00"):
        with pytest.raises(GateBlockRefused) as e:
            sealable_answer(decode_gate_body_v2(head + b"\x04" + bad))
        assert e.value.rule == "gate_block_tag04_prefix"


@pytest.mark.parametrize("row", V4["compact_only"], ids=lambda r: r["name"])
def test_a_compact_form_is_read_when_its_form_alone_is_right(row):
    raw = bytes.fromhex(row["compact"])
    if row["rule"] in ("compact_tag", "compact_form"):
        with pytest.raises(GateBlockRefused) as e:
            compact_answer_facts(raw)
        assert e.value.rule == "answer_unreadable"
    else:
        compact_answer_facts(raw)


@pytest.mark.parametrize("row", FRAMING["cases"], ids=lambda r: r["name"])
def test_framing_cases_decode_and_digest(row):
    body = bytes.fromhex(row["gate_body"])
    g = decode_gate_body_v2(body)
    d = row["decoded"]
    assert (g.status, g.timeout_ms, g.on_outage, g.requested_at_ms) == (
        d["status"],
        d["timeout_ms"],
        d["on_outage"],
        d["requested_at_ms"],
    )
    if g.status == "answered":
        assert (g.tag, len(g.payload)) == (d["block_tag"], d["block_payload_len"])
        with pytest.raises(GateBlockRefused) as e:
            sealable_answer(
                g
            )  # the framing vector's 0xFF fixture block is never sealable
        assert e.value.rule == "gate_block_tag_test"
    else:
        assert (g.reason, g.given_up_at_ms) == (d["reason"], d["given_up_at_ms"])
    assert gate_digest_v2(body).hex() == row["gate_digest_v2"]


@pytest.mark.parametrize("row", FRAMING["refusals"], ids=lambda r: r["name"])
def test_framing_refusals(row):
    if "gate_body" in row:
        body = bytes.fromhex(row["gate_body"])
    else:
        body = bytes.fromhex(row["gate_body_prefix"]) + b"\x00" * row["zero_fill"]
    with pytest.raises(GateBlockRefused) as e:
        decode_gate_body_v2(body)
    assert e.value.rule == row["rule"]
