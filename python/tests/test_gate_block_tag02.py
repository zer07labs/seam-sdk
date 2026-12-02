"""The Gate body v2 and its tag-0x02 block: every row of both v2 vectors (decision lifecycle L1-R).

* ``conformance/v7/gate_block_tag02_vectors.json`` (hub group ``gate_block_tag02_vectors``, produced by
  seam-runtime's independent stdlib generator ``scripts/gate_block_tag02_vectors.py``): ``blocks`` (decode,
  digest, tag rule, answer binding), ``mutations`` (the binding rule's negatives), ``q1`` (the v2-only
  prefix bytes: ``escalate`` and reasons 7/8/10, sealed and refused) and ``tag_rule`` (only 0x02 seals).
* ``conformance/v7/gate_block_v2_vector.json`` (``cases`` and ``refusals``: the 0xFF framing vector).

§4.6 contract matrix row ``gate_block_vector`` v2: the sdk decodes (compact only; tag 0x03 unassigned).
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from seam_sdk import (
    GATE_BLOCK_MAX_LEN,
    GateBlockRefused,
    GateSealFacts,
    check_answer_binding,
    compact_answer_facts,
    decode_gate_body_v2,
    gate_digest_v2,
    sealable_answer,
)

V7 = Path(__file__).resolve().parents[2] / "conformance" / "v7"
TAG02 = json.loads((V7 / "gate_block_tag02_vectors.json").read_text())
FRAMING = json.loads((V7 / "gate_block_v2_vector.json").read_text())
BLOCKS = {b["case"]: b for b in TAG02["blocks"]}
POLICY = bytes.fromhex(BLOCKS["certified_automate"]["seal"]["policy_digest"])


def _seal(s: dict) -> GateSealFacts:
    u = s["unit"]
    return GateSealFacts(
        case_digest=bytes.fromhex(s["case_digest"]),
        unit_source=u["source"],
        unit_digest=bytes.fromhex(u["digest"]),
        unit_key_id=u.get("key_id"),
        policy_digest=bytes.fromhex(s["policy_digest"]),
        domain=s["domain"],
        prepare_id=s["prepare_id"],
        exploration=s["exploration"],
    )


def test_every_section_is_accounted_for():
    assert {k for k, v in TAG02.items() if isinstance(v, list)} == {
        "blocks",
        "mutations",
        "tag_rule",
    }
    assert set(TAG02["q1"]) == {"given_up_at_ms", "sealed", "refused"}
    assert TAG02["gate_digest_domain"] == "seam-gate-digest:v2"
    assert TAG02["block_tag"] == 2
    assert len(TAG02["blocks"]) == 24 and len(TAG02["mutations"]) == 10
    assert FRAMING["max_block_payload_len"] == GATE_BLOCK_MAX_LEN


@pytest.mark.parametrize("row", TAG02["blocks"], ids=lambda r: r["case"])
def test_every_block_decodes_digests_and_binds(row):
    body = bytes.fromhex(row["gate_body"])
    g = decode_gate_body_v2(body)
    assert g.status == "answered"
    assert g.timeout_ms == TAG02["timeout_ms"]
    assert g.requested_at_ms == TAG02["requested_at_ms"]
    assert g.on_outage == row["on_outage"]
    assert g.tag == TAG02["block_tag"]
    assert len(g.payload) == row["block_payload_len"]
    assert gate_digest_v2(body).hex() == row["gate_digest_v2"]
    answer = sealable_answer(g)
    assert answer == g.payload
    assert row["expect"] == "bound"
    facts = check_answer_binding(answer, _seal(row["seal"]))
    # The walker's reading equals the generator's independent JSON reading, field by field.
    s = row["seal"]
    assert facts == compact_answer_facts(answer)
    assert facts.inputs_hash.hex() == s["case_digest"]
    assert facts.unit_source == s["unit"]["source"]
    assert facts.unit_digest.hex() == s["unit"]["digest"]
    assert facts.unit_key_id == s["unit"].get("key_id")
    assert facts.policy_digest.hex() == s["policy_digest"]
    assert facts.prepare_id == s["prepare_id"]
    assert facts.explore == s["exploration"]


@pytest.mark.parametrize("m", TAG02["mutations"], ids=lambda m: m["name"])
def test_every_binding_mutation_is_refused_with_its_rule(m):
    src = BLOCKS[m["case"]]
    if "payload" in m:
        payload = bytes.fromhex(m["payload"])
    else:
        payload = sealable_answer(decode_gate_body_v2(bytes.fromhex(src["gate_body"])))
    with pytest.raises(GateBlockRefused) as e:
        check_answer_binding(payload, _seal(m["seal"]))
    assert e.value.rule == m["rule"]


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


@pytest.mark.parametrize("row", TAG02["tag_rule"], ids=lambda r: f"tag-{r['tag']:#04x}")
def test_tag_rule(row):
    g = decode_gate_body_v2(bytes.fromhex(row["gate_body"]))
    assert g.tag == row["tag"]
    if row["expect"] == "sealable":
        assert sealable_answer(g) == g.payload
    else:
        with pytest.raises(GateBlockRefused) as e:
            sealable_answer(g)
        assert e.value.rule == row["expect"]


@pytest.mark.parametrize("bad", ["d203", "d2", "02d2", "00"])
def test_tag02_payload_without_the_compact_prefix_is_refused(bad):
    body = bytes.fromhex(TAG02["tag_rule"][0]["gate_body"][:40] + bad)
    with pytest.raises(GateBlockRefused) as e:
        sealable_answer(decode_gate_body_v2(body))
    assert e.value.rule == "gate_block_tag02_prefix"


@pytest.mark.parametrize(
    "mutate,why",
    [
        (lambda p: p[:4] + p[4:6], "truncated after the presence bits"),
        (lambda p: p[: p.index(POLICY) + 31], "truncated inside policy_digest"),
        (lambda p: p[:52] + b"\x05" + p[53:], "unknown unit source"),
    ],
    ids=["presence", "policy_digest", "unit_source"],
)
def test_compact_walker_refusals(mutate, why):
    p = bytes.fromhex(BLOCKS["certified_automate"]["gate_body"][40:])
    # Offset 52 = prefix(2) + presence(2) + ask_id(16) + inputs_hash(32): the unit source byte (no prepare_id).
    assert p[52] == 0, why
    with pytest.raises(GateBlockRefused) as e:
        compact_answer_facts(mutate(p))
    assert e.value.rule == "answer_unreadable", why


def test_compact_walker_refuses_an_over_long_varint_and_an_empty_string():
    p = bytes.fromhex(BLOCKS["business_event_unit"]["gate_body"][40:])
    assert p[52] == 1  # business_event_id: digest(32) then the key id string
    at = 53 + 32
    with pytest.raises(GateBlockRefused) as e:
        compact_answer_facts(p[:at] + b"\x80" * 8 + p[at + 1 :])
    assert e.value.rule == "answer_unreadable"
    with pytest.raises(GateBlockRefused) as e:
        compact_answer_facts(p[:at] + b"\x00" + p[at + 1 :])
    assert e.value.rule == "answer_unreadable"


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
