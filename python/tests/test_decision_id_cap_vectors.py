"""L1-sdk-req P1 — the v2 decision-id length cap, driven by the cross-language vectors.

Oracle: ``conformance/v7/decision_ref_vectors.json`` ``decision_id_cap`` (hub-pinned golden bytes,
generated independently by ``scripts/decision_ref_vectors.py``), which mirrors seam-types
``DECISION_ID_V2_MAX`` / ``DECISION_ID_V2_PARTS_MAX`` and ``DecisionIdV2Error::TooLong``.
"""

from __future__ import annotations

import json
import pathlib

import pytest

import seam_sdk
from seam_sdk.ids import (
    DECISION_ID_TOO_LONG,
    DECISION_ID_V2_MAX,
    DECISION_ID_V2_PARTS_MAX,
    DecisionId,
    DecisionIdV2,
    InvalidDecisionIdError,
    parse_decision_id,
)

VECTORS = json.loads(
    (
        pathlib.Path(__file__).parents[2]
        / "conformance"
        / "v7"
        / "decision_ref_vectors.json"
    ).read_text()
)["decision_id_cap"]
CASES = VECTORS["cases"]
UUID = "0193a5b2-7c4e-7d10-8f00-000000000001"


def test_the_constants_match_the_vectors_and_the_runtime():
    assert VECTORS["parts_max"] == DECISION_ID_V2_PARTS_MAX == 85
    assert VECTORS["id_max"] == DECISION_ID_V2_MAX == 128
    assert seam_sdk.DECISION_ID_V2_MAX == 128
    assert seam_sdk.DECISION_ID_V2_PARTS_MAX == 85
    assert seam_sdk.DECISION_ID_TOO_LONG == "decision_id_too_long"
    assert len(CASES) == 4
    assert {c["expect"] for c in CASES} == {"accept", DECISION_ID_TOO_LONG}


@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_each_cap_vector(case):
    did = case["decision_id"]
    assert len(did) == case["id_len"]
    assert (
        len(case["tenant"]) + len(case["flow_id"]) + len(case["placement"])
        == case["parts_len"]
    )
    if case["expect"] == "accept":
        parsed = parse_decision_id(did)
        assert isinstance(parsed, DecisionIdV2)
        assert (parsed.tenant, parsed.flow_id) == (case["tenant"], case["flow_id"])
    else:
        with pytest.raises(InvalidDecisionIdError) as e:
            parse_decision_id(did)
        assert e.value.reason.startswith(DECISION_ID_TOO_LONG)


@pytest.mark.parametrize(
    ("placement", "budget"), [("l", 84), ("s1", 83), ("s4294967295", 74)]
)
def test_the_boundary_for_every_placement_width(placement, budget):
    tenant = "t" * 40
    ok = f"dec:{tenant}:{'f' * (budget - 40)}:{placement}:{UUID}"
    assert len(ok) == DECISION_ID_V2_MAX
    assert isinstance(parse_decision_id(ok), DecisionIdV2)
    over = f"dec:{tenant}:{'f' * (budget - 39)}:{placement}:{UUID}"
    with pytest.raises(InvalidDecisionIdError, match=DECISION_ID_TOO_LONG):
        parse_decision_id(over)


def test_the_cap_is_checked_after_the_other_parts_in_the_runtimes_order():
    # A reserved flow id over the cap is refused as reserved, not as too long.
    with pytest.raises(InvalidDecisionIdError, match="reserved"):
        parse_decision_id(f"dec:{'t' * 80}:_x{'f' * 10}:l:{UUID}")


def test_a_v1_id_is_not_capped():
    v1 = f"dec:{'t' * 128}:{UUID}"
    assert len(v1) > DECISION_ID_V2_MAX
    assert isinstance(parse_decision_id(v1), DecisionId)
