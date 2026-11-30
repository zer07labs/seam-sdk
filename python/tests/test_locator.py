"""SB-F1 locator and step position (`seam_sdk.locator_of`, `seam_sdk.step_position`).

The chain-part cases are ``conformance/sdk_id_vectors.json`` ``chain_locators``: ``ChainKey::new``
check for check, one invalid case per ``ChainKeyError`` variant.
"""

from __future__ import annotations

import json
import pathlib

import pytest

from seam_sdk import (
    ChainLocator,
    MalformedLocatorError,
    StepPosition,
    locator_of,
    step_position,
)
from seam_sdk._gen.seam.api.v1 import seam_pb2 as pb
from seam_sdk._gen.seam.event.v1 import seam_event_pb2 as ev

VECTORS = json.loads(
    (
        pathlib.Path(__file__).parents[2] / "conformance" / "sdk_id_vectors.json"
    ).read_text()
)["chain_locators"]


def _carriers(case, flow_seq=0):
    loc = ev.ChainLocator(
        flow_seq=flow_seq,
        **{k: case[k] for k in ("tenant", "flow_id", "env", "version", "stripe")},
    )
    return [pb.SessionStep(locator=loc), ev.SeamEvent(chain_locator=loc)]


@pytest.mark.parametrize(
    "case",
    VECTORS["valid"],
    ids=lambda c: f"{c['flow_id']}-{c['env']}-{c['version']}-{c['stripe']}",
)
def test_a_valid_locator_reads_typed_on_both_carriers(case):
    for msg in _carriers(case, flow_seq=2**64 - 1):
        got = locator_of(msg)
        assert got == ChainLocator(
            case["tenant"],
            case["flow_id"],
            case["env"],
            case["version"],
            case["stripe"],
            2**64 - 1,
        )
        assert got.chain == (
            case["tenant"],
            case["flow_id"],
            case["env"],
            case["version"],
            case["stripe"],
        )


@pytest.mark.parametrize(
    "case",
    VECTORS["invalid"],
    ids=lambda c: c["error"] + "-" + c["flow_id"][:8] + "-" + c["env"],
)
def test_a_malformed_locator_raises_naming_the_variant(case):
    for msg in _carriers(case):
        with pytest.raises(MalformedLocatorError) as excinfo:
            locator_of(msg)
        assert excinfo.value.error == case["error"]


def test_an_absent_locator_is_none_not_a_default():
    assert locator_of(pb.SessionStep()) is None
    assert locator_of(ev.SeamEvent()) is None


def test_the_wrong_carrier_is_a_type_error():
    with pytest.raises(TypeError):
        locator_of(pb.DecisionRecordView())  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        step_position(ev.SeamEvent())  # type: ignore[arg-type]


def test_flow_seq_zero_is_a_real_position():
    # flow_seq is 0-based: the first entry of a chain is at 0, unlike step_no.
    (step, _event) = _carriers(VECTORS["valid"][0], flow_seq=0)
    assert locator_of(step).flow_seq == 0


@pytest.mark.parametrize(
    "step_no,held,want",
    [
        (0, 0, StepPosition(None, None)),
        (3, 0, StepPosition(3, None)),
        (0, 2, StepPosition(None, 2)),
        (5, 4, StepPosition(5, 4)),
    ],
)
def test_step_position_maps_zero_to_not_reported(step_no, held, want):
    assert step_position(pb.SessionStep(step_no=step_no, last_step_held=held)) == want
