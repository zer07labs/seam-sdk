"""Stage B ids (`seam_sdk.ids`): UUIDv7 session ids, v1/v2 decision ids, caller flow ids.

The cases come from ``conformance/sdk_id_vectors.json``, which every SDK language loads, so the five
implementations are checked against one table authored from the runtime grammar (seamd-v0.162.0).
"""

from __future__ import annotations

import json
import pathlib
import time
import uuid

import pytest

import seam_sdk
from seam_sdk.ids import (
    DecisionId,
    DecisionIdV2,
    InvalidDecisionIdError,
    InvalidFlowIdError,
    InvalidSessionIdError,
    _uuid7_from,
    decision_id_for_session,
    is_reserved_flow_id,
    is_valid_session_id,
    new_session_id,
    parse_decision_id,
    session_id_unix_ms,
    validate_flow_id,
    validate_session_id,
)

VECTORS = json.loads(
    (
        pathlib.Path(__file__).parents[2] / "conformance" / "sdk_id_vectors.json"
    ).read_text()
)
V4 = "8f14e45f-ceea-467a-9575-6c2b2a1f8d3e"
V7 = "01890a5d-ac96-774b-bcce-b302099a8057"


@pytest.mark.parametrize("case", VECTORS["uuid7_construction"]["cases"])
def test_uuid7_construction_is_byte_exact(case):
    assert _uuid7_from(case["unix_ms"], bytes.fromhex(case["rand_hex"])) == case["uuid"]


@pytest.mark.parametrize("ms", VECTORS["uuid7_construction"]["refused_unix_ms"])
def test_uuid7_refuses_a_clock_outside_48_bits(ms):
    with pytest.raises(ValueError):
        _uuid7_from(ms, bytes(10))


def test_a_minted_id_is_a_v7_of_now():
    before = time.time_ns() // 1_000_000
    sid = new_session_id()
    after = time.time_ns() // 1_000_000
    assert validate_session_id(sid) == sid
    assert uuid.UUID(sid).version == 7
    assert uuid.UUID(sid).variant == uuid.RFC_4122
    assert before <= session_id_unix_ms(sid) <= after


def test_minted_ids_differ():
    assert len({new_session_id() for _ in range(1000)}) == 1000


@pytest.mark.parametrize("sid", VECTORS["session_ids"]["valid"])
def test_valid_session_ids(sid):
    assert validate_session_id(sid) == sid
    assert is_valid_session_id(sid)


@pytest.mark.parametrize(
    "case", VECTORS["session_ids"]["invalid"], ids=lambda c: c["why"]
)
def test_invalid_session_ids(case):
    sid = case["id"]
    assert not is_valid_session_id(sid)
    with pytest.raises(InvalidSessionIdError) as excinfo:
        validate_session_id(sid)
    if sid:
        assert sid not in str(excinfo.value), (
            "the id is not echoed, matching the runtime"
        )


def test_a_uuid4_is_refused():
    assert not is_valid_session_id(str(uuid.uuid4()))


def test_a_non_string_session_id_is_refused_not_raised_as_typeerror():
    assert not is_valid_session_id(None)
    with pytest.raises(InvalidSessionIdError):
        validate_session_id(123)  # type: ignore[arg-type]


@pytest.mark.parametrize("fid", VECTORS["flow_ids"]["caller_valid"])
def test_caller_flow_ids(fid):
    assert validate_flow_id(fid) == fid


@pytest.mark.parametrize(
    "case", VECTORS["flow_ids"]["caller_invalid"], ids=lambda c: c["why"]
)
def test_refused_caller_flow_ids(case):
    with pytest.raises(InvalidFlowIdError):
        validate_flow_id(case["id"])
    assert is_reserved_flow_id(case["id"]) == (case["why"] == "reserved")


@pytest.mark.parametrize(
    "case", VECTORS["decision_ids"]["valid"], ids=lambda c: c["id"]
)
def test_valid_decision_ids(case):
    parsed = parse_decision_id(case["id"])
    assert parsed.tenant == case["tenant"]
    assert parsed.session_id == case["session_id"]
    assert str(parsed) == case["id"]
    if case["form"] == 1:
        assert parsed == DecisionId(case["tenant"], case["session_id"])
    else:
        assert isinstance(parsed, DecisionIdV2)
        assert (parsed.flow_id, parsed.env, parsed.version) == (
            case["flow_id"],
            case["env"],
            case["version"],
        )


@pytest.mark.parametrize(
    "case", VECTORS["decision_ids"]["invalid"], ids=lambda c: c["why"]
)
def test_invalid_decision_ids(case):
    with pytest.raises(InvalidDecisionIdError):
        parse_decision_id(case["id"])


def test_a_v2_id_does_not_unpack_as_a_v1_pair():
    with pytest.raises(TypeError):
        _tenant, _session = parse_decision_id(f"dec:acme:payments:l:{V7}")  # type: ignore[misc]


def test_the_v1_builder_keeps_the_legacy_session_rule():
    # Records of pre-Stage-B sessions (v4 or token ids) stay addressable.
    assert decision_id_for_session("acme", V4) == f"dec:acme:{V4}"
    assert decision_id_for_session("acme", "A" * 22) == f"dec:acme:{'A' * 22}"
    with pytest.raises(InvalidDecisionIdError):
        decision_id_for_session("acme", "short")
    with pytest.raises(InvalidDecisionIdError):
        decision_id_for_session("a" * 129, V4)


def test_the_helpers_are_exported():
    for name in (
        "CONTROL_FLOW_ID",
        "DEFAULT_FLOW_ID",
        "DecisionId",
        "DecisionIdV2",
        "InvalidDecisionIdError",
        "InvalidFlowIdError",
        "InvalidSessionIdError",
        "decision_id_for_session",
        "is_reserved_flow_id",
        "is_valid_session_id",
        "new_session_id",
        "parse_decision_id",
        "session_id_unix_ms",
        "validate_flow_id",
        "validate_session_id",
    ):
        assert hasattr(seam_sdk, name), name


@pytest.mark.parametrize(
    "did,want",
    [
        (f"dec:acme:{V4}", ("acme", V4)),
        ("dec:acme:any-legacy-session", ("acme", "any-legacy-session")),
        (f"dec:acme:payments:l:{V7}", ("acme", V7)),
        (f"dec:acme:payments:s3:{V7}", ("acme", V7)),
        (f"dec:acme:payments:s0:{V7}", None),  # a malformed v2 is not read as v1
        ("nope", None),
    ],
)
def test_the_commitment_binding_reads_the_session_of_either_form(did, want):
    """`verify_commitment` binds every sealed voter record to the decision id's session: from SB-F3
    the runtime mints v2 ids, whose session is the last part, not everything after the tenant."""
    from seam_sdk.client import _decision_of

    assert _decision_of(did) == want


def test_a_huge_sandbox_version_is_a_typed_refusal_not_a_value_error():
    """`int()` on a >4300-digit string raises a plain ValueError (3.11+); the parse caps the digits first."""
    from seam_sdk.client import _decision_of

    did = f"dec:acme:payments:s{'1' * 5000}:{V7}"
    with pytest.raises(InvalidDecisionIdError):
        parse_decision_id(did)
    assert _decision_of(did) is None
