"""P3 (Stage B, runtime 0.162.0) — refusal classification: ``ABORTED``, the Gate act-by refusals, ``STEP_GAP``
and the refused admission nonce.

Everything keys on ``ErrorInfo.reason`` in the Seam domain, never on the status alone. The oracle for the
Gate table is seam-runtime ``seam_traits::GateRefusalCode`` at ``seamd-v0.162.0`` and seamd's
``gate_refusal_wire_class_per_code_grpc``: ``GATE_UNAVAILABLE`` is UNAVAILABLE (the outage class),
``GATE_ANSWER_LOST`` is ABORTED, every other code FAILED_PRECONDITION.
"""

from __future__ import annotations

import grpc
import pytest

from seam_sdk import (
    GATE_REFUSAL_REASONS,
    REFUSED_CHALLENGE_TEXTS,
    AbortedError,
    GATE_LIFECYCLE_NOT_BUILT_REASON,
    GateRetry,
    GateRetryClass,
    UnauthenticatedError,
    gate_refusal,
    gate_refusal_field,
    gate_retry,
    gate_retry_class,
    is_lifecycle_not_built,
    is_gate_outage,
    is_refused_challenge,
    is_retryable,
    map_rpc_error,
    refused_challenge_hint,
    step_gap,
)
from seam_sdk.errors import SeamRpcError

from test_error_details import KEY, error_info, status

U = grpc.StatusCode


class _Raw(grpc.RpcError):
    def __init__(self, code, trailing, details="refused"):
        self._code, self._trailing, self._details = code, trailing, details

    def code(self):
        return self._code

    def details(self):
        return self._details

    def trailing_metadata(self):
        return self._trailing


def _err(code, reason=None, details="refused", domain=None, **metadata) -> SeamRpcError:
    if reason is None:
        return map_rpc_error(_Raw(code, (), details))
    info = (
        error_info(reason, **metadata)
        if domain is None
        else error_info(reason, domain, **metadata)
    )
    return map_rpc_error(_Raw(code, ((KEY, status(code.value[0], info)),), details))


#: (reason, the runtime's status, gate_retry, is_gate_outage, retry_class) — seam-runtime
#: ``docs/specs/error-model.md`` "Gate refusals" (L0.5c, frozen) and ``GateRefusalCode::{ALL, retry_class,
#: wire_class}``, in declaration order.
GATE_TABLE = [
    ("GATE_DISAGREES", U.FAILED_PRECONDITION, None, False, "comply"),
    ("GATE_ESCALATE", U.FAILED_PRECONDITION, None, False, "escalate"),
    ("GATE_UNAVAILABLE", U.UNAVAILABLE, None, True, "retry_later"),
    ("GATE_INVALID_RESPONSE", U.FAILED_PRECONDITION, None, False, "retry_later"),
    ("GATE_REJECTED", U.FAILED_PRECONDITION, None, False, "fix_input"),
    ("GATE_STALE_ANSWER", U.FAILED_PRECONDITION, None, False, "fallback"),
    ("PAUSED", U.FAILED_PRECONDITION, None, False, "wait"),
    ("INVALID_CASE", U.INVALID_ARGUMENT, None, False, "fix_input"),
    ("GATE_ANSWER_EXPIRED", U.FAILED_PRECONDITION, GateRetry.RESEAL, False, "reask"),
    ("GATE_ANSWER_LOST", U.ABORTED, GateRetry.NEW_ATTEMPT, False, "reask"),
    ("GATE_LIFECYCLE_NOT_BUILT", U.INVALID_ARGUMENT, None, False, "upgrade"),
]


def test_the_table_is_every_runtime_gate_code_in_order():
    assert len(GATE_TABLE) == 11
    assert tuple(r for r, *_ in GATE_TABLE) == GATE_REFUSAL_REASONS


def test_the_retry_class_vocabulary_is_the_runtimes_eight():
    assert [c.value for c in GateRetryClass] == [
        "comply",
        "escalate",
        "retry_later",
        "fix_input",
        "reask",
        "fallback",
        "wait",
        "upgrade",
    ]


@pytest.mark.parametrize(
    ("reason", "code", "retry", "outage", "cls"),
    GATE_TABLE,
    ids=[r for r, *_ in GATE_TABLE],
)
def test_each_gate_code_classifies_from_its_reason(reason, code, retry, outage, cls):
    err = _err(code, reason)
    assert gate_refusal(err) == reason
    assert gate_retry(err) is retry
    assert is_gate_outage(err) is outage
    assert gate_retry_class(err) is GateRetryClass(cls)
    assert is_lifecycle_not_built(err) is (reason == GATE_LIFECYCLE_NOT_BUILT_REASON)
    # A known code's class is the frozen table's: a trailer cannot re-class it.
    other_cls = "wait" if cls != "wait" else "comply"
    assert gate_retry_class(
        _err(code, reason, retry_class=other_cls)
    ) is GateRetryClass(cls)
    assert not is_retryable(err), "a Gate refusal is never the blind transport retry"
    # The reason decides, not the status: the same code under every other status classifies the same.
    for other in (U.FAILED_PRECONDITION, U.ABORTED, U.UNAVAILABLE, U.INTERNAL):
        moved = _err(other, reason)
        assert (gate_refusal(moved), gate_retry(moved), is_gate_outage(moved)) == (
            reason,
            retry,
            outage,
        )


@pytest.mark.parametrize("reason", ["GATE_ANSWER_EXPIRED", "GATE_ANSWER_LOST"])
@pytest.mark.parametrize("code", [U.UNAVAILABLE, U.ABORTED, U.FAILED_PRECONDITION])
def test_the_act_by_codes_are_never_the_outage_class(reason, code):
    assert is_gate_outage(_err(code, reason)) is False


def test_an_unknown_gate_code_is_a_gate_refusal_but_neither_outage_nor_retry():
    err = _err(U.FAILED_PRECONDITION, "GATE_FUTURE_CODE")
    assert gate_refusal(err) == "GATE_FUTURE_CODE"
    assert gate_retry(err) is None
    assert gate_retry_class(err) is None
    assert not is_gate_outage(err)
    assert not is_retryable(err)
    assert not is_lifecycle_not_built(err)


@pytest.mark.parametrize(
    ("wire", "want"),
    [
        ("upgrade", GateRetryClass.UPGRADE),
        ("wait", GateRetryClass.WAIT),
        ("bogus", None),
        ("", None),
    ],
)
def test_an_unknown_gate_code_takes_a_known_wire_retry_class_only(wire, want):
    err = _err(U.FAILED_PRECONDITION, "GATE_FUTURE_CODE", retry_class=wire)
    assert gate_retry_class(err) is want


@pytest.mark.parametrize(
    "reason", ["NOT_PAUSED", "PAUSED_X", "paused", "INVALID_CASES", "CASE"]
)
def test_only_the_two_exact_unprefixed_codes_are_gate_refusals(reason):
    err = _err(U.FAILED_PRECONDITION, reason, retry_class="wait", field="gate_case")
    assert gate_refusal(err) is None
    assert gate_retry_class(err) is None
    assert gate_refusal_field(err) is None


def test_the_field_names_the_offending_request_field():
    err = _err(
        U.INVALID_ARGUMENT,
        GATE_LIFECYCLE_NOT_BUILT_REASON,
        retry_class="upgrade",
        field="gate_case",
    )
    assert is_lifecycle_not_built(err)
    assert gate_refusal_field(err) == "gate_case"
    case = _err(
        U.INVALID_ARGUMENT, "INVALID_CASE", retry_class="fix_input", field="unit"
    )
    assert gate_refusal_field(case) == "unit"


def test_the_prepare_verb_refusal_has_no_field():
    err = _err(
        U.INVALID_ARGUMENT, GATE_LIFECYCLE_NOT_BUILT_REASON, retry_class="upgrade"
    )
    assert is_lifecycle_not_built(err)
    assert gate_refusal_field(err) is None
    assert (
        gate_refusal_field(_err(U.INVALID_ARGUMENT, "INVALID_CASE", field="")) is None
    )


def test_a_lifecycle_reason_in_a_foreign_domain_is_not_seams():
    err = _err(U.INVALID_ARGUMENT, "PAUSED", domain="example.com", field="gate_case")
    assert gate_refusal(err) is None
    assert gate_refusal_field(err) is None
    assert not is_lifecycle_not_built(
        _err(U.INVALID_ARGUMENT, GATE_LIFECYCLE_NOT_BUILT_REASON, domain="x")
    )


def test_aborted_maps_to_aborted_error_and_without_a_reason_is_no_gate_refusal():
    err = _err(U.ABORTED)
    assert type(err) is AbortedError
    assert err.code() is U.ABORTED
    assert gate_refusal(err) is None
    assert gate_retry(err) is None
    assert not is_gate_outage(err)
    assert step_gap(err) is None


def test_a_gate_reason_in_a_foreign_domain_is_not_seams():
    err = _err(U.ABORTED, "GATE_ANSWER_LOST", domain="example.com")
    assert gate_refusal(err) is None
    assert gate_retry(err) is None


def test_non_rpc_errors_classify_as_nothing():
    for exc in (ValueError("GATE_ANSWER_LOST"), RuntimeError()):
        assert gate_refusal(exc) is None
        assert gate_retry(exc) is None
        assert gate_retry_class(exc) is None
        assert gate_refusal_field(exc) is None
        assert not is_lifecycle_not_built(exc)
        assert not is_gate_outage(exc)
        assert step_gap(exc) is None
        assert not is_refused_challenge(exc)
        assert refused_challenge_hint(exc) is None


@pytest.mark.parametrize(
    ("metadata", "want"),
    [
        ({"last_step_held": "0"}, 0),
        ({"last_step_held": "7"}, 7),
        ({"last_step_held": "4294967295"}, 4294967295),
        ({}, None),
        ({"other": "7"}, None),
        ({"last_step_held": ""}, None),
        ({"last_step_held": "-1"}, None),
        ({"last_step_held": "+7"}, None),
        ({"last_step_held": "07"}, None),
        ({"last_step_held": "7.0"}, None),
        ({"last_step_held": " 7"}, None),
        ({"last_step_held": "0x7"}, None),
        ({"last_step_held": "4294967296"}, None),
        ({"last_step_held": "99999999999"}, None),
        ({"last_step_held": "٧"}, None),
    ],
    ids=lambda v: repr(v),
)
def test_step_gap_reads_a_canonical_u32_or_nothing(metadata, want):
    err = _err(U.FAILED_PRECONDITION, "STEP_GAP", **metadata)
    assert step_gap(err) == want
    assert gate_refusal(err) is None


def test_last_step_held_on_another_reason_is_not_a_step_gap():
    assert (
        step_gap(_err(U.FAILED_PRECONDITION, "WRONG_CELL", last_step_held="7")) is None
    )


@pytest.mark.parametrize("text", REFUSED_CHALLENGE_TEXTS)
def test_both_nonce_texts_are_a_refused_challenge_with_their_hint(text):
    err = _err(U.UNAUTHENTICATED, details=f"admission refused: {text}")
    assert type(err) is UnauthenticatedError
    assert is_refused_challenge(err)
    assert refused_challenge_hint(err) == text


def test_a_refused_challenge_keys_on_the_status_not_the_text():
    err = _err(U.UNAUTHENTICATED, details="unauthenticated")
    assert is_refused_challenge(err)
    assert refused_challenge_hint(err) is None


def test_the_nonce_text_under_another_status_is_not_a_refused_challenge():
    err = _err(U.FAILED_PRECONDITION, details=REFUSED_CHALLENGE_TEXTS[0])
    assert not is_refused_challenge(err)
    assert refused_challenge_hint(err) is None
