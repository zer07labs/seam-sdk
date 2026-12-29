"""`report_outcome(label=, label_class=, source_event_id=, decision_context=)` (learn-from-decisions,
decision lifecycle; `ReportOutcomeRequest` tags 8-11).

Absent arguments keep today's bytes on the wire (byte comparison against the hand-derived pre-BP-2
golden shared with `test_report_outcome_reward.py`). The client-side checks mirror the proto text and
the runtime's domain-free shape rules, and refuse before any network call.
"""

from __future__ import annotations

import asyncio

import pytest

from seam_sdk import SeamClient
from seam_sdk._gen.seam.api.v1 import seam_pb2 as pb
from seam_sdk._outcome import _LABEL_CLASSES
from seam_sdk.aio import SeamClient as AioSeamClient

# Hand-derived (not produced by protobuf): 0a 08 "dec:t:s1" | 10 01 | 1a 02 "qa" | 22 09 "review-77".
# The same bytes as `test_report_outcome_reward.GOLDEN_PRE_BP2`: a call with none of the label
# arguments must keep producing exactly these.
GOLDEN_NO_LABELS = "0a086465633a743a733110011a02716122097265766965772d3737"
# Plus label="fraud" (42 05 | 8 LEN), label_class=SETTLED (48 01 | 9 VARINT),
# source_event_id="chargeback-9" (52 0c | 10 LEN) and decision_context="ctx" (5a 03 | 11 LEN).
# The result (RIGHT) is the last field of every report.
RIGHT = "6001"
GOLDEN_LABELLED = (
    GOLDEN_NO_LABELS
    + "4205"
    + b"fraud".hex()
    + "4801"
    + "520c"
    + b"chargeback-9".hex()
    + "5a03"
    + b"ctx".hex()
)


class _Coord:
    def __init__(self, seen: list):
        self._seen = seen

    def ReportOutcome(self, req, **kw):
        self._seen.append(req)
        return pb.ReportOutcomeResponse(recorded=True)


class _AioCoord(_Coord):
    async def ReportOutcome(self, req, **kw):  # type: ignore[override]
        return _Coord.ReportOutcome(self, req, **kw)


def _clients(seen: list):
    sync = object.__new__(SeamClient)
    sync._coord = _Coord(seen)
    aio = object.__new__(AioSeamClient)
    aio._coord = _AioCoord(seen)
    return sync, aio


def _run(out):
    return asyncio.run(out) if asyncio.iscoroutine(out) else out


def _report(client, **kw):
    return _run(
        client.report_outcome("dec:t:s1", True, "qa", idempotency_key="review-77", **kw)
    )


BOTH = pytest.mark.parametrize("which", [0, 1], ids=["sync", "aio"])


@BOTH
def test_omitting_every_label_argument_is_byte_identical_to_today(which: int) -> None:
    seen: list = []
    assert _report(_clients(seen)[which]) is True
    assert seen[0].SerializeToString().hex() == GOLDEN_NO_LABELS + RIGHT


@BOTH
def test_explicit_none_is_byte_identical_to_today(which: int) -> None:
    seen: list = []
    _report(
        _clients(seen)[which],
        label=None,
        label_class=None,
        source_event_id=None,
        decision_context=None,
    )
    (req,) = seen
    assert req.SerializeToString().hex() == GOLDEN_NO_LABELS + RIGHT
    for f in ("label", "label_class", "source_event_id", "decision_context"):
        assert not req.HasField(f)


@BOTH
def test_the_fields_ride_on_the_wire(which: int) -> None:
    seen: list = []
    _report(
        _clients(seen)[which],
        label="fraud",
        label_class=pb.LABEL_CLASS_SETTLED,
        source_event_id="chargeback-9",
        decision_context="ctx",
    )
    (req,) = seen
    assert req.SerializeToString(deterministic=True).hex() == GOLDEN_LABELLED + RIGHT


@BOTH
def test_the_enum_name_and_the_number_send_the_same_bytes(which: int) -> None:
    seen: list = []
    c = _clients(seen)[which]
    for cls in (1, "LABEL_CLASS_SETTLED"):
        _report(
            c,
            label="fraud",
            label_class=cls,
            source_event_id="chargeback-9",
            decision_context="ctx",
        )
    a, b = seen
    assert a.SerializeToString() == b.SerializeToString()
    assert a.SerializeToString(deterministic=True).hex() == GOLDEN_LABELLED + RIGHT


@BOTH
def test_each_field_is_independent(which: int) -> None:
    seen: list = []
    c = _clients(seen)[which]
    _report(c, label="ok")
    _report(c, source_event_id="e")
    _report(c, decision_context="")
    _report(c, label_class="LABEL_CLASS_EXECUTION")
    r0, r1, r2, r3 = seen
    assert r0.label == "ok" and r0.HasField("label") and not r0.HasField("label_class")
    assert r1.HasField("source_event_id") and not r1.HasField("label")
    # Opaque and optional: an empty context is still present on the wire.
    assert r2.HasField("decision_context") and r2.decision_context == ""
    assert r3.label_class == pb.LABEL_CLASS_EXECUTION and not r3.HasField("label")


@BOTH
@pytest.mark.parametrize(
    "cls", [1, 2, 4, "LABEL_CLASS_PROVISIONAL", "LABEL_CLASS_ADJUDICATION"]
)
def test_every_labelled_class_is_sent_with_a_label(which: int, cls) -> None:
    seen: list = []
    _report(_clients(seen)[which], label="x", label_class=cls)
    assert seen[0].HasField("label_class")


def test_the_name_table_matches_the_generated_enum() -> None:
    assert _LABEL_CLASSES == dict(pb.LabelClass.items())


# ── refusals: each raises before any network call (nothing reaches the stub) ───────────────────


REFUSED = [
    # label_class: UNSPECIFIED sent explicitly, as a number and as a name
    ({"label": "x", "label_class": 0}, ValueError),
    ({"label": "x", "label_class": "LABEL_CLASS_UNSPECIFIED"}, ValueError),
    # label_class: unknown number, unknown or short name, wrong types
    ({"label": "x", "label_class": 5}, ValueError),
    ({"label": "x", "label_class": -1}, ValueError),
    ({"label": "x", "label_class": "SETTLED"}, ValueError),
    ({"label": "x", "label_class": "label_class_settled"}, ValueError),
    ({"label": "x", "label_class": True}, TypeError),
    ({"label": "x", "label_class": 1.0}, TypeError),
    # label required with SETTLED / PROVISIONAL / ADJUDICATION, refused with EXECUTION
    ({"label_class": 1}, ValueError),
    ({"label_class": "LABEL_CLASS_PROVISIONAL"}, ValueError),
    ({"label_class": 4}, ValueError),
    ({"label": "x", "label_class": 3}, ValueError),
    ({"label": "x", "label_class": "LABEL_CLASS_EXECUTION"}, ValueError),
    # label grammar: 1-128 scalar values, none in Cc
    ({"label": ""}, ValueError),
    ({"label": "a" * 129}, ValueError),
    ({"label": "a\nb"}, ValueError),
    ({"label": "a\x00"}, ValueError),
    ({"label": "a\x7f"}, ValueError),
    ({"label": "a\x85"}, ValueError),  # C1 control
    ({"label": "\ud800"}, ValueError),  # lone surrogate: not a scalar value
    ({"label": b"x"}, TypeError),
    # source_event_id: 1-256 UTF-8 bytes
    ({"source_event_id": ""}, ValueError),
    ({"source_event_id": "a" * 257}, ValueError),
    ({"source_event_id": "é" * 129}, ValueError),  # 258 bytes, 129 characters
    ({"source_event_id": "\udfff"}, ValueError),
    ({"source_event_id": 7}, TypeError),
    # decision_context: opaque, but a str that can go on the wire
    ({"decision_context": b"ctx"}, TypeError),
    ({"decision_context": "\ud800"}, ValueError),
]


@BOTH
@pytest.mark.parametrize("kw,exc", REFUSED)
def test_refused_before_any_network_call(which: int, kw: dict, exc: type) -> None:
    seen: list = []
    with pytest.raises(exc):
        _report(_clients(seen)[which], **kw)
    assert seen == []


@BOTH
def test_the_limits_themselves_are_accepted(which: int) -> None:
    seen: list = []
    c = _clients(seen)[which]
    _report(c, label="a" * 128)
    _report(
        c, label="é" * 128
    )  # 128 characters, 256 bytes: the label counts characters
    _report(c, label="a\u200bb\u00a0")  # Cf / Zs are not Cc
    _report(c, source_event_id="a" * 256)
    _report(c, source_event_id="é" * 128)  # exactly 256 bytes
    assert len(seen) == 5


def test_an_error_never_echoes_caller_text() -> None:
    seen: list = []
    secret = "LABEL_CLASS_customer-42"
    with pytest.raises(ValueError) as e:
        _report(_clients(seen)[0], label="x", label_class=secret)
    assert "customer-42" not in str(e.value)
    with pytest.raises(ValueError) as e:
        _report(_clients(seen)[0], label="customer-42\n")
    assert "customer-42" not in str(e.value)
