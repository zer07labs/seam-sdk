"""An outcome reported right after its decision arrives once, and a lost reply is noted.

A runtime can acknowledge a decision a moment before a read finds it. ``ReportOutcome`` is then refused
``FAILED_PRECONDITION`` with reason ``RECORD_UNAVAILABLE``, and nothing is recorded. Only that refusal is
tried again, for a limited time and with the same idempotency key. ``NOT_FOUND`` is a real miss.

The server here is a real gRPC server and as strict as the runtime: it records once per key, and refuses a
key that comes back with another body.
"""

from __future__ import annotations

import asyncio
import threading
import time
from concurrent import futures
from types import SimpleNamespace

import grpc
import pytest

from seam_sdk import Agent, SeamClient, _outcome
from seam_sdk._gen.seam.api.v1 import seam_pb2 as pb
from seam_sdk._gen.seam.api.v1 import seam_pb2_grpc as rpc
from seam_sdk.aio import SeamClient as AioSeamClient
from seam_sdk.errors import (
    DeadlineExceededError,
    FailedPreconditionError,
    ResourceExhaustedError,
    SeamRpcError,
)
from test_error_details import KEY, error_info, status

DECISION = "dec:t:s1"


class _Runtime(rpc.SeamCoordinationServicer):
    """Knows ``DECISION``, and finds it from call number ``visible_from`` on."""

    def __init__(self) -> None:
        self.visible_from = 1
        self.refuse_with: tuple[grpc.StatusCode, str] | None = None
        self.lose_reply = False
        self.reject_ticket: bytes | None = None
        self.requests: list[bytes] = []
        self.tickets: list[bytes | None] = []
        self.recorded: dict[str, bytes] = {}
        self.release = threading.Event()

    @staticmethod
    def _refuse(context, code: grpc.StatusCode, reason: str) -> None:
        context.set_trailing_metadata(
            ((KEY, status(code.value[0], error_info(reason))),)
        )
        context.abort(code, reason)

    def ReportOutcome(self, request, context):
        raw = request.SerializeToString(deterministic=True)
        self.requests.append(raw)
        ticket = dict(context.invocation_metadata()).get("x-seam-ticket-bin")
        self.tickets.append(ticket)
        if self.reject_ticket and ticket == self.reject_ticket:
            if len(self.requests) > 1:
                self._refuse(context, grpc.StatusCode.UNAUTHENTICATED, "IDENTITY")
        if self.refuse_with:
            self._refuse(context, *self.refuse_with)
        if request.decision_id != DECISION:
            context.abort(
                grpc.StatusCode.NOT_FOUND, f"no decision {request.decision_id}"
            )
        if len(self.requests) < self.visible_from:
            self._refuse(
                context, grpc.StatusCode.FAILED_PRECONDITION, "RECORD_UNAVAILABLE"
            )
        if self.recorded.setdefault(request.idempotency_key, raw) != raw:
            self._refuse(context, grpc.StatusCode.INVALID_ARGUMENT, "COORDINATION")
        if self.lose_reply:
            self.release.wait(5)
        return pb.ReportOutcomeResponse(recorded=True)


@pytest.fixture
def runtime():
    servicer = _Runtime()
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=2))
    rpc.add_SeamCoordinationServicer_to_server(servicer, server)
    servicer.target = f"127.0.0.1:{server.add_insecure_port('127.0.0.1:0')}"
    server.start()
    yield servicer
    servicer.release.set()
    server.stop(None).wait()


@pytest.fixture(params=["sync", "aio"])
def report(request, runtime):
    def sync(decision_id=DECISION, **kw):
        with grpc.insecure_channel(runtime.target) as channel:
            return SeamClient(channel).report_outcome(
                decision_id, True, "qa", idempotency_key="review-77", **kw
            )

    async def aio(decision_id=DECISION, **kw):
        async with grpc.aio.insecure_channel(runtime.target) as channel:
            return await AioSeamClient(channel).report_outcome(
                decision_id, True, "qa", idempotency_key="review-77", **kw
            )

    if request.param == "sync":
        return sync
    return lambda *a, **kw: asyncio.run(aio(*a, **kw))


def test_an_outcome_reported_right_after_its_decision_arrives_once(runtime, report):
    runtime.visible_from = 4
    assert report() is True
    assert len(runtime.requests) == 4
    assert len(set(runtime.requests)) == 1, (
        "every attempt carries the same key and body"
    )
    assert list(runtime.recorded) == ["review-77"]


def test_a_known_decision_is_reported_with_one_call(runtime, report):
    assert report() is True
    assert len(runtime.requests) == 1


def test_the_retry_ends_and_the_refusal_is_raised(runtime, report, monkeypatch):
    monkeypatch.setattr(_outcome, "OUTCOME_NOT_YET_KNOWN_RETRY_S", 0.4)
    runtime.visible_from = 10**9
    started = time.monotonic()
    with pytest.raises(FailedPreconditionError) as refused:
        report()
    assert time.monotonic() - started < 3
    assert refused.value.reason == "RECORD_UNAVAILABLE"
    assert refused.value.may_have_happened is False
    assert 2 <= len(runtime.requests) <= 12
    assert runtime.recorded == {}


def test_an_unknown_decision_is_not_tried_again(runtime, report):
    with pytest.raises(SeamRpcError) as refused:
        report("dec:t:nobody")
    assert refused.value.code() is grpc.StatusCode.NOT_FOUND
    assert refused.value.may_have_happened is False
    assert len(runtime.requests) == 1


@pytest.mark.parametrize(
    ("code", "reason", "may_have_happened"),
    [
        # The same status with another reason, and the same reason on another status.
        ("FAILED_PRECONDITION", "REFUSAL_UNRECORDED", False),
        ("UNAVAILABLE", "RECORD_UNAVAILABLE", True),
        ("RESOURCE_EXHAUSTED", "QUOTA_EXCEEDED", False),
        ("INVALID_ARGUMENT", "COORDINATION", False),
        ("PERMISSION_DENIED", "SUBJECT_KIND_CONFINED", False),
        ("UNAUTHENTICATED", "IDENTITY", False),
        # The runtime may have written before it failed.
        ("INTERNAL", "STORE", True),
        ("UNKNOWN", "STORE", True),
        ("ABORTED", "STORE", True),
    ],
)
def test_nothing_else_is_tried_again(runtime, report, code, reason, may_have_happened):
    runtime.refuse_with = (grpc.StatusCode[code], reason)
    with pytest.raises(SeamRpcError) as refused:
        report()
    assert refused.value.may_have_happened is may_have_happened
    assert len(runtime.requests) == 1


def test_a_lost_reply_is_noted_and_the_same_report_again_records_nothing_new(
    runtime, report
):
    runtime.lose_reply = True
    with pytest.raises(DeadlineExceededError) as lost:
        report(timeout=0.3)
    assert lost.value.may_have_happened is True
    assert len(runtime.requests) == 1, "a lost reply is not tried again by itself"
    assert list(runtime.recorded) == ["review-77"], "and it did happen"

    runtime.lose_reply = False
    assert report() is True
    assert list(runtime.recorded) == ["review-77"]


def test_a_reply_lost_after_a_not_yet_known_is_noted_too(runtime, report):
    runtime.visible_from = 2
    runtime.lose_reply = True
    with pytest.raises(DeadlineExceededError) as lost:
        report(timeout=0.3)
    assert lost.value.may_have_happened is True
    assert len(runtime.requests) == 2


def test_the_note_survives_pickling_and_is_absent_elsewhere():
    import pickle

    error = DeadlineExceededError(grpc.StatusCode.DEADLINE_EXCEEDED, "late")
    assert error.may_have_happened is None
    assert pickle.loads(pickle.dumps(error)).may_have_happened is None
    error.may_have_happened = True
    again = pickle.loads(pickle.dumps(error))
    assert (again.may_have_happened, again.details()) == (True, "late")


@pytest.mark.parametrize("kind", ["sync", "aio"])
def test_a_reply_too_large_to_receive_may_have_happened(runtime, kind):
    """gRPC itself answers ``RESOURCE_EXHAUSTED`` here, after the runtime recorded the report."""
    options = [("grpc.max_receive_message_length", 1)]

    async def aio():
        async with grpc.aio.insecure_channel(runtime.target, options) as channel:
            await AioSeamClient(channel).report_outcome(
                DECISION, True, idempotency_key="review-77"
            )

    with pytest.raises(ResourceExhaustedError) as lost:
        if kind == "aio":
            asyncio.run(aio())
        else:
            with grpc.insecure_channel(runtime.target, options) as channel:
                SeamClient(channel).report_outcome(
                    DECISION, True, idempotency_key="review-77"
                )
    assert list(runtime.recorded) == ["review-77"]
    assert lost.value.may_have_happened is True


def _report_as_agent(cls, runtime, monkeypatch, on_refresh=lambda: None) -> bool:
    """One report by a bound agent whose ticket is ``old``, and ``new`` after the refresh."""

    def refresh(*a):
        on_refresh()
        return b"new"

    async def aio_old(*a):
        return b"old"

    async def aio_refresh(*a):
        return refresh()

    is_sync = cls is SeamClient
    monkeypatch.setattr(cls, "_ticket_for", (lambda *a: b"old") if is_sync else aio_old)
    monkeypatch.setattr(cls, "_refresh_ticket", refresh if is_sync else aio_refresh)

    async def aio():
        async with grpc.aio.insecure_channel(runtime.target) as channel:
            return await cls(channel, agent=Agent(bytes(32))).report_outcome(
                DECISION, True, idempotency_key="review-77"
            )

    if not is_sync:
        return asyncio.run(aio())
    with grpc.insecure_channel(runtime.target) as channel:
        return cls(channel, agent=Agent(bytes(32))).report_outcome(
            DECISION, True, idempotency_key="review-77"
        )


@pytest.mark.parametrize("cls", [SeamClient, AioSeamClient])
def test_a_ticket_refresh_between_the_attempts_keeps_the_report(
    runtime, cls, monkeypatch
):
    """Not known yet, then a rejected ticket, then not known yet again, then recorded."""
    runtime.reject_ticket = b"old"
    runtime.visible_from = 4
    assert _report_as_agent(cls, runtime, monkeypatch) is True
    assert runtime.tickets == [b"old", b"old", b"new", b"new"]
    assert len(set(runtime.requests)) == 1
    assert list(runtime.recorded) == ["review-77"]


@pytest.mark.parametrize("cls", [SeamClient, AioSeamClient])
def test_a_ticket_refresh_does_not_start_the_time_limit_again(
    runtime, cls, monkeypatch
):
    clock = SimpleNamespace(now=1000.0)
    monkeypatch.setattr(_outcome, "time", SimpleNamespace(monotonic=lambda: clock.now))

    def slow_refresh() -> None:
        clock.now += _outcome.OUTCOME_NOT_YET_KNOWN_RETRY_S - 0.01

    runtime.reject_ticket = b"old"
    runtime.visible_from = 6  # a limit that started again would get there
    with pytest.raises(FailedPreconditionError):
        _report_as_agent(cls, runtime, monkeypatch, slow_refresh)
    assert runtime.tickets == [b"old", b"old", b"new"]
    assert runtime.recorded == {}
