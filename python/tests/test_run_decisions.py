"""``run_decisions``: the ``RunDecisions`` batch stream, over a real gRPC server.

The wrapper is a pass-through: the caller's frames go out as they are, and each answer comes back as
it is. What it adds, and what is checked here, is that a refused frame is an answer (not an error),
that the stream's own failure is typed, that no deadline is set unless asked for, and that
``cancel()`` ends the call.
"""

from __future__ import annotations

import asyncio
import threading
from concurrent import futures

import grpc
import pytest

from seam_sdk import aio
from seam_sdk._gen.seam.api.v1 import seam_pb2 as pb
from seam_sdk._gen.seam.api.v1 import seam_pb2_grpc as rpc
from seam_sdk.client import SeamClient
from seam_sdk.errors import UnavailableError
from seam_sdk.tenant import TENANT_HEADER


class _Coordination(rpc.SeamCoordinationServicer):
    """Answers a nonce frame with a block, a decision named ``refuse`` with a refusal, any other with
    its decision, and holds the first decision back until the next frame is answered."""

    def __init__(self):
        self.tenants: list[str] = []
        self.time_remaining: float | None = None
        self.abort_after: int | None = None
        self.ended = threading.Event()

    def RunDecisions(self, request_iterator, context):  # noqa: N802
        context.add_callback(self.ended.set)
        self.time_remaining = context.time_remaining()
        self.tenants = [
            v for k, v in context.invocation_metadata() if k == TENANT_HEADER
        ]
        held = None
        for n, frame in enumerate(request_iterator, 1):
            if frame.WhichOneof("kind") == "nonces":
                yield pb.DecisionStreamResponse(
                    id=frame.id,
                    nonces=pb.NonceBlock(
                        nonces=[f"n{i}" for i in range(frame.nonces.count)],
                        receiver_aid="aid:pubkey:receiver",
                    ),
                )
            elif frame.decision.session_id == "refuse":
                yield pb.DecisionStreamResponse(
                    id=frame.id,
                    refusal=pb.FrameRefusal(
                        code=8, message="over budget", details=b"\x08\x08"
                    ),
                )
            else:
                answer = pb.DecisionStreamResponse(
                    id=frame.id,
                    decision=pb.DecisionResponse(decision_id=frame.decision.session_id),
                )
                if held is None:
                    held = answer
                else:
                    yield answer
            if self.abort_after == n:
                context.abort(grpc.StatusCode.UNAVAILABLE, "draining")
        if held is not None:
            yield held


@pytest.fixture
def server():
    srv = grpc.server(futures.ThreadPoolExecutor(max_workers=4))
    servicer = _Coordination()
    rpc.add_SeamCoordinationServicer_to_server(servicer, srv)
    port = srv.add_insecure_port("127.0.0.1:0")
    srv.start()
    yield servicer, f"127.0.0.1:{port}"
    srv.stop(None)


def _nonces(id_: int, count: int) -> pb.DecisionStreamRequest:
    return pb.DecisionStreamRequest(id=id_, nonces=pb.NonceBlockRequest(count=count))


def _decision(id_: int, session_id: str) -> pb.DecisionStreamRequest:
    return pb.DecisionStreamRequest(
        id=id_, decision=pb.RunDecisionRequest(session_id=session_id)
    )


FRAMES = [
    _nonces(1, 2),
    _decision(2, "slow"),
    _decision(3, "refuse"),
    _decision(4, "fast"),
]


def _collect(transport: str, addr: str, frames, **kwargs) -> list:
    """Every answer, through the sync or the async client."""
    if transport == "sync":
        with SeamClient.connect(addr, tenant="acme") as client:
            return list(client.run_decisions(iter(frames), **kwargs))

    async def scenario():
        async with aio.SeamClient.connect(addr, tenant="acme") as client:
            return [a async for a in client.run_decisions(frames, **kwargs)]

    return asyncio.run(scenario())


BOTH = pytest.mark.parametrize("transport", ["sync", "aio"])


@BOTH
def test_every_frame_is_answered_by_id_and_a_refused_frame_is_an_answer(
    server, transport
):
    servicer, addr = server
    answers = _collect(transport, addr, FRAMES)
    assert [(a.id, a.WhichOneof("kind")) for a in answers] == [
        (1, "nonces"),
        (3, "refusal"),
        (4, "decision"),
        (2, "decision"),
    ]
    assert list(answers[0].nonces.nonces) == ["n0", "n1"]
    assert (answers[1].refusal.code, answers[1].refusal.details) == (8, b"\x08\x08")
    assert servicer.tenants == ["acme"]


@BOTH
def test_no_deadline_by_default_and_the_callers_when_given(server, transport):
    servicer, addr = server
    _collect(transport, addr, FRAMES)
    # grpc reports "no deadline" as None or as an enormous number, depending on the version.
    assert servicer.time_remaining is None or servicer.time_remaining > 10**6
    _collect(transport, addr, FRAMES, timeout=30)
    assert 0 < servicer.time_remaining < 60  # grpc rounds the wire deadline up


@BOTH
def test_the_streams_own_failure_is_typed(server, transport):
    servicer, addr = server
    servicer.abort_after = 1
    # One frame, and the stream stays open until its failure has arrived: with a send still under way,
    # grpc.aio can report INTERNAL instead of the server's status.
    failed = threading.Event()

    def first_frame():
        yield FRAMES[0]
        failed.wait(30)

    async def first_frame_aio():
        yield FRAMES[0]
        await asyncio.Event().wait()

    frames = first_frame() if transport == "sync" else first_frame_aio()
    try:
        with pytest.raises(UnavailableError):
            _collect(transport, addr, frames, timeout=30)
    finally:
        failed.set()


def test_sync_cancel_ends_the_iteration_and_the_call(server):
    servicer, addr = server
    hold = threading.Event()

    def frames():
        yield _nonces(1, 1)
        hold.wait(30)

    with SeamClient.connect(addr) as client:
        stream = client.run_decisions(frames())
        assert next(stream).id == 1
        stream.cancel()
        assert list(stream) == []
        assert servicer.ended.wait(10)
        hold.set()


def test_aio_takes_an_async_iterable_so_an_answer_can_feed_the_next_frame(server):
    """The nonce block first, then a decision that spends it, on one stream."""
    servicer, addr = server

    async def scenario():
        queue: asyncio.Queue = asyncio.Queue()

        async def frames():
            while (frame := await queue.get()) is not None:
                yield frame

        async with aio.SeamClient.connect(addr) as client:
            stream = client.run_decisions(frames())
            await queue.put(_nonces(1, 1))
            seen = []
            async for answer in stream:
                seen.append(answer.id)
                if answer.id == 1:
                    nonce = answer.nonces.nonces[0]
                    await queue.put(_decision(2, f"spends-{nonce}"))
                    await queue.put(None)
            return seen

    assert asyncio.run(scenario()) == [1, 2]


def test_aio_cancel_ends_the_call(server):
    servicer, addr = server

    async def scenario():
        async def frames():
            yield _nonces(1, 1)
            await asyncio.sleep(30)

        async with aio.SeamClient.connect(addr) as client:
            stream = client.run_decisions(frames())
            async for answer in stream:
                assert answer.id == 1
                break
            assert stream.cancel()
            return await asyncio.to_thread(servicer.ended.wait, 10)

    assert asyncio.run(scenario())


def test_aio_iterating_after_cancel_ends_cleanly(server):
    _, addr = server

    async def scenario():
        async def frames():
            yield _nonces(1, 1)
            await asyncio.sleep(30)

        async with aio.SeamClient.connect(addr) as client:
            stream = client.run_decisions(frames())
            async for answer in stream:
                assert answer.id == 1
                break
            stream.cancel()
            return [answer async for answer in stream]

    assert asyncio.run(scenario()) == []


@pytest.mark.parametrize("kind", ["async", "sync"])
def test_aio_an_error_in_the_callers_frames_reaches_the_caller(server, kind):
    """Not a bare ``CancelledError``, which would look like the caller's own task was cancelled."""
    _, addr = server

    async def async_frames():
        yield _nonces(1, 1)
        raise ValueError("no more frames")

    def sync_frames():
        yield _nonces(1, 1)
        raise ValueError("no more frames")

    async def scenario():
        async with aio.SeamClient.connect(addr) as client:
            async for _ in client.run_decisions(
                (async_frames if kind == "async" else sync_frames)()
            ):
                pass

    with pytest.raises(ValueError, match="no more frames"):
        asyncio.run(scenario())


def test_aio_cancelling_the_callers_own_task_still_cancels_it(server):
    _, addr = server

    async def scenario():
        first = asyncio.Event()

        async def frames():
            yield _nonces(1, 1)
            await asyncio.sleep(30)

        async with aio.SeamClient.connect(addr) as client:

            async def consume():
                async for _ in client.run_decisions(frames()):
                    first.set()

            task = asyncio.create_task(consume())
            await asyncio.wait_for(first.wait(), 10)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(task, 10)

    asyncio.run(scenario())
