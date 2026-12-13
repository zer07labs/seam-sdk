"""Resume and redrive by position (runtime SB-U1): the per-chain ``flow_seq`` cursor of a Raft cell, which
refuses the old outbox ``seq`` (``offset_cursor_on_raft_cell``). Over a real gRPC round trip, server-free."""

from __future__ import annotations

from concurrent import futures
from dataclasses import replace

import grpc
import pytest

from seam_sdk import ChainLocator, MalformedLocatorError, SeamAdminClient, locator_of
from seam_sdk._gen.seam.api.v1 import seam_pb2 as pb
from seam_sdk._gen.seam.api.v1 import seam_pb2_grpc as rpc
from seam_sdk._gen.seam.event.v1 import seam_event_pb2 as ev

A = ChainLocator("acme", "loans", "live", 0, 0, 3)
B = ChainLocator("acme", "cards", "sandbox", 2, 1, 0)
CONTROL = ChainLocator("acme", "_control", "", 0, 0, 0)
HEADS = {A.chain: 6, B.chain: 2}  # entries per chain on the fake cell


def wire(at: ChainLocator) -> ev.ChainLocator:
    return ev.ChainLocator(
        tenant=at.tenant,
        flow_id=at.flow_id,
        env=at.env,
        version=at.version,
        stripe=at.stripe,
        flow_seq=at.flow_seq,
    )


def key(loc: ev.ChainLocator) -> tuple:
    return (loc.tenant, loc.flow_id, loc.env, loc.version, loc.stripe)


class RaftCell(rpc.SeamEventsServicer):
    """The runtime's SB-U1 rules: each listed chain from its ``flow_seq`` (inclusive), an unlisted one
    from 0, and no outbox seq."""

    def __init__(self):
        self.streams: list[pb.StreamEventsRequest] = []
        self.redrives: list[pb.RedriveEventsRequest] = []

    def StreamEvents(self, request, context):  # noqa: N802
        self.streams.append(request)
        if request.from_seq:
            context.abort(
                grpc.StatusCode.FAILED_PRECONDITION, "offset_cursor_on_raft_cell"
            )
        start = {key(loc): loc.flow_seq for loc in request.from_locators}
        for chain, head in HEADS.items():
            for n in range(start.get(chain, 0), head):
                yield ev.SeamEvent(
                    event_id=f"{chain[1]}-{n}",
                    kind="DECISION_SEALED",
                    chain_locator=wire(ChainLocator(*chain, n)),
                )

    def RedriveEvents(self, request, context):  # noqa: N802
        self.redrives.append(request)
        if not request.HasField("from_locator"):
            context.abort(
                grpc.StatusCode.FAILED_PRECONDITION, "offset_cursor_on_raft_cell"
            )
        first = request.from_locator.flow_seq
        last = request.to_flow_seq if request.HasField("to_flow_seq") else first
        out = []
        for n in range(first, last + 1):
            at = ev.ChainLocator()
            at.CopyFrom(request.from_locator)
            at.flow_seq = n
            out.append(pb.RedriveOutcome(status="redriven", locator=at))
        return pb.RedriveEventsResponse(outcomes=out)


@pytest.fixture
def cell():
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=2))
    servicer = RaftCell()
    rpc.add_SeamEventsServicer_to_server(servicer, server)
    port = server.add_insecure_port("127.0.0.1:0")
    server.start()
    with SeamAdminClient.connect(f"127.0.0.1:{port}") as admin:
        yield servicer, admin
    server.stop(None)


def test_a_stream_resumes_by_position_with_no_gap_and_no_repeat(cell):
    servicer, admin = cell
    cursor: dict[tuple, ChainLocator] = {}
    seen: list[str] = []
    stream = admin.stream_events(stream_id="s1", from_locators=[])
    for event in stream:
        at = locator_of(event)
        cursor[at.chain] = replace(at, flow_seq=at.flow_seq + 1)
        seen.append(event.event_id)
        if len(seen) == 4:  # the consumer dies part way through the first chain
            stream.cancel()
            break
    for event in admin.stream_events(stream_id="s1", from_locators=cursor.values()):
        seen.append(event.event_id)
    assert seen == [f"loans-{n}" for n in range(6)] + ["cards-0", "cards-1"]
    resumed = servicer.streams[1]
    assert list(resumed.from_locators) == [wire(replace(A, flow_seq=4))]
    assert resumed.from_seq == 0 and resumed.stream_id == "s1"


def test_follow_and_several_chains_reach_the_wire(cell):
    servicer, admin = cell
    list(admin.stream_events(stream_id="s1", from_locators=(A, wire(B)), follow=True))
    (req,) = servicer.streams
    assert list(req.from_locators) == [wire(A), wire(B)] and req.follow


def test_redrive_by_position_one_and_a_range(cell):
    servicer, admin = cell
    (one,) = admin.redrive_events("acme", from_locator=A, event_id="ev-1")
    assert one.locator == wire(A)
    # An outcome's own wire locator names the next redrive as it stands.
    out = admin.redrive_events("acme", from_locator=one.locator, to_flow_seq=5)
    assert [o.locator.flow_seq for o in out] == [3, 4, 5]
    first, rng = servicer.redrives
    assert first.event_id == "ev-1" and not first.HasField("to_flow_seq")
    assert rng.to_flow_seq == 5 and not rng.HasField("event_id")
    for req in (first, rng):
        assert req.from_seq == 0 and not req.HasField("to_seq")


def test_a_range_may_end_at_position_zero(cell):
    servicer, admin = cell
    admin.redrive_events("acme", from_locator=B, to_flow_seq=0)
    assert servicer.redrives[0].HasField("to_flow_seq")


@pytest.mark.parametrize(
    "kwargs, exc",
    [
        ({"from_locators": [A], "from_seq": 1}, ValueError),  # one cursor, not two
        ({"from_locators": [A], "ack": True}, ValueError),  # a position never acks
        ({"from_locators": [], "ack": True}, ValueError),
        (
            {"from_locators": [A, replace(A, flow_seq=9)]},
            ValueError,
        ),  # same chain twice
        ({"from_locators": [CONTROL]}, ValueError),  # carries no sealed decisions
        ({"from_locators": [replace(A, env="prod")]}, MalformedLocatorError),
        ({"from_locators": [replace(A, flow_seq=-1)]}, ValueError),
        ({"from_locators": [replace(B, version=1 << 32)]}, ValueError),
        ({"from_locators": [7]}, TypeError),
    ],
)
def test_a_bad_stream_cursor_is_refused_before_the_wire(cell, kwargs, exc):
    servicer, admin = cell
    with pytest.raises(exc):
        admin.stream_events(stream_id="s1", **kwargs)
    assert servicer.streams == []


@pytest.mark.parametrize(
    "args, kwargs, exc",
    [
        ((), {}, ValueError),  # names no event
        ((7,), {"from_locator": A}, ValueError),  # names it twice
        ((0,), {"from_locator": A}, ValueError),
        ((), {"from_locator": A, "to_seq": 9}, ValueError),
        ((7,), {"to_flow_seq": 9}, ValueError),
        (
            (),
            {"from_locator": A, "to_flow_seq": 2},
            ValueError,
        ),  # ends before it starts
        ((), {"from_locator": A, "to_flow_seq": 1 << 64}, ValueError),
        ((), {"from_locator": replace(A, tenant="other")}, ValueError),
        ((), {"from_locator": replace(A, flow_id="")}, MalformedLocatorError),
        ((), {"from_locator": "loans"}, TypeError),
    ],
)
def test_a_bad_redrive_position_is_refused_before_the_wire(cell, args, kwargs, exc):
    servicer, admin = cell
    with pytest.raises(exc):
        admin.redrive_events("acme", *args, **kwargs)
    assert servicer.redrives == []
