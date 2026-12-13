"""Resend a decision the runtime refused for overload (task ``burst/resend-when-full``).

The runtime sheds a request it has no room for before reading its body: gRPC ``RESOURCE_EXHAUSTED``
``QUOTA_EXCEEDED`` + ``RetryInfo`` 1s (seam-runtime ``crates/seamd/src/ingress.rs`` ``shed_refusal``).
Nothing was admitted, so the same decision may be sent again. The SDK never does that by itself
(``run_decision`` makes one attempt); :meth:`run_decision_resending` is the opt-in helper:

* the resend carries the SAME ``session_id`` (the ``RunDecision`` idempotency key) and the same
  participants and votes, with a fresh challenge;
* it waits a random, growing time between attempts (full jitter over a capped doubling);
* it never sends after the caller's deadline: every wire call's timeout is the time left, a wait
  that would pass the deadline is not taken, and the last refusal is raised typed;
* attempts are strictly one after another, and only an overload refusal is resent, so one id
  never yields two decisions;
* ``ResendWhenFull(enabled=False)`` switches it off: one attempt, bounded by the deadline.

The clock is fake: every wait and every wire call advances it, nothing sleeps.
"""

from __future__ import annotations

import grpc
import pytest

from seam_sdk import Agent, ResendWhenFull, is_overloaded, new_session_id
from seam_sdk._gen.seam.api.v1 import seam_pb2 as pb
from seam_sdk.errors import (
    DeadlineExceededError,
    PermissionDeniedError,
    ResourceExhaustedError,
    UnavailableError,
)

from test_credential_refresh import _Harness, _Wire
from test_credential_wiring import SEED
from test_error_details import KEY, error_info, retry_info, status
from test_version_drained import version_drained

SID = new_session_id()
DEC = pb.DecisionResponse(decision_id=f"dec:t:{SID}")


def overloaded() -> ResourceExhaustedError:
    """The runtime's shed refusal, byte for byte what ``ingress.rs`` sends."""
    trailing = ((KEY, status(8, error_info("QUOTA_EXCEEDED"), retry_info(1))),)
    return ResourceExhaustedError(
        grpc.StatusCode.RESOURCE_EXHAUSTED,
        "server overloaded: in_flight; retry later",
        trailing,
    )


def challenge_refused() -> UnavailableError:
    trailing = ((KEY, status(14, error_info("CHALLENGE_REFUSED"), retry_info(1))),)
    return UnavailableError(grpc.StatusCode.UNAVAILABLE, "nonce store full", trailing)


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0
        self.slept: list[float] = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, d: float) -> None:
        assert d >= 0
        self.slept.append(d)
        self.now += d

    async def asleep(self, d: float) -> None:
        self.sleep(d)


class _FullWire(_Wire):
    """``refuse[name]`` errors are raised by that verb's next calls, in order. Every call costs
    ``latency`` seconds of fake time and records (name, request, timeout, sent-at)."""

    def __init__(self, clock: Clock, latency: float = 0.0) -> None:
        super().__init__()
        self.clock, self.latency = clock, latency
        self.refuse: dict = {}
        self.sent: list = []
        self.challenges = 0
        self.serve["RunDecision"] = DEC

    def handle(self, name, req, kw):
        self.sent.append((name, req, kw.get("timeout"), self.clock.now))
        lat = self.latency
        self.clock.now += lat.get(name, 0.0) if isinstance(lat, dict) else lat
        if self.refuse.get(name):
            raise self.refuse[name].pop(0)
        if name == "IssueChallenge":
            self.challenges += 1
            return pb.Challenge(
                nonce="bm9uY2U%d" % self.challenges, receiver_aid="aid:pubkey:r"
            )
        return super().handle(name, req, kw)

    def decisions(self) -> list:
        return [s for s in self.sent if s[0] == "RunDecision"]


@pytest.fixture(params=["sync", "aio"])
def h(request):
    harness = _Harness(request.param == "aio")
    yield harness
    harness.close()


def _policy(h, clock: Clock, rng=lambda: 1.0, **kw) -> ResendWhenFull:
    return ResendWhenFull(
        clock=clock, rng=rng, sleep=clock.asleep if h.aio else clock.sleep, **kw
    )


def _run(h, client, policy, deadline_s=2.0):
    return h.run(
        client.run_decision_resending(
            Agent(SEED),
            SID,
            ["a", "b"],
            [("a", "APPROVE")],
            deadline_s=deadline_s,
            resend=policy,
        )
    )


def test_the_shed_refusal_is_overload_and_nothing_else_is():
    assert is_overloaded(overloaded())
    assert is_overloaded(challenge_refused())
    assert not is_overloaded(
        PermissionDeniedError(grpc.StatusCode.PERMISSION_DENIED, "no")
    )
    assert not is_overloaded(UnavailableError(grpc.StatusCode.UNAVAILABLE, "down"))
    assert not is_overloaded(
        DeadlineExceededError(grpc.StatusCode.DEADLINE_EXCEEDED, "late")
    )


def test_an_overloaded_decision_is_resent_with_the_same_id_after_random_growing_waits(
    h,
):
    clock = Clock()
    wire = _FullWire(clock)
    wire.refuse["RunDecision"] = [overloaded(), overloaded(), overloaded()]
    draws = iter([0.5, 0.25, 1.0])
    client = h.client(wire)

    resp = _run(h, client, _policy(h, clock, rng=lambda: next(draws), base_delay_s=0.1))

    assert resp.decision_id == DEC.decision_id
    sent = [s[1] for s in wire.decisions()]
    assert len(sent) == 4, "three refusals, then the one that sealed; nothing after"
    presentations = {bytes(r.presentation.presentation_json) for r in sent}
    assert len(presentations) == 4, (
        "a fresh challenge per attempt, never the refused bytes"
    )
    for r in sent:
        r.ClearField("presentation")
    assert all(r == sent[0] for r in sent), "same session_id, participants and votes"
    assert sent[0].session_id == SID
    # Full jitter over a doubling window: U(0,1) x 0.1, 0.2, 0.4.
    assert clock.slept == pytest.approx([0.05, 0.05, 0.4])


def test_the_wait_window_is_capped_by_the_server_hint(h):
    clock = Clock()
    wire = _FullWire(clock)
    wire.refuse["RunDecision"] = [overloaded()] * 6
    client = h.client(wire)

    _run(
        h, client, _policy(h, clock, base_delay_s=0.4, max_delay_s=5.0), deadline_s=30.0
    )

    assert clock.slept == pytest.approx([0.4, 0.8, 1.0, 1.0, 1.0, 1.0]), (
        "RetryInfo is 1s"
    )


def test_never_sent_after_the_callers_deadline(h):
    clock = Clock()
    wire = _FullWire(clock, latency=0.1)
    wire.refuse["RunDecision"] = [overloaded()] * 100
    client = h.client(wire)
    start, deadline_s = clock.now, 1.0

    with pytest.raises(ResourceExhaustedError) as exc:
        _run(h, client, _policy(h, clock, base_delay_s=0.1), deadline_s=deadline_s)

    assert is_overloaded(exc.value), "the last refusal, typed"
    assert len(wire.decisions()) >= 2, "it did resend inside the deadline"
    for name, _req, timeout, at in wire.sent:
        left = start + deadline_s - at
        assert left > 0, f"{name} sent at or after the deadline"
        assert timeout == pytest.approx(left), (
            f"{name}'s timeout is exactly the time left"
        )
    assert clock.now <= start + deadline_s + 0.1, "no wait reaches past the deadline"


def test_a_wait_that_would_pass_the_deadline_is_not_taken(h):
    clock = Clock()
    wire = _FullWire(clock)
    wire.refuse["RunDecision"] = [overloaded()]
    client = h.client(wire)

    with pytest.raises(ResourceExhaustedError):
        _run(h, client, _policy(h, clock, base_delay_s=0.5), deadline_s=0.4)

    assert clock.slept == [] and len(wire.decisions()) == 1


def test_a_challenge_refused_for_capacity_is_resent_too(h):
    clock = Clock()
    wire = _FullWire(clock)
    wire.refuse["IssueChallenge"] = [challenge_refused(), overloaded()]
    client = h.client(wire)

    resp = _run(h, client, _policy(h, clock))

    assert resp.decision_id == DEC.decision_id
    assert len(wire.decisions()) == 1 and len(clock.slept) == 2


@pytest.mark.parametrize(
    "err",
    [
        UnavailableError(grpc.StatusCode.UNAVAILABLE, "down"),
        DeadlineExceededError(grpc.StatusCode.DEADLINE_EXCEEDED, "late"),
        PermissionDeniedError(grpc.StatusCode.PERMISSION_DENIED, "no"),
    ],
)
def test_only_overload_is_resent_so_one_id_never_makes_two_decisions(h, err):
    """An answer lost in flight may have sealed: only a refusal that admitted nothing is resent."""
    clock = Clock()
    wire = _FullWire(clock)
    wire.refuse["RunDecision"] = [err]
    client = h.client(wire)

    with pytest.raises(type(err)) as exc:
        _run(h, client, _policy(h, clock))

    assert exc.value is err
    assert len(wire.decisions()) == 1 and clock.slept == []


def test_switched_off_it_sends_once_inside_the_deadline(h):
    clock = Clock()
    wire = _FullWire(clock)
    wire.refuse["RunDecision"] = [overloaded()]
    client = h.client(wire)

    with pytest.raises(ResourceExhaustedError):
        _run(h, client, _policy(h, clock, enabled=False), deadline_s=1.5)

    assert len(wire.decisions()) == 1 and clock.slept == []
    assert all(t == pytest.approx(1.5) for _n, _r, t, _a in wire.sent)


def test_plain_run_decision_never_resends_by_itself(h):
    clock = Clock()
    wire = _FullWire(clock)
    wire.refuse["RunDecision"] = [overloaded()]
    client = h.client(wire)

    with pytest.raises(ResourceExhaustedError):
        h.run(client.run_decision(Agent(SEED), SID, ["a", "b"], [("a", "APPROVE")]))

    assert len(wire.decisions()) == 1
    assert [t for _n, _r, t, _a in wire.sent] == [2.0, 2.0], (
        "the per-RPC timeout, unchanged"
    )


def test_time_spent_on_the_challenge_stops_the_decision_being_sent(h):
    """No wait is involved: the challenge alone uses the deadline up, so RunDecision is never sent."""
    clock = Clock()
    wire = _FullWire(clock, latency={"IssueChallenge": 1.0})
    client = h.client(wire)

    with pytest.raises(DeadlineExceededError):
        _run(h, client, _policy(h, clock), deadline_s=1.0)

    assert [s[0] for s in wire.sent] == ["IssueChallenge"]


def test_a_drained_reopen_after_the_deadline_is_not_sent(h):
    clock = Clock()
    wire = _FullWire(clock, latency={"RunDecision": 1.0})
    wire.refuse["RunDecision"] = [version_drained()]
    client = h.client(wire)

    with pytest.raises(DeadlineExceededError):
        _run(h, client, _policy(h, clock), deadline_s=1.0)

    assert [s[0] for s in wire.sent] == ["IssueChallenge", "RunDecision"]


@pytest.mark.parametrize("bad", [0.0, -1.0, float("nan"), float("inf"), True])
def test_the_deadline_must_be_a_finite_positive_number(h, bad):
    clock = Clock()
    wire = _FullWire(clock)
    client = h.client(wire)

    with pytest.raises(ValueError):
        _run(h, client, _policy(h, clock), deadline_s=bad)

    assert wire.sent == []
