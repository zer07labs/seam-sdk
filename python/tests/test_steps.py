"""P4 (Stage B, runtime 0.162.0) — the step journal and the opt-in retry arms.

Each arm is driven against a scripted fake server and asserts the exact call sequence: the resent steps
in send order, then the retried call. Each arm also has a budget-exhaustion test that raises the original
typed error, and the Gate act-by codes are shown never to take the outage path. The default helper (no
classifier, no journal) is pinned unchanged: it retries exactly what ``is_retryable`` says.
"""

from __future__ import annotations

import asyncio

import grpc
import pytest

from seam_sdk import (
    RETRY_KINDS,
    AbortedError,
    DeadlineExceededError,
    FailedPreconditionError,
    InvalidArgumentError,
    StepJournal,
    UnauthenticatedError,
    UnavailableError,
    is_gate_outage,
    stage_b_retry_classifier,
    with_session_retry,
    with_session_retry_async,
)
from seam_sdk._gen.seam.api.v1 import seam_pb2 as pb
from seam_sdk._gen.seam.event.v1 import seam_event_pb2 as ev

from test_refusals import _err

U = grpc.StatusCode


def _gap(held: int):
    return _err(U.FAILED_PRECONDITION, "STEP_GAP", last_step_held=str(held))


def _expired():
    return _err(U.FAILED_PRECONDITION, "GATE_ANSWER_EXPIRED")


def _lost():
    return _err(U.ABORTED, "GATE_ANSWER_LOST")


def _outage():
    return _err(U.UNAVAILABLE, "GATE_UNAVAILABLE")


def _challenge():
    return _err(
        U.UNAUTHENTICATED, None, details="unknown or already-used admission challenge"
    )


def _ambiguous():
    return _err(U.DEADLINE_EXCEEDED)


def _step(n: int = 0, **kw) -> pb.SessionStep:
    return pb.SessionStep(step_no=n, **kw)


def _sealed() -> pb.SessionStep:
    loc = ev.ChainLocator(
        tenant="acme", flow_id="pay", env="live", version=0, stripe=1, flow_seq=4
    )
    return pb.SessionStep(step_no=9, locator=loc)


class Server:
    """A scripted runtime: each named step answers with the next scripted outcome; ``log`` is the call order."""

    def __init__(self, **script):
        self.script = {k: list(v) for k, v in script.items()}
        self.log: list[str] = []

    def step(self, name: str):
        def call():
            self.log.append(name)
            outcome = self.script[name].pop(0)
            if isinstance(outcome, Exception):
                raise outcome
            return outcome

        return call

    def astep(self, name: str):
        sync = self.step(name)

        async def call():
            return sync()

        return call


def _no_sleep(_d: float) -> None:
    pass


async def _ano_sleep(_d: float) -> None:
    pass


RNG = dict(rng=lambda: 0.0)


# --- the journal -----------------------------------------------------------------------------------------


def test_the_journal_records_oks_and_ambiguous_failures_never_definitive_refusals():
    s = Server(
        a=[_step(1)],
        b=[_ambiguous()],
        c=[_err(U.INVALID_ARGUMENT)],
        d=[_gap(1)],
        e=[_step(0)],
    )
    j = StepJournal()
    a, b, c, d, e = (s.step(n) for n in "abcde")
    j.send(a)
    with pytest.raises(DeadlineExceededError):
        j.send(b)
    with pytest.raises(InvalidArgumentError):
        j.send(c)
    with pytest.raises(FailedPreconditionError):
        j.send(d)
    j.send(e)
    # a is acked at 1; b unacked; c and d refused, never held; e pre-F6 (step_no 0 → None).
    assert len(j) == 3
    assert j.resend_after(0) == [a, b, e]
    assert j.resend_after(1) == [b, e]
    # last_step_held above every recorded step_no: only the unacked entries.
    assert j.resend_after(99) == [b, e]


def test_an_unavailable_with_a_seam_reason_is_definitive_and_not_recorded():
    s = Server(a=[_outage()], b=[_err(U.UNAVAILABLE)])
    j = StepJournal()
    with pytest.raises(UnavailableError):
        j.send(s.step("a"))
    with pytest.raises(UnavailableError):
        j.send(s.step("b"))
    assert len(j) == 1  # only the reasonless UNAVAILABLE (b)


def test_a_retried_step_updates_its_entry_instead_of_duplicating_it():
    s = Server(a=[_ambiguous(), _step(3)])
    j = StepJournal()
    a = s.step("a")
    with pytest.raises(DeadlineExceededError):
        j.send(a)
    j.send(a)
    assert len(j) == 1
    assert j.resend_after(2) == [a]
    assert j.resend_after(3) == []


@pytest.mark.parametrize(
    "terminal",
    [_sealed(), pb.SessionStep(step_no=5, decision_id="dec:acme:pay:l:x")],
    ids=["locator", "decision_id"],
)
def test_a_sealed_reply_clears_the_journal(terminal):
    s = Server(a=[_step(1)], b=[_step(2)], seal=[terminal])
    j = StepJournal()
    j.send(s.step("a"))
    j.send(s.step("b"))
    j.send(s.step("seal"))
    assert len(j) == 0


def test_clear_forgets_everything():
    s = Server(a=[_step(1)])
    j = StepJournal()
    j.send(s.step("a"))
    j.clear()
    assert j.resend_after(0) == []


def test_errors_propagate_from_send_unchanged():
    err = _lost()
    s = Server(a=[err])
    with pytest.raises(AbortedError) as got:
        StepJournal().send(s.step("a"))
    assert got.value is err


# --- the default is unchanged ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "make",
    [_gap, _expired, _lost, _challenge],
    ids=["gap", "expired", "lost", "challenge"],
)
def test_the_default_helper_retries_no_stage_b_refusal(make):
    err = make(3) if make is _gap else make()
    s = Server(a=[err, _step(1)])
    with pytest.raises(type(err)) as got:
        with_session_retry(s.step("a"), sleep=_no_sleep, **RNG)
    assert got.value is err
    assert s.log == ["a"]


def test_the_classifier_without_gate_does_not_retry_the_gate_codes():
    for err in (_expired(), _lost()):
        s = Server(a=[err, _step(1)])
        with pytest.raises(type(err)):
            with_session_retry(
                s.step("a"),
                classifier=stage_b_retry_classifier(),
                sleep=_no_sleep,
                **RNG,
            )
        assert s.log == ["a"]


# --- STEP_GAP --------------------------------------------------------------------------------------------


def test_step_gap_resends_the_later_steps_in_order_then_retries():
    s = Server(
        p1=[_step(1)],
        p2=[_step(2), _step(2)],
        p3=[_ambiguous(), _step(3)],
        p4=[_gap(1), _step(4)],
    )
    j = StepJournal()
    p1, p2, p3, p4 = (j.wrap(s.step(n)) for n in ("p1", "p2", "p3", "p4"))
    p1()
    p2()
    with pytest.raises(DeadlineExceededError):
        p3()
    kinds: list[tuple[str, int]] = []
    got = with_session_retry(
        p4,
        classifier=stage_b_retry_classifier(),
        journal=j,
        sleep=_no_sleep,
        on_retry=lambda k, n: kinds.append((k, n)),
        **RNG,
    )
    assert got.step_no == 4
    assert s.log == ["p1", "p2", "p3", "p4", "p2", "p3", "p4"]
    assert kinds == [("step_gap", 1)]
    assert j.resend_after(4) == []  # every resend recorded its ack


def test_the_retried_step_is_never_resent_ahead_of_its_own_retry():
    # p2 lands ambiguously (journaled, unacked), then its retry is refused STEP_GAP: the replay must
    # skip p2 itself, so it is sent once more by the retry, not twice.
    s = Server(p1=[_step(1)], p2=[_ambiguous(), _gap(1), _step(2)])
    j = StepJournal()
    p1, p2 = j.wrap(s.step("p1")), j.wrap(s.step("p2"))
    p1()
    with pytest.raises(DeadlineExceededError):
        p2()
    got = with_session_retry(
        p2, classifier=stage_b_retry_classifier(), journal=j, sleep=_no_sleep, **RNG
    )
    assert got.step_no == 2
    assert s.log == ["p1", "p2", "p2", "p2"]


def test_step_gap_with_an_empty_journal_retries_the_call_once():
    s = Server(a=[_gap(0), _step(1)])
    j = StepJournal()
    with_session_retry(
        j.wrap(s.step("a")),
        classifier=stage_b_retry_classifier(),
        journal=j,
        sleep=_no_sleep,
        **RNG,
    )
    assert s.log == ["a", "a"]


def test_step_gap_without_a_journal_retries_the_call_once():
    s = Server(a=[_gap(0), _step(1)])
    with_session_retry(
        s.step("a"), classifier=stage_b_retry_classifier(), sleep=_no_sleep, **RNG
    )
    assert s.log == ["a", "a"]


def test_a_second_step_gap_raises_the_original_typed_error():
    first, second = _gap(1), _gap(1)
    s = Server(p2=[_step(2), _step(2)], p3=[first, second])
    j = StepJournal()
    p2, p3 = j.wrap(s.step("p2")), j.wrap(s.step("p3"))
    p2()
    with pytest.raises(FailedPreconditionError) as got:
        with_session_retry(
            p3, classifier=stage_b_retry_classifier(), journal=j, sleep=_no_sleep, **RNG
        )
    assert (
        got.value is second
    )  # the budget is spent: the refusal surfaces as the runtime sent it
    assert s.log == ["p2", "p3", "p2", "p3"]


def test_a_step_gap_on_a_resend_raises_the_original_refusal():
    original = _gap(0)
    s = Server(p1=[_step(1), _gap(0)], p2=[original])
    j = StepJournal()
    p1, p2 = j.wrap(s.step("p1")), j.wrap(s.step("p2"))
    p1()
    with pytest.raises(FailedPreconditionError) as got:
        with_session_retry(
            p2, classifier=stage_b_retry_classifier(), journal=j, sleep=_no_sleep, **RNG
        )
    assert got.value is original
    assert s.log == ["p1", "p2", "p1"]


def test_a_resend_answered_ok_as_a_duplicate_is_success():
    # The runtime already held p1 (Duplicate is an OK reply carrying the first step_no).
    s = Server(p1=[_step(0), _step(1)], p2=[_gap(0), _step(2)])
    j = StepJournal()
    p1, p2 = j.wrap(s.step("p1")), j.wrap(s.step("p2"))
    p1()
    assert (
        with_session_retry(
            p2, classifier=stage_b_retry_classifier(), journal=j, sleep=_no_sleep, **RNG
        ).step_no
        == 2
    )
    assert s.log == ["p1", "p2", "p1", "p2"]


# --- refused challenge -----------------------------------------------------------------------------------


def test_a_refused_challenge_re_admits_then_re_invokes():
    s = Server(open=[_challenge(), _step(1)])
    admits: list[str] = []
    with_session_retry(
        s.step("open"),
        classifier=stage_b_retry_classifier(),
        refresh_challenge=lambda: admits.append("admit"),
        sleep=_no_sleep,
        **RNG,
    )
    assert s.log == ["open", "open"]
    assert admits == ["admit"]


def test_a_second_refused_challenge_raises_the_original_typed_error():
    second = _challenge()
    s = Server(open=[_challenge(), second])
    with pytest.raises(UnauthenticatedError) as got:
        with_session_retry(
            s.step("open"),
            classifier=stage_b_retry_classifier(),
            refresh_challenge=lambda: None,
            sleep=_no_sleep,
            **RNG,
        )
    assert got.value is second
    assert s.log == ["open", "open"]


def test_a_refused_challenge_without_refresh_is_not_retried():
    s = Server(open=[_challenge(), _step(1)])
    with pytest.raises(UnauthenticatedError):
        with_session_retry(
            s.step("open"),
            classifier=stage_b_retry_classifier(),
            sleep=_no_sleep,
            **RNG,
        )
    assert s.log == ["open"]


# --- Gate re-seal / new attempt --------------------------------------------------------------------------


@pytest.mark.parametrize("make,kind", [(_expired, "reseal"), (_lost, "new_attempt")])
def test_a_gate_act_by_refusal_re_issues_the_commit(make, kind):
    s = Server(commit=[make(), _sealed()])
    kinds: list[str] = []
    got = with_session_retry(
        s.step("commit"),
        classifier=stage_b_retry_classifier(gate=True),
        sleep=_no_sleep,
        on_retry=lambda k, _n: kinds.append(k),
        **RNG,
    )
    assert got.HasField("locator")
    assert s.log == ["commit", "commit"]
    assert kinds == [kind]
    assert kind in RETRY_KINDS


@pytest.mark.parametrize(
    "first,second", [(_expired, _lost), (_lost, _expired), (_expired, _expired)]
)
def test_the_gate_arm_has_one_budget_across_both_codes(first, second):
    last = second()
    s = Server(commit=[first(), last])
    with pytest.raises(type(last)) as got:
        with_session_retry(
            s.step("commit"),
            classifier=stage_b_retry_classifier(gate=True),
            sleep=_no_sleep,
            **RNG,
        )
    assert got.value is last
    assert s.log == ["commit", "commit"]


def test_expired_and_lost_never_take_the_outage_path():
    outage_fallback: list[BaseException] = []

    def commit_with_fallback(server: Server):
        try:
            return with_session_retry(
                server.step("commit"),
                classifier=stage_b_retry_classifier(gate=True),
                sleep=_no_sleep,
                **RNG,
            )
        except Exception as exc:
            if is_gate_outage(exc):
                outage_fallback.append(exc)
                return None
            raise

    for make in (_expired, _lost):
        with pytest.raises((FailedPreconditionError, AbortedError)):
            commit_with_fallback(Server(commit=[make(), make()]))
    assert outage_fallback == []
    # The outage itself is not retried by the arm: it goes to the caller's fallback on the first refusal.
    s = Server(commit=[_outage(), _sealed()])
    s_commit = commit_with_fallback(s)
    assert s_commit is None and s.log == ["commit"] and len(outage_fallback) == 1


def test_the_arm_budgets_are_independent():
    # A step gap, then a Gate expiry on the same commit: each arm spends its own round.
    s = Server(commit=[_gap(0), _expired(), _sealed()])
    kinds: list[str] = []
    with_session_retry(
        s.step("commit"),
        classifier=stage_b_retry_classifier(gate=True),
        sleep=_no_sleep,
        on_retry=lambda k, _n: kinds.append(k),
        **RNG,
    )
    assert kinds == ["step_gap", "reseal"]


def test_arm_budget_zero_disables_the_budgeted_arms_and_negative_is_refused():
    s = Server(commit=[_expired(), _sealed()])
    with pytest.raises(FailedPreconditionError):
        with_session_retry(
            s.step("commit"),
            classifier=stage_b_retry_classifier(gate=True),
            arm_budget=0,
            sleep=_no_sleep,
            **RNG,
        )
    with pytest.raises(ValueError):
        with_session_retry(s.step("commit"), arm_budget=-1)


def test_the_fallback_still_classifies_everything_else():
    s = Server(a=[_err(U.UNAVAILABLE, "SESSION_UNAVAILABLE"), _step(1)])
    kinds: list[str] = []
    with_session_retry(
        s.step("a"),
        classifier=stage_b_retry_classifier(),
        sleep=_no_sleep,
        on_retry=lambda k, _n: kinds.append(k),
        **RNG,
    )
    assert kinds == ["retry"]


# --- async mirrors ----------------------------------------------------------------------------------------


def test_async_step_gap_resends_in_order_then_retries():
    async def run():
        s = Server(p1=[_step(1)], p2=[_ambiguous(), _step(2)], p3=[_gap(1), _step(3)])
        j = StepJournal()
        p1, p2, p3 = (j.wrap_async(s.astep(n)) for n in ("p1", "p2", "p3"))
        await p1()
        with pytest.raises(DeadlineExceededError):
            await p2()
        got = await with_session_retry_async(
            p3,
            classifier=stage_b_retry_classifier(),
            journal=j,
            sleep=_ano_sleep,
            **RNG,
        )
        assert got.step_no == 3
        assert s.log == ["p1", "p2", "p3", "p2", "p3"]

    asyncio.run(run())


def test_async_budgets_raise_the_original_typed_error():
    async def run():
        last = _gap(0)
        s = Server(a=[_gap(0), last])
        with pytest.raises(FailedPreconditionError) as got:
            await with_session_retry_async(
                s.astep("a"),
                classifier=stage_b_retry_classifier(),
                sleep=_ano_sleep,
                **RNG,
            )
        assert got.value is last

        last = _challenge()
        s = Server(a=[_challenge(), last])

        async def admit():
            return None

        with pytest.raises(UnauthenticatedError) as got:
            await with_session_retry_async(
                s.astep("a"),
                classifier=stage_b_retry_classifier(),
                refresh_challenge=admit,
                sleep=_ano_sleep,
                **RNG,
            )
        assert got.value is last
        assert s.log == ["a", "a"]

    asyncio.run(run())


@pytest.mark.parametrize("make,kind", [(_expired, "reseal"), (_lost, "new_attempt")])
def test_async_gate_arm_re_issues_once(make, kind):
    async def run():
        s = Server(commit=[make(), _sealed()])
        kinds: list[str] = []
        await with_session_retry_async(
            s.astep("commit"),
            classifier=stage_b_retry_classifier(gate=True),
            sleep=_ano_sleep,
            on_retry=lambda k, _n: kinds.append(k),
            **RNG,
        )
        assert kinds == [kind] and s.log == ["commit", "commit"]

        last = make()
        s = Server(commit=[make(), last])
        with pytest.raises(type(last)) as got:
            await with_session_retry_async(
                s.astep("commit"),
                classifier=stage_b_retry_classifier(gate=True),
                sleep=_ano_sleep,
                **RNG,
            )
        assert got.value is last

    asyncio.run(run())


def test_async_journal_clears_on_seal():
    async def run():
        s = Server(a=[_step(1)], seal=[_sealed()])
        j = StepJournal()
        await j.send_async(s.astep("a"))
        await j.send_async(s.astep("seal"))
        assert len(j) == 0

    asyncio.run(run())
