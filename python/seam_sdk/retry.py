"""Opt-in retry for the runtime's ``SESSION_UNAVAILABLE`` refusal (seam-runtime k8s P6).

The SDK never retries on its own (``client.py``, D-WRITES-EXCLUDED); this is a helper a caller wraps
around a call it chooses to retry. It re-invokes the callable, so every attempt is a fresh SDK call:
it re-signs its credential and, when the ticket is cold, re-admits. Only :func:`is_retryable`
errors are retried by default — every other error, including every other ``UNAVAILABLE``, propagates on the
first attempt exactly as it would unwrapped.

The delay before attempt ``n+1`` is the server's ``RetryInfo`` (the lease holder's remaining lease,
or 1s while the store is down) plus full jitter over a capped exponential: ``retry_after +
U(0, min(max_delay_s, base_delay_s * 2**n))``. The default 40s budget outlasts the runtime's 30s
lease TTL (``seamd/src/live_fence.rs`` ``LEASE_TTL``), so one lapsed lease is always waited out.
It does NOT outlast a tenant move (``TENANT_MOVING``, also :func:`is_retryable`; 5s ``RetryInfo``):
the source cell drains until its live sessions finish, so pass a ``budget_s`` sized for that drain.
It never retries ``VERSION_DRAINED`` (not :func:`is_retryable`): the same call re-sent is not the
remedy, a reopen is, and ``run_decision`` / ``open_session`` already reopen once by themselves.
An unrecorded refusal (``REFUSAL_UNRECORDED``, also :func:`is_retryable`; ``RetryInfo`` 1s on most paths,
drawn per refusal from [0.5s, 1.5s) on Authorize and Admit (seam-runtime FAILOPEN-2); Authorize D3) is
retried the same way: the runtime could not write the refusal's audit entry and applied nothing, so the
retry is evaluated afresh. It is never a lease refusal and never an allow.
The budget bounds the time spent waiting, not the calls themselves: each attempt keeps its own
per-RPC ``timeout``. When the next delay would overrun the budget, the last error is raised as-is.

Wrap unary calls. A streaming response surfaces its error while it is consumed, not when the call
returns, so it would escape this helper.

Stage B arms (runtime 0.162.0) are opt-in through :func:`stage_b_retry_classifier`; without it nothing
below changes what is retried:

* ``STEP_GAP`` (from SB-F6): with a :class:`~seam_sdk.steps.StepJournal` attached (``journal=``), re-send
  this participant's steps after ``last_step_held``, then retry the refused call. A resend is idempotent
  (the message id is over the payload). Without a journal the call is retried once as-is.
* A refused admission challenge (``UNAUTHENTICATED``): ``refresh_challenge`` re-admits, then the call is
  re-invoked — the same once-only recovery as ``fresh_challenge`` above.
* ``GATE_ANSWER_EXPIRED`` (re-seal) and ``GATE_ANSWER_LOST`` (a new attempt), only with ``gate=True``:
  re-issue the commit step, which makes the runtime ask the Gate again. Wrap the commit call only.
  Neither is ever the Gate outage (``GATE_UNAVAILABLE`` propagates: the outage fallback is the caller's).

The ``STEP_GAP`` arm and the Gate arm each have their own budget (``arm_budget``, default 1 round); the
challenge arm is once-only, as before, whatever the budget. A persistent refusal raises the last typed
error. ``on_retry(kind, attempt)`` observes every retry.
"""

from __future__ import annotations

import asyncio
import math
import random
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING, Awaitable, Callable, Optional, TypeVar

from .errors import (
    GateRetry,
    ResourceExhaustedError,
    SeamRpcError,
    UnavailableError,
    gate_retry,
    is_config_stale,
    is_refused_challenge,
    is_retryable,
    step_gap,
)

if TYPE_CHECKING:
    from .steps import StepJournal

T = TypeVar("T")

#: Total seconds a retry loop may spend waiting between attempts. Longer than the 30s lease TTL.
DEFAULT_RETRY_BUDGET_S = 40.0
DEFAULT_RETRY_BASE_DELAY_S = 0.25
DEFAULT_RETRY_MAX_DELAY_S = 8.0
DEFAULT_RETRY_MAX_ATTEMPTS = 10


@dataclass(frozen=True)
class RetryDecision:
    """Retry after ``delay_s`` plus the helper's jitter; optionally recover admission first."""

    delay_s: float = 0.0
    fresh_challenge: bool = False
    #: The Stage B arm: ``"step_gap"``, ``"challenge"``, ``"reseal"`` or ``"new_attempt"``; ``None`` is a
    #: plain retry. It selects the arm's budget and is what ``on_retry`` is told.
    kind: Optional[str] = None
    #: ``STEP_GAP``'s ``last_step_held``: re-send the journal's steps after it before retrying.
    resend_after: Optional[int] = None


RetryClassifier = Callable[[BaseException], Optional[RetryDecision]]

#: The retry kinds ``on_retry`` receives. ``"retry"`` is every non-Stage-B retry.
RETRY_KINDS = ("retry", "step_gap", "challenge", "reseal", "new_attempt")

_GATE_KIND = {GateRetry.RESEAL: "reseal", GateRetry.NEW_ATTEMPT: "new_attempt"}


def _default_decision(exc: BaseException) -> Optional[RetryDecision]:
    if isinstance(exc, SeamRpcError) and is_retryable(exc):
        return RetryDecision(max(0.0, exc.retry_after or 0.0))
    return None


def stage_b_retry_classifier(
    *, gate: bool = False, fallback: Optional[RetryClassifier] = None
) -> RetryClassifier:
    """A classifier with the Stage B arms, ahead of ``fallback`` (default: :func:`is_retryable`).

    * ``STEP_GAP`` → kind ``"step_gap"`` with its ``last_step_held``;
    * a refused challenge (``UNAUTHENTICATED``) → kind ``"challenge"``, ``fresh_challenge=True``;
    * with ``gate=True`` only: ``GATE_ANSWER_EXPIRED`` → ``"reseal"``, ``GATE_ANSWER_LOST`` →
      ``"new_attempt"``. Pass ``gate=True`` only around the commit call of an incremental session:
      a ``RunDecision`` re-invoked after a Gate refusal is unspecified at runtime 0.162.0.

    Every other error goes to ``fallback``. Stateless and safe to share.
    """
    rest = fallback if fallback is not None else _default_decision

    def classify(exc: BaseException) -> Optional[RetryDecision]:
        held = step_gap(exc)
        if held is not None:
            return RetryDecision(kind="step_gap", resend_after=held)
        if is_refused_challenge(exc):
            return RetryDecision(fresh_challenge=True, kind="challenge")
        if gate:
            g = gate_retry(exc)
            if g is not None:
                return RetryDecision(kind=_GATE_KIND[g])
        return rest(exc)

    return classify


def _arm(kind: Optional[str]) -> Optional[str]:
    """The budget an arm draws on; the two Gate kinds share one."""
    if kind in ("reseal", "new_attempt"):
        return "gate"
    return kind if kind in ("step_gap",) else None


class _Arms:
    """Per-loop Stage B state: what each arm has spent."""

    def __init__(self, arm_budget: int) -> None:
        if arm_budget < 0:
            raise ValueError("arm_budget must be non-negative")
        self.budget = arm_budget
        self.spent: dict[str, int] = {}
        self.recovered = False

    def admit(self, decision: Optional[RetryDecision], refresh: object) -> bool:
        """Whether ``decision`` may run: its arm has budget, and a fresh challenge can be had."""
        if decision is None:
            return False
        if decision.fresh_challenge and (self.recovered or refresh is None):
            return False
        arm = _arm(decision.kind)
        if arm is not None and self.spent.get(arm, 0) >= self.budget:
            return False
        return True

    def spend(self, decision: RetryDecision) -> None:
        arm = _arm(decision.kind)
        if arm is not None:
            self.spent[arm] = self.spent.get(arm, 0) + 1
        if decision.fresh_challenge:
            self.recovered = True


def _skip(call: Callable[..., object]) -> object:
    """The journal entry a journaled ``call`` sends, so a resend does not send it twice."""
    return getattr(call, "step", call)


def load_shed_retry_classifier(exc: BaseException) -> Optional[RetryDecision]:
    """Opt in to quota and stale-config backoff, plus session retries.

    ``None`` refuses retry. Missing or negative RetryInfo means zero server delay
    (jitter still applies). This classifier is stateless and safe to share.

    What it retries, as the runtime answers since seam-runtime#2761:

    * ``RESOURCE_EXHAUSTED`` ``QUOTA_EXCEEDED`` — a per-peer limit, an ingress shed, or a full
      admission nonce store on ``IssueChallenge`` (it was ``UNAVAILABLE`` ``CHALLENGE_REFUSED``);
    * ``FAILED_PRECONDITION`` ``CONFIG_STALE`` (:func:`~seam_sdk.errors.is_config_stale`) — the
      replica's directory is stale; wait its 5s hint;
    * everything :func:`~seam_sdk.errors.is_retryable`, which includes ``REFUSAL_UNRECORDED`` — a
      nonce-store fault, or any fail-open fault of ``RunDecision`` / ``OpenSession``; the same call is
      sent again and a landed seal is returned again.

    Each is the same call re-sent; none asks for a fresh challenge first. A session id already in use
    (``INVALID_ARGUMENT`` ``COORDINATION``; it was ``ALREADY_EXISTS``) is never retried: the remedy is
    a new id. A runtime from before #2761 may still answer ``UNAVAILABLE`` ``CHALLENGE_REFUSED``; that
    keeps its one fresh-challenge recovery, which needs the helper's ``refresh_challenge`` callback,
    e.g. a fresh ``client.admit(agent)`` handshake.
    """
    if isinstance(exc, ResourceExhaustedError) and exc.reason == "QUOTA_EXCEEDED":
        return RetryDecision(max(0.0, exc.retry_after or 0.0))
    if isinstance(exc, SeamRpcError) and is_config_stale(exc):
        return RetryDecision(max(0.0, exc.retry_after or 0.0))
    # Runtime before seam-runtime#2761 only; a current runtime never sends CHALLENGE_REFUSED.
    if isinstance(exc, UnavailableError) and exc.reason == "CHALLENGE_REFUSED":
        return RetryDecision(max(0.0, exc.retry_after or 0.0), fresh_challenge=True)
    if is_retryable(exc):
        return RetryDecision(max(0.0, exc.retry_after or 0.0))
    return None


def _next_delay(
    exc: BaseException,
    attempt: int,
    waited: float,
    *,
    budget_s: float,
    base_delay_s: float,
    max_delay_s: float,
    max_attempts: int,
    rng: Callable[[], float],
    decision: Optional[RetryDecision],
    validate_delay: bool,
) -> Optional[float]:
    """The delay before the next attempt, or ``None`` when ``exc`` must be raised."""
    if decision is None or attempt >= max_attempts:
        return None
    if validate_delay and (not math.isfinite(decision.delay_s) or decision.delay_s < 0):
        raise ValueError("retry delay_s must be finite and non-negative")
    delay = decision.delay_s + rng() * min(
        max_delay_s, base_delay_s * 2 ** (attempt - 1)
    )
    if waited + delay > budget_s:
        return None
    return delay


def with_session_retry(
    call: Callable[[], T],
    *,
    budget_s: float = DEFAULT_RETRY_BUDGET_S,
    base_delay_s: float = DEFAULT_RETRY_BASE_DELAY_S,
    max_delay_s: float = DEFAULT_RETRY_MAX_DELAY_S,
    max_attempts: int = DEFAULT_RETRY_MAX_ATTEMPTS,
    sleep: Callable[[float], None] = time.sleep,
    rng: Callable[[], float] = random.random,
    classifier: Optional[RetryClassifier] = None,
    refresh_challenge: Optional[Callable[[], object]] = None,
    journal: Optional["StepJournal"] = None,
    arm_budget: int = 1,
    on_retry: Optional[Callable[[str, int], None]] = None,
) -> T:
    """Run ``call()``, re-invoking it on ``SESSION_UNAVAILABLE`` with bounded, jittered backoff.

    ``call`` is a zero-argument callable that makes ONE SDK call, e.g.
    ``with_session_retry(lambda: client.submit_proposal(...))``. ``max_attempts`` counts the first.
    ``classifier`` replaces the default classification and supplies the server delay (seconds).
    ``None`` means no retry. ``refresh_challenge`` must obtain a fresh challenge and complete
    admission before returning; it runs after backoff, at most once. Its failure propagates.
    ``journal``, ``arm_budget`` and ``on_retry`` serve the Stage B arms (module docstring); a
    ``STEP_GAP`` raised by a resend raises the original refusal. The helper never retries a
    cancelled call or replays signed transport bytes: a resend is a fresh, re-signed SDK call.
    """
    attempt, waited = 1, 0.0
    arms = _Arms(arm_budget)
    while True:
        try:
            return call()
        except Exception as exc:
            decision = (classifier or _default_decision)(exc)
            if not arms.admit(decision, refresh_challenge):
                raise
            delay = _next_delay(
                exc,
                attempt,
                waited,
                budget_s=budget_s,
                base_delay_s=base_delay_s,
                max_delay_s=max_delay_s,
                max_attempts=max_attempts,
                rng=rng,
                decision=decision,
                validate_delay=classifier is not None,
            )
            if delay is None:
                raise
            assert decision is not None
            arms.spend(decision)
            if on_retry is not None:
                on_retry(decision.kind or "retry", attempt)
            sleep(delay)
            waited += delay
            if decision.fresh_challenge:
                assert refresh_challenge is not None
                refresh_challenge()
            if decision.resend_after is not None and journal is not None:
                try:
                    journal.replay(decision.resend_after, skip=_skip(call))
                except Exception as resend_exc:
                    if step_gap(resend_exc) is not None:
                        raise exc from resend_exc
                    raise
        attempt += 1


async def with_session_retry_async(
    call: Callable[[], Awaitable[T]],
    *,
    budget_s: float = DEFAULT_RETRY_BUDGET_S,
    base_delay_s: float = DEFAULT_RETRY_BASE_DELAY_S,
    max_delay_s: float = DEFAULT_RETRY_MAX_DELAY_S,
    max_attempts: int = DEFAULT_RETRY_MAX_ATTEMPTS,
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    rng: Callable[[], float] = random.random,
    classifier: Optional[RetryClassifier] = None,
    refresh_challenge: Optional[Callable[[], Awaitable[object]]] = None,
    journal: Optional["StepJournal"] = None,
    arm_budget: int = 1,
    on_retry: Optional[Callable[[str, int], None]] = None,
) -> T:
    """:func:`with_session_retry` for :mod:`seam_sdk.aio`: ``call`` returns a fresh awaitable per
    attempt, e.g. ``await with_session_retry_async(lambda: client.submit_proposal(...))``. The
    ``journal`` holds async calls (:meth:`~seam_sdk.steps.StepJournal.wrap_async`)."""
    attempt, waited = 1, 0.0
    arms = _Arms(arm_budget)
    while True:
        try:
            return await call()
        except Exception as exc:
            decision = (classifier or _default_decision)(exc)
            if not arms.admit(decision, refresh_challenge):
                raise
            delay = _next_delay(
                exc,
                attempt,
                waited,
                budget_s=budget_s,
                base_delay_s=base_delay_s,
                max_delay_s=max_delay_s,
                max_attempts=max_attempts,
                rng=rng,
                decision=decision,
                validate_delay=classifier is not None,
            )
            if delay is None:
                raise
            assert decision is not None
            arms.spend(decision)
            if on_retry is not None:
                on_retry(decision.kind or "retry", attempt)
            await sleep(delay)
            waited += delay
            if decision.fresh_challenge:
                assert refresh_challenge is not None
                await refresh_challenge()
            if decision.resend_after is not None and journal is not None:
                try:
                    await journal.replay_async(decision.resend_after, skip=_skip(call))
                except Exception as resend_exc:
                    if step_gap(resend_exc) is not None:
                        raise exc from resend_exc
                    raise
        attempt += 1
