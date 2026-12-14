"""Opt-in resend of a decision the runtime refused for overload (task ``burst/resend-when-full``).

When a server has no room it sheds the request before reading its body: gRPC ``RESOURCE_EXHAUSTED``
``QUOTA_EXCEEDED`` + ``RetryInfo`` 1s (seam-runtime ``crates/seamd/src/ingress.rs``). Since
seam-runtime#2761 a full admission nonce store on the challenge answers the same ``RESOURCE_EXHAUSTED``
``QUOTA_EXCEEDED`` (its ``RetryInfo`` is the store's earliest expiry); a runtime from before it answers
``UNAVAILABLE`` ``CHALLENGE_REFUSED``, which is still resent. Nothing was admitted,
so the same decision may be sent again. The SDK never does so by itself: ``run_decision`` makes one
attempt and raises the refusal. :meth:`SeamClient.run_decision_resending` is the helper a caller opts
into; :class:`ResendWhenFull` tunes it, and ``ResendWhenFull(enabled=False)`` switches it off.

The rules, each pinned by ``python/tests/test_resend_when_full.py``:

* **Same id.** Every attempt sends the same ``session_id`` — the ``RunDecision`` idempotency key — with
  the same participants and votes. Each attempt asks for a fresh challenge; the refused bytes are
  never re-sent.
* **Random, growing waits.** The wait before attempt ``n+1`` is ``U(0, min(cap, base_delay_s *
  2**(n-1)))`` (full jitter), where ``cap`` is ``max_delay_s`` lowered to the server's ``RetryInfo``
  when it sends one. Full jitter spreads a burst of refused callers instead of returning them in step.
* **Inside the caller's deadline.** ``deadline_s`` is the whole call's budget, waits and wire calls
  together. Each wire call's timeout is the time left; a wait that would reach the deadline is not
  taken and the last refusal is raised typed; no wire call starts at or after it (a
  :class:`~seam_sdk.errors.DeadlineExceededError` is raised instead of sending).
* **One decision per id.** Attempts run one after another, never in parallel, and only an overload
  refusal is resent. Any other error — including ``DEADLINE_EXCEEDED`` and a plain ``UNAVAILABLE``,
  where the answer may have been lost after the decision sealed — is raised on the spot. So is
  ``FAILED_PRECONDITION`` ``REFUSAL_UNRECORDED`` (a nonce-store fault, or a fail-open fault of the
  seal verb; :func:`~seam_sdk.errors.is_retryable`, so :func:`~seam_sdk.retry.with_session_retry`
  re-sends it) and ``INVALID_ARGUMENT`` ``COORDINATION`` for a session id already in use (never
  resent: the remedy is a new id).
"""

from __future__ import annotations

import math
import random
import time
from dataclasses import dataclass
from typing import Any, Callable, Optional

import grpc

from .errors import DeadlineExceededError, ResourceExhaustedError, UnavailableError

#: The reason the runtime's shed refusal and per-peer limiter carry on ``RESOURCE_EXHAUSTED``.
OVERLOAD_REASON = "QUOTA_EXCEEDED"
#: The reason ``IssueChallenge`` carried on ``UNAVAILABLE`` for a full nonce store before
#: seam-runtime#2761; a current runtime sends :data:`OVERLOAD_REASON` instead. Kept so an older
#: runtime's refusal is still resent.
CHALLENGE_FULL_REASON = "CHALLENGE_REFUSED"

DEFAULT_RESEND_BASE_DELAY_S = 0.05
DEFAULT_RESEND_MAX_DELAY_S = 1.0
DEFAULT_RESEND_MAX_ATTEMPTS = 16


def is_overloaded(exc: BaseException) -> bool:
    """Whether ``exc`` is a refusal for lack of room that admitted nothing: ``RESOURCE_EXHAUSTED``
    ``QUOTA_EXCEEDED`` (a full nonce store too, since seam-runtime#2761), or a pre-#2761 runtime's
    ``UNAVAILABLE`` ``CHALLENGE_REFUSED``. Keyed on the reason, never the text."""
    if isinstance(exc, ResourceExhaustedError):
        return exc.reason == OVERLOAD_REASON
    if isinstance(exc, UnavailableError):
        return exc.reason == CHALLENGE_FULL_REASON
    return False


@dataclass(frozen=True)
class ResendWhenFull:
    """How :meth:`SeamClient.run_decision_resending` resends an overloaded decision.

    ``enabled=False`` switches resending off: one attempt, still bounded by the deadline.
    ``max_attempts`` counts the first and is a backstop; the deadline is the real bound.
    ``clock`` (monotonic seconds), ``sleep`` and ``rng`` (``[0, 1)``) exist so a test can fake time;
    ``sleep`` defaults to :func:`time.sleep`, or :func:`asyncio.sleep` on the aio client.
    ``on_resend(attempt, delay_s)`` observes each resend before its wait."""

    enabled: bool = True
    base_delay_s: float = DEFAULT_RESEND_BASE_DELAY_S
    max_delay_s: float = DEFAULT_RESEND_MAX_DELAY_S
    max_attempts: int = DEFAULT_RESEND_MAX_ATTEMPTS
    clock: Callable[[], float] = time.monotonic
    sleep: Optional[Callable[[float], Any]] = None
    rng: Callable[[], float] = random.random
    on_resend: Optional[Callable[[int, float], None]] = None

    def __post_init__(self) -> None:
        for name in ("base_delay_s", "max_delay_s"):
            v = getattr(self, name)
            if not (math.isfinite(v) and v >= 0):
                raise ValueError(f"{name} must be finite and non-negative")
        if self.max_attempts < 1:
            raise ValueError("max_attempts must be at least 1")


class _Deadline:
    """The caller's deadline as an absolute point on ``policy.clock``."""

    def __init__(self, deadline_s: float, clock: Callable[[], float]) -> None:
        if not (
            isinstance(deadline_s, (int, float))
            and not isinstance(deadline_s, bool)
            and math.isfinite(deadline_s)
            and deadline_s > 0
        ):
            raise ValueError(
                "deadline_s must be a finite number of seconds greater than zero"
            )
        self._clock = clock
        self._at = clock() + deadline_s

    def left(self) -> float:
        return self._at - self._clock()

    def rpc_timeout(self) -> float:
        """The timeout of the next wire call: the time left. Past the deadline nothing is sent."""
        left = self.left()
        if left <= 0:
            raise DeadlineExceededError(
                grpc.StatusCode.DEADLINE_EXCEEDED,
                "caller deadline passed before the call was sent",
            )
        return left


def _wait_before_next(
    policy: ResendWhenFull, exc: BaseException, attempt: int, deadline: _Deadline
) -> Optional[float]:
    """The wait before attempt ``attempt + 1``, or ``None`` when ``exc`` must be raised."""
    if not policy.enabled or attempt >= policy.max_attempts or not is_overloaded(exc):
        return None
    cap = policy.max_delay_s
    hint = getattr(exc, "retry_after", None)
    if hint is not None and hint > 0:
        cap = min(cap, hint)
    delay = policy.rng() * min(cap, policy.base_delay_s * 2 ** (attempt - 1))
    if delay >= deadline.left():
        return None
    return delay
