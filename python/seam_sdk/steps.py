"""Stage B (runtime 0.162.0) step journal: this participant's sent steps, for a resend after ``STEP_GAP``.

From SB-F6 the runtime assigns each step its 1-based transcript position (``SessionStep.step_no``) and
refuses a step that arrives past a gap with ``STEP_GAP``, whose ``last_step_held`` names the highest
step it holds. The remedy is to re-send this participant's later steps, then retry. A
:class:`StepJournal` keeps what that needs: each step call as a re-invokable thunk, with the
``step_no`` its reply reported.

It is **opt-in and caller-owned**: one journal per session, attached by the caller (the adapters core,
which owns the protocol choreography), never kept implicitly by the client. It holds this participant's
calls only, because the runtime lets a participant resend only its own messages. A resend re-invokes
the original client method, so it signs fresh; the message id is over the payload, so a resend of a
step the runtime already holds is answered as a duplicate, not applied twice.

What is recorded:

* an OK reply, with its ``step_no`` (``None`` while the runtime reports 0, i.e. before SB-F6);
* an ambiguous transport failure (:class:`DeadlineExceededError`, or :class:`UnavailableError` with no
  Seam reason), as unacked: the step may or may not have landed;
* never a definitive refusal (``INVALID_ARGUMENT``, ``PERMISSION_DENIED``, ``STEP_GAP`` …): the runtime
  holds nothing for it.

The journal clears itself when a reply carries the seal-ack ``locator`` or a ``decision_id`` (the session
sealed; a re-seal answered ``AlreadySealed`` carries the first locator, and is success). Call
:meth:`StepJournal.clear` when the session ends any other way (cancel, expiry).

Not thread-safe: one journal per session, used from one thread or one event loop.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Optional, TypeVar

from ._gen.seam.api.v1 import seam_pb2 as _pb
from .errors import DeadlineExceededError, UnavailableError

__all__ = ["StepJournal"]

T = TypeVar("T")


@dataclass
class _Entry:
    call: Callable[[], Any]
    step_no: Optional[int]


def _ambiguous(exc: BaseException) -> bool:
    """A transport failure after which the step may or may not have landed."""
    if isinstance(exc, DeadlineExceededError):
        return True
    return isinstance(exc, UnavailableError) and exc.reason is None


class StepJournal:
    """This participant's sent steps in one session, for :func:`with_session_retry`'s ``STEP_GAP`` arm.

    Send each step through the journal with a stable callable, so a retry of the same step updates its
    entry instead of adding one::

        journal = StepJournal()
        submit = journal.wrap(lambda: client.submit_proposal(...))
        with_session_retry(submit, classifier=stage_b_retry_classifier(), journal=journal)
    """

    def __init__(self) -> None:
        self._entries: list[_Entry] = []

    def __len__(self) -> int:
        return len(self._entries)

    def clear(self) -> None:
        """Forget every entry: the session sealed or ended."""
        self._entries.clear()

    def _entry(self, call: Callable[[], Any]) -> Optional[_Entry]:
        return next((e for e in self._entries if e.call is call), None)

    def record(self, call: Callable[[], Any], reply: Optional[object]) -> None:
        """Record ``call`` with its ``reply``; ``None`` records it as unacked (an ambiguous failure).

        A reply that carries the seal-ack ``locator`` or a ``decision_id`` clears the journal instead.
        Recording the same callable again updates its entry in place.
        """
        if isinstance(reply, _pb.SessionStep) and (
            reply.HasField("locator") or reply.HasField("decision_id")
        ):
            self.clear()
            return
        step_no = reply.step_no or None if isinstance(reply, _pb.SessionStep) else None
        entry = self._entry(call)
        if entry is None:
            self._entries.append(_Entry(call, step_no))
        elif reply is not None:
            entry.step_no = step_no

    def send(self, call: Callable[[], T]) -> T:
        """Run ``call()`` and record it by the rules above. Its error, if any, propagates unchanged."""
        try:
            reply = call()
        except Exception as exc:
            if _ambiguous(exc):
                self.record(call, None)
            raise
        self.record(call, reply)
        return reply

    async def send_async(self, call: Callable[[], Awaitable[T]]) -> T:
        """:meth:`send` for :mod:`seam_sdk.aio`: ``call`` returns a fresh awaitable per invocation."""
        try:
            reply = await call()
        except Exception as exc:
            if _ambiguous(exc):
                self.record(call, None)
            raise
        self.record(call, reply)
        return reply

    def wrap(self, call: Callable[[], T]) -> Callable[[], T]:
        """A zero-argument callable that sends ``call`` through this journal (one entry per step).

        Its ``step`` attribute is ``call``, so :func:`with_session_retry` does not re-send the very
        step it is about to retry."""
        return _Journaled(lambda: self.send(call), call)

    def wrap_async(
        self, call: Callable[[], Awaitable[T]]
    ) -> Callable[[], Awaitable[T]]:
        """:meth:`wrap` for :mod:`seam_sdk.aio`."""
        return _Journaled(lambda: self.send_async(call), call)

    def resend_after(
        self, last_step_held: int, *, skip: object = None
    ) -> list[Callable[[], Any]]:
        """The calls to re-send after ``STEP_GAP``, in send order: every entry whose ``step_no`` is above
        ``last_step_held``, or that has none (unacked, or sent before SB-F6). ``skip`` leaves one out
        (the step about to be retried)."""
        return [
            e.call
            for e in self._entries
            if (e.step_no is None or e.step_no > last_step_held) and e.call is not skip
        ]

    def replay(self, last_step_held: int, *, skip: object = None) -> None:
        """Re-send :meth:`resend_after` in order, recording each reply. The first error propagates."""
        for call in self.resend_after(last_step_held, skip=skip):
            self.send(call)

    async def replay_async(self, last_step_held: int, *, skip: object = None) -> None:
        """:meth:`replay` for :mod:`seam_sdk.aio`."""
        for call in self.resend_after(last_step_held, skip=skip):
            await self.send_async(call)


class _Journaled:
    """A journaled step: calling it sends ``step`` through its journal."""

    __slots__ = ("_send", "step")

    def __init__(self, send: Callable[[], Any], step: Callable[[], Any]) -> None:
        self._send = send
        self.step = step

    def __call__(self) -> Any:
        return self._send()
