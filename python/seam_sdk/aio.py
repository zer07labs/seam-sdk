"""Async Seam client on ``grpc.aio`` — the coroutine twin of :class:`seam_sdk.SeamClient`.

Every public method mirrors the sync client's signature plus ``timeout`` (propagated as the gRPC
deadline; the SDK never retries beyond a single ticket refresh, taken by ``authorize``, the credentialed
reads, ``report_outcome`` and the seven ``submit_*`` steps — #275, see ``client.DEFAULT_TIMEOUT_S``; ``report_outcome`` also waits for a decision
that is not known yet). The advisory-ticket
lifecycle shares the sync client's transport-agnostic core (:mod:`seam_sdk._authorize`), guarded here
by an ``asyncio.Lock`` — cancellation mid-``authorize`` can never corrupt the cache, because cache
mutations are synchronous and happen only after their RPC await has fully returned.
"""

from __future__ import annotations

import asyncio
import inspect
import json
from typing import (
    Any,
    AsyncIterable,
    Awaitable,
    Callable,
    Iterable,
    Mapping,
    Optional,
    Sequence,
    TypeVar,
    Union,
)

import grpc
import grpc.aio

from ._clearance import _check_clearance, _with_clearance
from ._authorize import (
    AuthorizeResult,
    TicketCache,
    _resolve_canonical,
    build_authorize_request,
    credential_metadata,
    result_of,
)
from .client import (
    DEFAULT_TIMEOUT_S,
    Agent,
    BudgetLimits,
    StepUsage,
    _check_idempotency_key,
    _decision_of,
    _set_label_fields,
    _set_outcome_fields,
    _set_result,
    _now_ms,
    _submit_retry_doc,
    _vote_messages,
    _voter_proof_pb,
    commitment_view,
    _u32,
    _REPLAY_GUARDED,
)
from .crypto import CallSigDecision, build_presentation, verify_tct
from ._flow import ExpectedFlow, _decision_signer
from .ids import validate_session_id
from ._lifecycle import AnswerLike, GateCase, GateUnit, gate_fields, prepare_request
from ._lifecycle import person_decisions_pb as _person_decisions_pb
from .errors import (
    FailedPreconditionError,
    IssuerMismatchError,
    SeamRpcError,
    UnauthenticatedError,
    UnavailableError,
    _authorize_record_error,
    is_config_stale,
    is_retryable,
    is_version_drained,
    map_rpc_error,
)
from ._outcome import LabelClassArg, ObservedAt, OutcomeRetry
from ._requester import requester_pb
from ._transport import channel_credentials
from .resend import ResendWhenFull, _Deadline, _wait_before_next
from .tenant import aio_tenant_interceptors

from seam_sdk._gen.seam.api.v1 import seam_pb2 as pb
from seam_sdk._gen.seam.api.v1 import seam_pb2_grpc as rpc
from seam_sdk._gen.seam.event.v1 import seam_event_pb2 as ev  # noqa: F401  (re-exported)

_T = TypeVar("_T")


async def _reopen_once_on_drain(attempt: Callable[[], Awaitable[_T]]) -> _T:
    """The twin of :func:`seam_sdk.client._reopen_once_on_drain`: ``attempt()`` is a fresh awaitable
    per call, run once more on ``VERSION_DRAINED`` only (D-VERSION-DRAINED)."""
    try:
        return await attempt()
    except FailedPreconditionError as e:
        if not is_version_drained(e):
            raise
    return await attempt()


class _MappedStream:
    """Wrap a ``grpc.aio`` streaming call so errors raised DURING consumption map to typed
    ``SeamRpcError``s — streaming failures surface at iteration time, not call time.

    ``grpc.aio`` reports every locally ended call as a bare ``CancelledError``, which reads as "your
    own task was cancelled". So after :meth:`cancel` the iteration ends cleanly, and an error raised
    by the caller's request iterable (kept in ``request_error``) is raised as itself. A cancellation
    of the consuming task still propagates."""

    def __init__(self, call):
        self._call = call
        self._cancelled = False
        self.request_error: Optional[Exception] = None

    def __aiter__(self):
        return self._aiter()

    async def _aiter(self):
        try:
            async for item in self._call:
                yield item
        except grpc.RpcError as e:
            raise map_rpc_error(e) from e
        except asyncio.CancelledError:
            # ``Task.cancelling`` is 3.11+; on 3.10 the two causes are told apart by the flags alone.
            cancelling = getattr(asyncio.current_task(), "cancelling", None)
            if cancelling is not None and cancelling():
                raise
            if self.request_error is not None:
                raise self.request_error from None
            if not self._cancelled:
                raise

    def cancel(self) -> bool:
        self._cancelled = True
        return self._call.cancel()


class _AioMappedStub:
    """The ``grpc.aio`` twin of :class:`seam_sdk.errors._MappedStub`.

    grpc.aio call objects are BOTH awaitable and iterable, so a naive try/except await-wrapper is
    wrong for streams — it would await a stream (a type error) or let consumption-time errors escape
    unmapped. The stub therefore dispatches on the multicallable type: unary-response methods return
    a coroutine that awaits and maps; stream-response methods return a :class:`_MappedStream` that
    maps during iteration.
    """

    def __init__(self, stub):
        object.__setattr__(self, "_stub", stub)

    def __getattr__(self, name):
        attr = getattr(self._stub, name)
        if isinstance(
            attr,
            (grpc.aio.UnaryStreamMultiCallable, grpc.aio.StreamStreamMultiCallable),
        ):

            def stream_call(*args, **kwargs):
                return _MappedStream(attr(*args, **kwargs))

            return stream_call
        if not callable(attr):
            return attr

        async def call(*args, **kwargs):
            try:
                return await attr(*args, **kwargs)
            except grpc.RpcError as e:
                raise map_rpc_error(e) from e

        return call


class SeamClient:
    """A high-level async client over a ``grpc.aio`` channel to a Seam server."""

    # Class-level default so a client built without ``__init__`` (``object.__new__`` in tests and
    # downstream doubles) reads as unbound rather than raising AttributeError.
    _agent: Optional[Agent] = None

    def __init__(self, channel: grpc.aio.Channel, *, agent: Optional[Agent] = None):
        # ``agent`` binds this client to one identity (seam-sdk#202): every subject-scoped verb then
        # attaches that agent's ``seam-request-call-v1`` credential unless the call passes its own
        # ``credential=``. Unbound (the default), the credential stays opt-in per call, as before.
        self._agent = agent
        self._ch = channel
        self._admission = _AioMappedStub(rpc.SeamAdmissionStub(channel))
        self._coord = _AioMappedStub(rpc.SeamCoordinationStub(channel))
        self._trust = _AioMappedStub(rpc.SeamTrustStub(channel))
        self._context = _AioMappedStub(rpc.SeamContextStub(channel))
        self._authz = _AioMappedStub(rpc.SeamAuthorizationStub(channel))
        # One cache AND one lock per agent AID — see the sync client for why per-AID rather than
        # one global lock. The per-AID locks are created lazily inside coroutines rather than here.
        #
        # That is NOT multi-loop safety, and it would be wrong to read it as such: `_registry_lock`
        # below is constructed here and guards every lookup, so the first loop to use this client
        # pins it, and a second loop raises "bound to a different event loop" no matter how lazily
        # the per-AID locks are made. A client is single-loop, exactly as it was when there was one
        # `_ticket_lock` — this change did not regress that, and does not fix it either. The failure
        # is loud rather than silent, which is why it is acceptable to leave.
        #
        # Since 3.10 (this package's floor) `asyncio.Lock()` no longer grabs the running loop at
        # construction, so building `_registry_lock` in `__init__` is safe on its own terms.
        self._tickets: dict = {}
        self._ticket_locks: dict = {}
        self._registry_lock = asyncio.Lock()

    @classmethod
    def connect(
        cls,
        target: str,
        *,
        credentials: Optional[grpc.ChannelCredentials] = None,
        agent: Optional[Agent] = None,
        tenant: Optional[str] = None,
        allow_insecure: bool = False,
    ) -> "SeamClient":
        """Connect to a Seam data-plane endpoint. Transport is **TLS by default**: with no ``credentials`` a non-loopback ``target`` gets
        ``grpc.ssl_channel_credentials()`` (verified TLS, system roots). Plaintext is used only for a loopback
        target (``localhost``, ``127.0.0.0/8``, ``[::1]``, ``unix:``) or when ``allow_insecure=True`` is passed
        explicitly; ``credentials`` together with ``allow_insecure=True`` raises :class:`ValueError`. Pass
        ``credentials=`` for a private CA or mTLS.
        ``agent`` binds the client to that identity — see :meth:`__init__`. ``tenant`` is sent as
        ``x-seam-tenant`` on every call, exactly as on the sync client (k8s P15, D123)."""
        interceptors = aio_tenant_interceptors(tenant) if tenant is not None else None
        creds = channel_credentials(target, credentials, allow_insecure)
        channel = (
            grpc.aio.secure_channel(target, creds, interceptors=interceptors)
            if creds is not None
            else grpc.aio.insecure_channel(target, interceptors=interceptors)
        )
        return cls(channel, agent=agent)

    async def close(self) -> None:
        """Close the underlying channel. Idempotent — grpc.aio tolerates a repeated close, so
        ``async with`` plus a defensive explicit ``close()`` is safe."""
        await self._ch.close()

    async def __aenter__(self) -> "SeamClient":
        return self

    async def __aexit__(self, *exc) -> None:
        await self.close()

    async def _presentation(
        self, agent: Agent, timeout: float = DEFAULT_TIMEOUT_S
    ) -> pb.PinnedPresentation:
        ch = await self._admission.IssueChallenge(
            pb.IssueChallengeRequest(), timeout=timeout
        )
        body = build_presentation(agent.seed, ch.receiver_aid, ch.nonce, _now_ms())
        return pb.PinnedPresentation(presentation_json=json.dumps(body).encode())

    # ── Advisory authorization (1-RTT, unsealed) ────────────────────────────────────────────────

    async def admit(self, agent: Agent, *, timeout: float = DEFAULT_TIMEOUT_S) -> bytes:
        """Run the challenge→``Admit`` handshake now and cache the resulting admission ticket.
        :meth:`authorize` calls this lazily; an explicit ``admit`` only front-loads the handshake."""
        cache, lock = await self._cache_and_lock(agent.aid)
        async with lock:
            return await self._admit_locked(agent, cache, timeout)

    async def _cache_and_lock(self, aid: str):
        """The (cache, lock) pair for one agent identity, created on first use.

        ``_registry_lock`` guards the two dicts and NOTHING else — it is never held across an
        await of an RPC, only across two dict lookups.
        """
        async with self._registry_lock:
            cache = self._tickets.setdefault(aid, TicketCache())
            lock = self._ticket_locks.get(aid)
            if lock is None:
                lock = self._ticket_locks[aid] = asyncio.Lock()
            return cache, lock

    async def _admit_locked(
        self, agent: Agent, cache: TicketCache, timeout: float
    ) -> bytes:
        presentation = await self._presentation(agent, timeout)
        ticket = await self._admission.Admit(presentation, timeout=timeout)
        # The awaits above are the cancellation points; this mutation is synchronous, so a
        # cancelled admit leaves the cache in its previous consistent state, never half-written.
        cache.store(ticket.ticket, ticket.expires_at_ms, _now_ms())
        return ticket.ticket

    async def authorize(
        self,
        agent: Agent,
        tool_name: str,
        tool_input=None,
        *,
        canonical: Optional[bytes] = None,
        digest_only: bool = False,
        features: Optional[Mapping[str, str]] = None,
        session_id: str = "",
        subjects: Sequence[str] = (),
        agent_id: str = "",
        client_request_id: str = "",
        decision: Optional[CallSigDecision] = None,
        timeout: float = DEFAULT_TIMEOUT_S,
    ) -> AuthorizeResult:
        """Async twin of :meth:`seam_sdk.SeamClient.authorize` — one advisory
        ``(tool_name, tool_input) -> verdict`` question; 1 RTT steady-state, seals nothing.
        Ticket lifecycle: lazy admit, cached, refreshed at 80% TTL, retried exactly once on
        ``UNAUTHENTICATED``. An unknown verdict raises ``UnknownVerdictError`` — never an
        implicit allow.

        ``canonical`` is the alternative to ``tool_input`` and the reason this parameter exists: pass
        the JCS bytes you already derived (via :func:`seam_sdk.canonicalize_tool_input`) and the value
        is derived exactly ONCE, by you. Otherwise a caller that needs the digest before the call —
        to record it on a handle row, say — canonicalizes the object, the SDK canonicalizes it again,
        and the two derivations can disagree across the gap between them (seam-sdk#60). The two
        parameters are mutually exclusive; passing both is an error rather than a precedence rule.

        ``subjects`` names the call's end-user data subjects: the server dedupes first-wins and caps the
        set at 16, and each one is signed by ``call_sig`` v4, in the order passed. The retired singular
        ``subject`` is gone (deep-cleanup 3.3 S3-O4); pass ``subjects=[s]``.

        ``decision`` (a :class:`~seam_sdk.CallSigDecision`) is the caller's decision to record with the
        call, ``AuthorizeRequest.decision``, signed by ``call_sig`` v4. ``None`` sends none. An invalid
        one (outcome outside 1-64 of ``[a-z0-9_.-]``, data over 64 KiB) raises before any round trip.
        """
        # Canonicalized ONCE, before the admit and outside the closure — see the sync twin in
        # client.py for why. It matters MORE here: an aio client is the one most likely to have
        # hundreds of authorizes genuinely in flight, so it has the widest window for a framework to
        # mutate a tool_input dict between the first attempt and the retry (seam-sdk#60).
        canonical = _resolve_canonical(tool_input, canonical)
        cache, lock = await self._cache_and_lock(agent.aid)
        async with lock:
            ticket = cache.get(_now_ms())
            if ticket is None:
                ticket = await self._admit_locked(agent, cache, timeout)

        def build(t: bytes) -> pb.AuthorizeRequest:
            # Rebuilt after a refresh — call_sig binds the ticket bytes, so it must be re-signed.
            # The canonical bytes are NOT rebuilt; that is the fix.
            return build_authorize_request(
                ticket=t,
                agent_seed=agent.seed,
                tool_name=tool_name,
                canonical=canonical,
                digest_only=digest_only,
                features=features,
                session_id=session_id,
                subjects=list(subjects),
                agent_id=agent_id,
                client_request_id=client_request_id,
                decision=decision,
            )

        try:
            resp = await self._authz.Authorize(build(ticket), timeout=timeout)
        except UnauthenticatedError:
            ticket = await self._refresh_ticket(agent, ticket, timeout)
            resp = await self._authz.Authorize(build(ticket), timeout=timeout)
        return result_of(resp)

    async def get_escalation(
        self,
        authorize_id: str,
        *,
        credential: Optional[Agent] = None,
        timeout: float = DEFAULT_TIMEOUT_S,
    ) -> pb.EscalationView:
        """The async twin of :meth:`seam_sdk.SeamClient.get_escalation`."""
        return await self._credentialed_call(
            credential,
            "/seam.api.v1.SeamAuthorization/GetEscalation",
            authorize_id,
            None,
            lambda md: self._authz.GetEscalation(
                pb.EscalationRef(authorize_id=authorize_id),
                timeout=timeout,
                metadata=md,
            ),
            timeout=timeout,
        )

    async def get_authorize_record(
        self,
        authorize_id: str,
        *,
        credential: Optional[Agent] = None,
        timeout: float = DEFAULT_TIMEOUT_S,
    ) -> pb.AuthorizeRecordView:
        """The async twin of :meth:`seam_sdk.SeamClient.get_authorize_record`: the same typed
        :class:`AuthorizeRecordNotFoundError` / :class:`AuthorizeRecordUnavailableError`."""
        return await self._credentialed_call(
            credential,
            "/seam.api.v1.SeamAuthorization/GetAuthorizeRecord",
            authorize_id,
            None,
            lambda md: self._get_authorize_record_send(md, authorize_id, timeout),
            timeout=timeout,
        )

    async def _get_authorize_record_send(
        self, md: Optional[list], authorize_id: str, timeout: float
    ) -> pb.AuthorizeRecordView:
        # Retyped inside ``send`` only, exactly as the sync client: the refresh ``Admit`` keeps its class.
        try:
            return await self._authz.GetAuthorizeRecord(
                pb.AuthorizeRecordRef(authorize_id=authorize_id),
                timeout=timeout,
                metadata=md,
            )
        except SeamRpcError as e:
            typed = _authorize_record_error(e)
            if typed is e:
                raise
            raise typed from e

    async def _refresh_ticket(
        self, agent: Agent, failed: bytes, timeout: float
    ) -> bytes:
        """Re-admit after an ``UNAUTHENTICATED``, coalescing concurrent refreshes to ONE.

        The async twin of :meth:`seam_sdk.SeamClient._refresh_ticket`, and it matters MORE here:
        an aio client is the one most likely to have hundreds of authorizes genuinely in flight
        together, so a mass revocation fanned out to hundreds of simultaneous re-admits against
        the endpoint that was already the bottleneck.

        If the cache now holds a ticket that is not the one we failed on, another caller already
        refreshed and we use theirs.
        """
        cache, lock = await self._cache_and_lock(agent.aid)
        async with lock:
            current = cache.get(_now_ms())
            if current is not None and current != failed:
                return current
            cache.invalidate()
            return await self._admit_locked(agent, cache, timeout)

    async def _ticket_for(self, agent: Agent, timeout: float) -> bytes:
        cache, lock = await self._cache_and_lock(agent.aid)
        async with lock:
            ticket = cache.get(_now_ms())
            if ticket is None:
                ticket = await self._admit_locked(agent, cache, timeout)
            return ticket

    def _signer(self, credential: Optional[Agent]) -> Optional[Agent]:
        """The twin of :meth:`seam_sdk.SeamClient._signer`: explicit ``credential``, else the bound
        agent, else ``None``."""
        return credential if credential is not None else self._agent

    async def _signed_once(
        self,
        credential: Optional[Agent],
        rpc_full_name: str,
        resource_id: str,
        body,
        send: Callable[[Optional[list]], Awaitable[_T]],
        *,
        timeout: float,
    ) -> _T:
        """The async twin of :meth:`seam_sdk.SeamClient._signed_once` (the no-retry path)."""
        signer = self._signer(credential)
        if signer is None:
            return await send(None)
        ticket = await self._ticket_for(signer, timeout)
        try:
            return await send(
                credential_metadata(
                    signer.seed, ticket, rpc_full_name, resource_id, body
                )
            )
        except (UnavailableError, FailedPreconditionError) as e:
            await self._forget_burned_ticket(signer, ticket, rpc_full_name, e)
            raise

    async def _forget_burned_ticket(
        self, signer: Agent, ticket: bytes, rpc_full_name: str, exc: BaseException
    ) -> None:
        """The twin of :meth:`seam_sdk.SeamClient._forget_burned_ticket`."""
        if rpc_full_name in _REPLAY_GUARDED and (
            is_retryable(exc) or is_config_stale(exc)
        ):
            await self._invalidate_ticket(signer, ticket)

    async def _credentialed_call(
        self,
        credential: Optional[Agent],
        rpc_full_name: str,
        resource_id: str,
        body,
        send: Callable[[Optional[list]], Awaitable[_T]],
        *,
        timeout: float,
        retry: bool = True,
    ) -> _T:
        """The async twin of :meth:`seam_sdk.SeamClient._credentialed_call` — refresh a rejected ticket
        ONCE and resend ONCE (#275); read the sync docstring for the full rule.

        **Cancellation.** No state is held across an await here: the ticket is a local, and the cache is
        mutated only synchronously, after an RPC await has fully returned (see the module docstring).
        :meth:`_refresh_ticket` invalidates the dead ticket BEFORE it awaits the re-admit, so a task
        cancelled during that ``Admit`` leaves the cache EMPTY — never holding the rejected ticket, never
        half-written — and the per-AID lock is released by ``async with``. The next call admits afresh.
        """
        signer = self._signer(credential)
        if signer is None:
            return await send(None)
        ticket = await self._ticket_for(signer, timeout)
        try:
            return await send(
                credential_metadata(
                    signer.seed, ticket, rpc_full_name, resource_id, body
                )
            )
        except (UnavailableError, FailedPreconditionError) as e:
            await self._forget_burned_ticket(signer, ticket, rpc_full_name, e)
            raise
        except UnauthenticatedError:
            if not retry:
                await self._invalidate_ticket(signer, ticket)
                raise
            ticket = await self._refresh_ticket(signer, ticket, timeout)
        try:
            return await send(
                credential_metadata(
                    signer.seed, ticket, rpc_full_name, resource_id, body
                )
            )
        except (UnavailableError, FailedPreconditionError) as e:
            await self._forget_burned_ticket(signer, ticket, rpc_full_name, e)
            raise

    async def _invalidate_ticket(self, agent: Agent, failed: bytes) -> None:
        """The twin of :meth:`seam_sdk.SeamClient._invalidate_ticket` (compare-and-invalidate)."""
        cache, lock = await self._cache_and_lock(agent.aid)
        async with lock:
            if cache.get(_now_ms()) == failed:
                cache.invalidate()

    # ── Coordination ────────────────────────────────────────────────────────────────────────────

    async def run_decision(
        self,
        agent: Agent,
        session_id: str,
        participants,
        votes,
        *,
        features: Optional[Mapping[str, str]] = None,
        on_behalf_of: Sequence[str] = (),
        items: Sequence[pb.DecisionItem] = (),
        split_unit: Optional[str] = None,
        gate_case: Optional[GateCase] = None,
        unit: Optional[GateUnit] = None,
        prepare_id: Optional[str] = None,
        prepared_answer: Optional[AnswerLike] = None,
        decision_id: Optional[str] = None,
        expected_flow: Optional[ExpectedFlow] = None,
        credential: Optional[Agent] = None,
        timeout: float = DEFAULT_TIMEOUT_S,
    ) -> pb.DecisionResponse:
        """Admit (the PoP handshake) → run a coordinated decision → seal, in one call.
        See :meth:`seam_sdk.SeamClient.run_decision` for ``votes`` (per-vote ``reason``),
        ``features``, ``on_behalf_of``, ``split_unit`` and the decision-lifecycle parameters (``gate_case``, ``unit``,
        ``prepare_id``, ``prepared_answer``, ``decision_id``; dark, absent by default), ``expected_flow`` and
        ``credential``, and for the one automatic reopen on ``VERSION_DRAINED``."""
        validate_session_id(
            session_id
        )  # before the challenge: a refused id spends no nonce
        votes_pb = _vote_messages(votes)
        items = tuple(items)  # kept for a second attempt
        gate = gate_fields(
            gate_case=gate_case,
            unit=unit,
            prepare_id=prepare_id,
            prepared_answer=prepared_answer,
            decision_id=decision_id,
        )

        return await self._run_decision_once(
            agent,
            session_id,
            participants,
            votes_pb,
            features,
            on_behalf_of,
            items,
            split_unit,
            gate,
            expected_flow,
            _decision_signer(agent, expected_flow, credential),
            lambda: timeout,
        )

    async def _run_decision_once(
        self,
        agent,
        session_id,
        participants,
        votes_pb,
        features,
        on_behalf_of,
        items,
        split_unit,
        gate,
        expected_flow,
        signer,
        rpc_timeout: Callable[[], float],
    ) -> pb.DecisionResponse:
        """See :meth:`seam_sdk.SeamClient._run_decision_once`."""

        async def attempt() -> pb.DecisionResponse:
            req = pb.RunDecisionRequest(
                session_id=session_id,
                participants=list(participants),
                votes=votes_pb,
                presentation=await self._presentation(agent, rpc_timeout()),
                on_behalf_of=list(on_behalf_of),
                items=items,
                split_unit=split_unit,
            )
            if features:
                req.features.update(features)
            gate.apply(req)
            if expected_flow is not None:
                req.expected_flow.CopyFrom(expected_flow.to_pb())

            def send(md):
                return self._coord.RunDecision(req, timeout=rpc_timeout(), metadata=md)

            if signer is None:
                return await send(None)
            return await self._signed_once(
                signer,
                "/seam.api.v1.SeamCoordination/RunDecision",
                "",
                req,
                send,
                timeout=rpc_timeout(),
            )

        return await _reopen_once_on_drain(attempt)

    def run_decisions(
        self,
        frames: Union[
            Iterable[pb.DecisionStreamRequest], AsyncIterable[pb.DecisionStreamRequest]
        ],
        *,
        timeout: Optional[float] = None,
    ) -> _MappedStream:
        """Run many decisions over one ``RunDecisions`` stream. A thin pass-through: ``frames`` is
        an iterable or async iterable of ``pb.DecisionStreamRequest``, sent as given, and the returned stream
        yields one ``pb.DecisionStreamResponse`` per frame, matched by ``id`` and in completion order.

        A frame asks either for a block of admission nonces or for one decision, exactly as
        ``RunDecision`` takes it. Build each decision's presentation with :func:`build_presentation`
        from a nonce and the ``receiver_aid`` of a ``pb.NonceBlock``; each nonce is spent once.

        A refused frame is an ANSWER (``refusal``: the status code, message and details the unary verb
        would have raised) and the stream goes on. Only the stream's own failure raises, as a typed
        :class:`~seam_sdk.errors.SeamRpcError`, while you iterate; frames not answered by then have an
        unknown result. Nothing is checked, resent or reopened for you, unlike :meth:`run_decision`.

        ``timeout`` bounds the WHOLE stream and is absent by default; bound one frame with its
        ``timeout_ms``. Not a coroutine: iterate the result with ``async for``. Its
        ``cancel()`` ends the call; leaving the loop early does not. An error raised by ``frames``
        ends the call and is raised, as itself, while you iterate."""
        stream: Optional[_MappedStream] = None

        async def sent():
            try:
                if hasattr(frames, "__aiter__"):
                    async for frame in frames:
                        yield frame
                else:
                    for frame in frames:
                        yield frame
            except Exception as e:
                stream.request_error = e
                raise

        stream = self._coord.RunDecisions(sent(), timeout=timeout)
        return stream

    async def run_decision_resending(
        self,
        agent: Agent,
        session_id: str,
        participants,
        votes,
        *,
        deadline_s: float,
        resend: Optional[ResendWhenFull] = None,
        features: Optional[Mapping[str, str]] = None,
        on_behalf_of: Sequence[str] = (),
        items: Sequence[pb.DecisionItem] = (),
        split_unit: Optional[str] = None,
        gate_case: Optional[GateCase] = None,
        unit: Optional[GateUnit] = None,
        prepare_id: Optional[str] = None,
        prepared_answer: Optional[AnswerLike] = None,
        decision_id: Optional[str] = None,
        expected_flow: Optional[ExpectedFlow] = None,
        credential: Optional[Agent] = None,
    ) -> pb.DecisionResponse:
        """:meth:`run_decision`, resent with the same ``session_id`` while the runtime refuses it for
        overload, until ``deadline_s`` seconds from now (opt-in). See
        :meth:`seam_sdk.SeamClient.run_decision_resending`; ``resend.sleep`` defaults to
        :func:`asyncio.sleep` here and may be a coroutine function."""
        policy = resend if resend is not None else ResendWhenFull()
        deadline = _Deadline(deadline_s, policy.clock)
        validate_session_id(session_id)
        votes_pb = _vote_messages(votes)
        items = tuple(items)  # kept for a second attempt
        gate = gate_fields(
            gate_case=gate_case,
            unit=unit,
            prepare_id=prepare_id,
            prepared_answer=prepared_answer,
            decision_id=decision_id,
        )
        sleep = policy.sleep if policy.sleep is not None else asyncio.sleep
        signer = _decision_signer(agent, expected_flow, credential)
        attempt = 1
        while True:
            try:
                return await self._run_decision_once(
                    agent,
                    session_id,
                    participants,
                    votes_pb,
                    features,
                    on_behalf_of,
                    items,
                    split_unit,
                    gate,
                    expected_flow,
                    signer,
                    deadline.rpc_timeout,
                )
            except Exception as exc:
                delay = _wait_before_next(policy, exc, attempt, deadline)
                if delay is None:
                    raise
                if policy.on_resend is not None:
                    policy.on_resend(attempt, delay)
                waited = sleep(delay)
                if inspect.isawaitable(waited):
                    await waited
            attempt += 1

    async def open_session(
        self,
        agent: Agent,
        session_id: str,
        participants: Sequence[str],
        *,
        limits: Optional[BudgetLimits] = None,
        mode: str = "",
        on_behalf_of: Sequence[str] = (),
        requester: Optional[str] = None,
        items: Sequence[pb.DecisionItem] = (),
        split_unit: Optional[str] = None,
        gate_case: Optional[GateCase] = None,
        unit: Optional[GateUnit] = None,
        credential: Optional[Agent] = None,
        timeout: float = DEFAULT_TIMEOUT_S,
    ) -> pb.SessionStep:
        validate_session_id(
            session_id
        )  # before the challenge: a refused id spends no nonce
        requester_msg = requester_pb(requester)
        items = tuple(items)  # kept for a second attempt
        gate = gate_fields(
            gate_case=gate_case,
            unit=unit,
            prepare_id=None,
            prepared_answer=None,
            decision_id=None,
        )

        async def attempt() -> pb.SessionStep:
            req = pb.OpenSessionRequest(
                session_id=session_id,
                participants=list(participants),
                mode=mode,
                presentation=await self._presentation(agent, timeout),
                on_behalf_of=list(on_behalf_of),
                items=items,
                split_unit=split_unit,
            )
            if limits is not None:
                req.limits.CopyFrom(limits.to_pb())
            if requester_msg is not None:
                req.requester.CopyFrom(requester_msg)
            gate.apply(req)
            return await self._signed_once(
                credential,
                "/seam.api.v1.SeamCoordination/OpenSession",
                "",
                req,
                lambda md: self._coord.OpenSession(req, timeout=timeout, metadata=md),
                timeout=timeout,
            )

        # One automatic reopen on VERSION_DRAINED (D-VERSION-DRAINED), as the sync client.
        return await _reopen_once_on_drain(attempt)

    @_submit_retry_doc
    async def submit_proposal(
        self,
        session_id: str,
        proposer: str,
        proposal_id: str,
        option: str,
        *,
        usage: Optional[StepUsage] = None,
        credential: Optional[Agent] = None,
        timeout: float = DEFAULT_TIMEOUT_S,
    ) -> pb.SessionStep:
        req = pb.ProposalRequest(
            session_id=session_id,
            proposer=proposer,
            proposal_id=proposal_id,
            option=option,
        )
        if usage is not None:
            req.usage.CopyFrom(usage.to_pb())
        return await self._credentialed_call(
            credential,
            "/seam.api.v1.SeamCoordination/SubmitProposal",
            "",
            req,
            lambda md: self._coord.SubmitProposal(req, timeout=timeout, metadata=md),
            timeout=timeout,
            retry=True,  # D-SUBMIT-RETRY (#275): see _SUBMIT_RETRY_NOTE
        )

    @_submit_retry_doc
    async def submit_vote(
        self,
        session_id: str,
        voter: str,
        proposal_id: str,
        value: str,
        *,
        proof: Any = None,
        reason: str = "",
        usage: Optional[StepUsage] = None,
        credential: Optional[Agent] = None,
        timeout: float = DEFAULT_TIMEOUT_S,
    ) -> pb.SessionStep:
        """Cast a vote on a proposal. ``reason`` is the voter's stated reason, sealed into the vote
        envelope (seam-runtime #804). Empty means no reason, byte-identical to a vote without one. The
        server bounds it (4096 bytes, injection-redacted, classified) and REQUIRES it when the governing
        policy sets ``rules["x-com.zer07labs.seam"].capture_dissent``; those checks are deliberately not mirrored here.

        ``proof`` (required by runtime 0.87.0+, #1687; omitted, none is sent and the runtime refuses) is the voter's own ``seam-voter-pop-v1``
        proof: :func:`seam_sdk.sign_voter_pop` with the ``voter`` key enrolled for ``voter``, over
        ``VoterPopTarget(issuer, tenant, namespace, session_id, opened_at_millis)`` (the open's
        ``SessionStep.opened_at_millis``), the :func:`seam_sdk.vote_content_digest` of the accepted
        proposal's option, and the entry ``{"kind": "vote", "participant": voter, "proposal_id":
        proposal_id, "value": value, "reason": reason}``. A :class:`~seam_sdk.VoterPop` or a generated
        ``VoterProof``. Without a valid one the runtime refuses ``voter_proof_required`` /
        ``voter_proof_invalid`` (``PermissionDeniedError``).
        """
        req = pb.VoteRequest(
            session_id=session_id,
            voter=voter,
            proposal_id=proposal_id,
            value=value,
            reason=reason,
        )
        if proof is not None:
            req.proof.CopyFrom(_voter_proof_pb(proof, "submit_vote"))
        if usage is not None:
            req.usage.CopyFrom(usage.to_pb())
        return await self._credentialed_call(
            credential,
            "/seam.api.v1.SeamCoordination/SubmitVote",
            "",
            req,
            lambda md: self._coord.SubmitVote(req, timeout=timeout, metadata=md),
            timeout=timeout,
            retry=True,  # D-SUBMIT-RETRY (#275): see _SUBMIT_RETRY_NOTE
        )

    @_submit_retry_doc
    async def submit_evaluation(
        self,
        session_id: str,
        evaluator: str,
        proposal_id: str,
        recommendation: str,
        *,
        confidence: Optional[float] = None,
        reason: str = "",
        rationale_ref: Optional[str] = None,
        usage: Optional[StepUsage] = None,
        credential: Optional[Agent] = None,
        timeout: float = DEFAULT_TIMEOUT_S,
    ) -> pb.SessionStep:
        """Async twin of :meth:`seam_sdk.SeamClient.submit_evaluation`.

        ``recommendation`` is MACP's closed vocabulary: ``APPROVE | REVIEW | BLOCK | REJECT``.

        ``confidence`` is EXPLICIT PRESENCE on the wire: absent means *declined to claim* and is
        **not** ``0.0`` — the runtime never fabricates a value into the caller's intent. When
        present it must be in ``[0.0, 1.0]``; out-of-range is the server's ``INVALID_ARGUMENT``
        (MACP refuses it — ``macp-modes-0.5.0 src/mode/decision.rs:166-171``), deliberately not
        mirrored client-side.

        ``rationale_ref`` is a ``sha256:<hex>`` context ref, or the typed decision-certificate ref
        ``decision-cert:sha256:<64 hex>``, which the runtime accepts only when the tenant's ``cert_ref``
        flag is on. Either form is framed as opaque UTF-8. Since runtime 0.44.0 it is **sealed**:
        every accepted evaluation's ``rationale_ref`` (and whether a ``confidence`` was stated at
        all) is bound into the Commitment's explanation under ``seam-explanation-digest:v2``, which
        ``seam-commitment-digest:v5`` covers. ``verify_decision`` recomputes it locally.
        """
        req = pb.EvaluationRequest(
            session_id=session_id,
            evaluator=evaluator,
            proposal_id=proposal_id,
            recommendation=recommendation,
            reason=reason,
        )
        if confidence is not None:
            req.confidence = confidence  # presence; NEVER default it to 0.0
        if rationale_ref is not None:
            req.rationale_ref = rationale_ref
        if usage is not None:
            req.usage.CopyFrom(usage.to_pb())
        return await self._credentialed_call(
            credential,
            "/seam.api.v1.SeamCoordination/SubmitEvaluation",
            "",
            req,
            lambda md: self._coord.SubmitEvaluation(req, timeout=timeout, metadata=md),
            timeout=timeout,
            retry=True,  # D-SUBMIT-RETRY (#275): see _SUBMIT_RETRY_NOTE
        )

    @_submit_retry_doc
    async def submit_objection(
        self,
        session_id: str,
        objector: str,
        proposal_id: str,
        reason: str,
        *,
        proof: Any = None,
        severity: str = "",
        usage: Optional[StepUsage] = None,
        credential: Optional[Agent] = None,
        timeout: float = DEFAULT_TIMEOUT_S,
    ) -> pb.SessionStep:
        """Async twin of :meth:`seam_sdk.SeamClient.submit_objection`.

        ``severity`` is one of ``low | medium | high | critical``; empty defaults to ``medium``
        (the MACP default, applied server-side).

        ``proof`` (required by runtime 0.87.0+, #1687; omitted, none is sent and the runtime refuses) is the objector's own ``seam-voter-pop-v1``
        proof (:func:`seam_sdk.sign_voter_pop`) over the entry ``{"kind": "objection", "participant":
        objector, "proposal_id": proposal_id, "value": severity, "reason": reason}`` and the content
        digest of the proposal's option; see :meth:`submit_vote`.
        """
        req = pb.ObjectionRequest(
            session_id=session_id,
            objector=objector,
            proposal_id=proposal_id,
            reason=reason,
            severity=severity,
        )
        if proof is not None:
            req.proof.CopyFrom(_voter_proof_pb(proof, "submit_objection"))
        if usage is not None:
            req.usage.CopyFrom(usage.to_pb())
        return await self._credentialed_call(
            credential,
            "/seam.api.v1.SeamCoordination/SubmitObjection",
            "",
            req,
            lambda md: self._coord.SubmitObjection(req, timeout=timeout, metadata=md),
            timeout=timeout,
            retry=True,  # D-SUBMIT-RETRY (#275): see _SUBMIT_RETRY_NOTE
        )

    async def prepare_decision(
        self,
        session_id: str,
        gate_case: GateCase,
        *,
        unit: Optional[GateUnit] = None,
        decision_id: Optional[str] = None,
        ask_id: Optional[str] = None,
        waiting_case_id: Optional[str] = None,
        credential: Optional[Agent] = None,
        timeout: float = DEFAULT_TIMEOUT_S,
    ) -> pb.PrepareDecisionResponse:
        """Ask decision-api, through the runtime, before committing (``PrepareDecision``, L0.5c; dark).

        Returns the answer to act on, the ``prepare_id`` and ``decision_id`` the commit presents
        (:meth:`run_decision` / :meth:`submit_commit` ``prepare_id=`` + ``decision_id=``), and the act-by
        ``execute_by_ms``: the commit must be admitted by then, or it is refused ``GATE_ANSWER_EXPIRED`` and
        the caller prepares again.

        ``unit`` (:class:`seam_sdk.GateUnit`) names the unit; absent, the decision is its own unit.
        ``decision_id`` (a v2 id) re-asks for a decision already prepared: after ``GATE_ANSWER_EXPIRED`` or
        ``GATE_ANSWER_LOST``, keep the decision id and send a new ``ask_id`` (or none). ``ask_id`` is a
        lowercase UUIDv7 naming this ask. With none, one is minted, so the call's own re-signed resend after
        a refused ticket repeats the same ask instead of making a second one.
        ``waiting_case_id`` says that this question is about a case that already waits for a person: the
        decision id of the first question about it. The runtime checks that it is the same case, and refuses
        ``INVALID_CASE`` one whose first question it does not know. Send it only when every server of the
        runtime is newer than 0.248.0: an older one ignores the field.

        A credentialed, replay-guarded write verb, signed like :meth:`submit_commit` (``body_digest`` over
        the whole request). Without a signer it is sent unsigned, as every credentialed verb is (the
        peer-certificate route). All arguments are checked before any RPC. A runtime that does not implement
        the lifecycle refuses the verb outright with ``INVALID_ARGUMENT`` ``GATE_LIFECYCLE_NOT_BUILT`` and no
        ``field`` (:func:`seam_sdk.is_lifecycle_not_built`).
        """
        validate_session_id(session_id)
        req = prepare_request(
            session_id,
            gate_case,
            unit=unit,
            decision_id=decision_id,
            ask_id=ask_id,
            waiting_case_id=waiting_case_id,
        )
        return await self._credentialed_call(
            credential,
            "/seam.api.v1.SeamCoordination/PrepareDecision",
            "",
            req,
            lambda md: self._coord.PrepareDecision(req, timeout=timeout, metadata=md),
            timeout=timeout,
            retry=True,  # the resend re-signs the identical body: the same ask_id, the same ask
        )

    @_submit_retry_doc
    async def submit_commit(
        self,
        session_id: str,
        commitment_id: str,
        action: str,
        *,
        supersedes: Optional[str] = None,
        usage: Optional[StepUsage] = None,
        gate_case: Optional[GateCase] = None,
        unit: Optional[GateUnit] = None,
        prepare_id: Optional[str] = None,
        prepared_answer: Optional[AnswerLike] = None,
        decision_id: Optional[str] = None,
        person_decisions: Optional[Sequence[Any]] = None,
        credential: Optional[Agent] = None,
        timeout: float = DEFAULT_TIMEOUT_S,
    ) -> pb.SessionStep:
        """Submit a MACP commit, sealing ``commitment_id``'s decision.

        ``supersedes`` names the prior decision this one replaces, **by its decision id**
        — the id the runtime returned for it: v1 ``dec:{tenant}:{session}`` (build it with
        :func:`seam_sdk.decision_id_for_session`) or, from SB-F3, v2
        ``dec:{tenant}:{flow_id}:{l|s<version>}:{uuidv7}`` (runtime-minted; pass it through
        unchanged). The runtime resolves it within this session's tenant, hashes the prior's sealed commitment, and
        seals ``{session}/sha256:<hex>`` into the record — so the served ``Commitment.supersedes`` is
        that stored form, not what was sent. A prior that is missing, in another tenant, not
        ``Resolved``, or carries no MACP commitment is refused with one uniform ``INVALID_ENVELOPE``
        (seam-runtime ``docs/specs/seam-commitment-digest.v3.md`` §supersedes). Omit it rather than
        passing ``""``: absence and an empty value are different digests under v3.

        **Decision lifecycle (L0.5c, dark).** ``gate_case``, ``unit``, ``prepare_id``, ``prepared_answer`` and
        ``decision_id`` set the matching ``CommitRequest`` fields, under the same rules as
        :meth:`run_decision`: absent by default, so the bytes are unchanged, and checked before any RPC.
        ``decision_id`` travels with ``prepare_id`` and never without it.

        **A person's decision (person-decision.v1).** ``person_decisions`` (at most one), with
        ``prepare_id`` only; see :meth:`seam_sdk.SeamClient.submit_commit`. Refused before any RPC
        (``person_decision_without_prepare``, ``person_decisions_too_many``).
        """
        persons = _person_decisions_pb(person_decisions, prepare_id)
        gate = gate_fields(
            gate_case=gate_case,
            unit=unit,
            prepare_id=prepare_id,
            prepared_answer=prepared_answer,
            decision_id=decision_id,
        )
        req = pb.CommitRequest(
            session_id=session_id,
            commitment_id=commitment_id,
            action=action,
        )
        if supersedes is not None:
            req.supersedes = supersedes
        if usage is not None:
            req.usage.CopyFrom(usage.to_pb())
        gate.apply(req)
        req.person_decisions.extend(persons)
        return await self._credentialed_call(
            credential,
            "/seam.api.v1.SeamCoordination/SubmitCommit",
            "",
            req,
            lambda md: self._coord.SubmitCommit(req, timeout=timeout, metadata=md),
            timeout=timeout,
            retry=True,  # D-SUBMIT-RETRY (#275): see _SUBMIT_RETRY_NOTE
        )

    # ── Quorum-mode-only steps (`macp.mode.quorum.v1`) ─────────────────────────────────────────
    # The async mirror of the sync client's pair. These two move in lockstep with `client.py` —
    # `test_sync_async_parity` asserts the two method inventories are equal as sets, because a
    # verb landing on one client and not the other is this package's standing drift hazard.

    @_submit_retry_doc
    async def submit_approval_request(
        self,
        session_id: str,
        requester: str,
        request_id: str,
        action: str,
        required_approvals: int,
        *,
        usage: Optional[StepUsage] = None,
        credential: Optional[Agent] = None,
        timeout: float = DEFAULT_TIMEOUT_S,
    ) -> pb.SessionStep:
        """Open an N-of-M approval round. Only the session initiator may submit one (enforced by
        the mode engine, not the contract).

        ``required_approvals`` is the N: how many APPROVE ballots close the round.
        """
        req = pb.ApprovalRequestRequest(
            session_id=session_id,
            requester=requester,
            request_id=request_id,
            action=action,
            required_approvals=_u32(required_approvals, "required_approvals"),
        )
        if usage is not None:
            req.usage.CopyFrom(usage.to_pb())
        return await self._credentialed_call(
            credential,
            "/seam.api.v1.SeamCoordination/SubmitApprovalRequest",
            "",
            req,
            lambda md: self._coord.SubmitApprovalRequest(
                req, timeout=timeout, metadata=md
            ),
            timeout=timeout,
            retry=True,  # D-SUBMIT-RETRY (#275): see _SUBMIT_RETRY_NOTE
        )

    @_submit_retry_doc
    async def submit_ballot(
        self,
        session_id: str,
        voter: str,
        request_id: str,
        choice: "pb.BallotChoice.ValueType",
        *,
        proof: Any = None,
        reason: str = "",
        usage: Optional[StepUsage] = None,
        credential: Optional[Agent] = None,
        timeout: float = DEFAULT_TIMEOUT_S,
    ) -> pb.SessionStep:
        """Cast one ballot against an open approval request.

        ``choice`` is a :class:`BallotChoice` — ``BALLOT_CHOICE_APPROVE`` / ``_REJECT`` /
        ``_ABSTAIN``. One RPC covers all three: the three upstream MACP payloads are structurally
        identical, and the tag is what selects the wire envelope. ``BALLOT_CHOICE_UNSPECIFIED`` is
        not a vote — passing it is the server's INVALID_ARGUMENT to raise.

        ``proof`` (required by runtime 0.87.0+, #1687; omitted, none is sent and the runtime refuses) is the voter's own ``seam-voter-pop-v1``
        proof (:func:`seam_sdk.sign_voter_pop`) over the entry ``{"kind": "ballot", "participant":
        voter, "proposal_id": request_id, "value": <the choice's word: "APPROVE", "REJECT" or "ABSTAIN">,
        "reason": reason}`` and the content digest
        of the approval request's ``action`` (mode ``macp.mode.quorum.v1``, proposal id ``request_id``);
        see :meth:`submit_vote`.
        """
        req = pb.BallotRequest(
            session_id=session_id,
            voter=voter,
            request_id=request_id,
            choice=choice,
            reason=reason,
        )
        if proof is not None:
            req.proof.CopyFrom(_voter_proof_pb(proof, "submit_ballot"))
        if usage is not None:
            req.usage.CopyFrom(usage.to_pb())
        return await self._credentialed_call(
            credential,
            "/seam.api.v1.SeamCoordination/SubmitBallot",
            "",
            req,
            lambda md: self._coord.SubmitBallot(req, timeout=timeout, metadata=md),
            timeout=timeout,
            retry=True,  # D-SUBMIT-RETRY (#275): see _SUBMIT_RETRY_NOTE
        )

    async def cancel_session(
        self,
        session_id: str,
        *,
        credential: Optional[Agent] = None,
        timeout: float = DEFAULT_TIMEOUT_S,
    ) -> pb.TerminalResponse:
        req = pb.SessionRef(session_id=session_id)
        return await self._signed_once(
            credential,
            "/seam.api.v1.SeamCoordination/CancelSession",
            "",
            req,
            lambda md: self._coord.CancelSession(req, timeout=timeout, metadata=md),
            timeout=timeout,
        )

    async def expire_session(
        self,
        session_id: str,
        *,
        credential: Optional[Agent] = None,
        timeout: float = DEFAULT_TIMEOUT_S,
    ) -> pb.TerminalResponse:
        req = pb.SessionRef(session_id=session_id)
        return await self._signed_once(
            credential,
            "/seam.api.v1.SeamCoordination/ExpireSession",
            "",
            req,
            lambda md: self._coord.ExpireSession(req, timeout=timeout, metadata=md),
            timeout=timeout,
        )

    async def session_status(
        self,
        session_id: str,
        *,
        credential: Optional[Agent] = None,
        timeout: float = DEFAULT_TIMEOUT_S,
    ) -> pb.SessionStatusResponse:
        return await self._credentialed_call(
            credential,
            "/seam.api.v1.SeamCoordination/SessionStatus",
            session_id,
            None,
            lambda md: self._coord.SessionStatus(
                pb.SessionRef(session_id=session_id), timeout=timeout, metadata=md
            ),
            timeout=timeout,
        )

    async def get_decision(
        self,
        decision_id: str,
        *,
        credential: Optional[Agent] = None,
        clearance: Optional[str] = None,
        timeout: float = DEFAULT_TIMEOUT_S,
    ) -> pb.DecisionRecordView:
        """Async twin of :meth:`seam_sdk.SeamClient.get_decision`. Returns the raw view; read it with
        :func:`~seam_sdk.policy_enforcement_of`, :func:`~seam_sdk.seal_attestation_of` and
        :func:`~seam_sdk.allocation_of`."""
        _check_clearance("get_decision", clearance)
        return await self._credentialed_call(
            credential,
            "/seam.api.v1.SeamCoordination/GetDecision",
            decision_id,
            None,
            lambda md: self._coord.GetDecision(
                pb.DecisionRef(decision_id=decision_id),
                timeout=timeout,
                metadata=_with_clearance(md, clearance),
            ),
            timeout=timeout,
        )

    async def replay_decision(
        self,
        decision_id: str,
        *,
        credential: Optional[Agent] = None,
        clearance: Optional[str] = None,
        timeout: float = DEFAULT_TIMEOUT_S,
    ) -> pb.ReplayView:
        _check_clearance("replay_decision", clearance)
        return await self._credentialed_call(
            credential,
            "/seam.api.v1.SeamCoordination/ReplayDecision",
            decision_id,
            None,
            lambda md: self._coord.ReplayDecision(
                pb.DecisionRef(decision_id=decision_id),
                timeout=timeout,
                metadata=_with_clearance(md, clearance),
            ),
            timeout=timeout,
        )

    async def report_outcome(
        self,
        decision_id: str,
        correct: Optional[bool],
        verified_by: Optional[str] = None,
        *,
        idempotency_key: str,
        reward: Optional[float] = None,
        metrics: Optional[Mapping[str, float]] = None,
        observed_at: Optional[ObservedAt] = None,
        label: Optional[str] = None,
        label_class: Optional[LabelClassArg] = None,
        source_event_id: Optional[str] = None,
        decision_context: Optional[str] = None,
        credential: Optional[Agent] = None,
        timeout: float = DEFAULT_TIMEOUT_S,
    ) -> bool:
        """The async twin of :meth:`seam_sdk.SeamClient.report_outcome`; read its docstring for the
        ``idempotency_key`` stability rule, which is the part that matters, for ``correct=None``, for the gating of
        ``reward`` / ``metrics`` / ``observed_at`` (send them only while
        :meth:`server_wire_features` advertises them), and for the label fields ``label`` /
        ``label_class`` / ``source_event_id`` / ``decision_context`` (refused
        ``GATE_LIFECYCLE_NOT_BUILT`` by a runtime that does not take them; same checks here). A decision that
        is not known yet is waited for, and a lost reply is noted, as there."""
        req = pb.ReportOutcomeRequest(
            decision_id=decision_id,
            correct=correct,
            idempotency_key=_check_idempotency_key(idempotency_key),
        )
        _set_outcome_fields(req, reward, metrics, observed_at)
        _set_label_fields(req, label, label_class, source_event_id, decision_context)
        _set_result(req, correct)
        if verified_by is not None:
            req.verified_by = verified_by
        # Refresh-once over the SAME ``req`` (#275) — see the sync twin.
        retry = OutcomeRetry()

        async def send(md):
            while True:
                try:
                    return await self._coord.ReportOutcome(
                        req, timeout=timeout, metadata=md
                    )
                except SeamRpcError as e:
                    delay = retry.wait_after(e)
                    if delay is None:
                        raise
                await asyncio.sleep(delay)

        return (
            await self._credentialed_call(
                credential,
                "/seam.api.v1.SeamCoordination/ReportOutcome",
                "",
                req,
                send,
                timeout=timeout,
            )
        ).recorded

    # ── Context binding ─────────────────────────────────────────────────────────────────────────

    async def register_context(
        self,
        content: bytes,
        fidelity: str,
        derived_from: Optional[Sequence[str]] = None,
        *,
        credential: Optional[Agent] = None,
        timeout: float = DEFAULT_TIMEOUT_S,
    ) -> str:
        """The async twin of :meth:`seam_sdk.SeamClient.register_context`. **A credential is required
        from runtime 0.72.0** (``credential=`` or the bound agent, or cert-bound mTLS); the call is
        replay-guarded, so the one ``UNAUTHENTICATED`` resend re-signs under a fresh ticket."""
        req = pb.RegisterContextRequest(
            content=content,
            fidelity=fidelity,
            derived_from=list(derived_from or []),
        )
        return (
            await self._credentialed_call(
                credential,
                "/seam.api.v1.SeamContext/RegisterContext",
                "",
                req,
                lambda md: self._context.RegisterContext(
                    req, timeout=timeout, metadata=md
                ),
                timeout=timeout,
            )
        ).content_ref

    async def resolve_context(
        self,
        refs: Sequence[str],
        *,
        credential: Optional[Agent] = None,
        timeout: float = DEFAULT_TIMEOUT_S,
    ) -> Sequence[pb.ContextBinding]:
        """Resolve context refs to their bindings.

        **A credential is required from runtime 0.72.0** (B1 Phase 2): ``credential`` (default: the
        bound agent) is sent as a bodied #508 request credential (empty resource id, whole-message
        digest). ``ResolveContext`` writes nothing, so it is NOT replay-guarded; an
        ``UNAUTHENTICATED`` refreshes once and resends once (#275), like every credentialed read. See
        :meth:`seam_sdk.SeamClient.resolve_context`.

        Returns the generated `ContextBinding` unchanged. Nothing is projected or renamed here, so
        every field the contract carries arrives — including the five ACDP receipt slots
        (`content_hash`, `receipt_hash`, `key_status`, `resolved_status`, `receipt_key_status`),
        `retraction`, and the P3 key-revocation pair (`revocation`, `revocation_trust_class`), all of
        which this SDK passes through without interpreting. `key_status` and `receipt_key_status`
        (closed, PascalCase) and `resolved_status` (open, lowercase) are byte-identical to what
        enters the `context_digest` preimage — do not case-fold, normalise or map them.
        `receipt_key_status` is present exactly when `receipt_hash` is: `Historical` means the receipt
        was verified under a rotated-out registry key — valid history, NOT a current registry
        attestation, and must not be presented as one. :func:`seam_sdk.context_digest_v4` recomputes
        the sealed digest from these bindings and refuses an unpaired or out-of-vocabulary slot.
        """
        req = pb.ResolveContextRequest(refs=list(refs))
        return list(
            (
                await self._credentialed_call(
                    credential,
                    "/seam.api.v1.SeamContext/ResolveContext",
                    "",
                    req,
                    lambda md: self._context.ResolveContext(
                        req, timeout=timeout, metadata=md
                    ),
                    timeout=timeout,
                )
            ).bindings
        )

    # ── Trust / verification ────────────────────────────────────────────────────────────────────

    async def issuer_aid(self, *, timeout: float = DEFAULT_TIMEOUT_S) -> str:
        return (await self._trust.IssuerAid(pb.Empty(), timeout=timeout)).issuer_aid

    async def server_info(self, *, timeout: float = DEFAULT_TIMEOUT_S) -> str:
        """The runtime's version (seam.api.v1 ``SeamTrust/ServerInfo``, runtime 0.63.0+).

        A semver string such as ``"0.63.0"`` — the seamd crate version, which the runtime always sets —
        returned verbatim, not parsed or normalised. Like :meth:`issuer_aid` it needs no credential or ticket (only TLS/mTLS gates
        it), and the SDK never retries it. A runtime older than 0.63.0 raises
        :class:`~seam_sdk.errors.UnimplementedError`: fall back to an explicitly configured version
        or to control-plane discovery. The value is server-asserted and unsigned — an input for
        picking a compatible SDK or adapter, never a trust signal.
        """
        return (
            await self._trust.ServerInfo(pb.Empty(), timeout=timeout)
        ).runtime_version

    async def server_wire_features(
        self, *, timeout: float = DEFAULT_TIMEOUT_S
    ) -> tuple[str, ...]:
        """The async twin of :meth:`seam_sdk.SeamClient.server_wire_features`: the wire features this
        replica accepts (``ServerInfoResponse.wire_features``), sorted; re-check per connection."""
        return tuple(
            (await self._trust.ServerInfo(pb.Empty(), timeout=timeout)).wire_features
        )

    async def who_am_i(
        self,
        *,
        credential: Optional[Agent] = None,
        timeout: float = DEFAULT_TIMEOUT_S,
    ) -> pb.WhoAmIResponse:
        """The identity the runtime resolves for the caller's credential (seam.api.v1
        ``SeamTrust/WhoAmI``, runtime 0.71.0+): a ``WhoAmIResponse`` with ``tenant``, ``namespace``,
        ``kind`` (the enrolment kind — one of :data:`~seam_sdk.admin.ENROLMENT_KINDS`) and
        ``subject_enforcement``, returned as the runtime sent it.

        Unlike :meth:`server_info` it is subject-bearing: the call carries ``credential`` (default:
        the bound agent) as a ``seam-request-call-v1`` credential that binds the verb only (no
        resource id, no body digest), and refreshes a rejected ticket once, like every credentialed
        read (#275). It writes nothing and is permitted for every enrolment kind. With subject
        enforcement on, an unenrolled or revoked AID (or no credential at all) raises
        :class:`~seam_sdk.errors.UnauthenticatedError` — which is how a caller tells "my credential is
        wrong" from "this resource is out of my scope". With it off, an unproven caller gets the
        empty triple and ``subject_enforcement=False``. A runtime older than 0.71.0 raises
        :class:`~seam_sdk.errors.UnimplementedError`.
        """
        return await self._credentialed_call(
            credential,
            "/seam.api.v1.SeamTrust/WhoAmI",
            "",
            None,
            lambda md: self._trust.WhoAmI(pb.Empty(), timeout=timeout, metadata=md),
            timeout=timeout,
        )

    async def verify_commitment(
        self,
        commitment: pb.Commitment,
        signed_artifact: bytes,
        *,
        timeout: float = DEFAULT_TIMEOUT_S,
    ) -> bool:
        """Async twin of :meth:`seam_sdk.SeamClient.verify_commitment`: the runtime's answer, relayed."""
        return (
            await self._trust.VerifyCommitment(
                pb.VerifyCommitmentRequest(
                    commitment=commitment, signed_artifact=signed_artifact
                ),
                timeout=timeout,
            )
        ).valid

    async def verify_party_anchor(
        self,
        party_id: str,
        anchor: pb.Anchor,
        *,
        tenant: str = "",
        timeout: float = DEFAULT_TIMEOUT_S,
    ) -> bool:
        """Verify a counterparty's published audit-chain anchor (network mode). ``tenant`` scopes the
        lookup to the partition the party was registered under — leave empty for the untenanted
        partition, matching the pre-#903 behavior. Unlike :meth:`verify_party_attestation`, whose
        tenant lives *inside* the attestation message itself, ``Anchor`` is deliberately
        tenant-agnostic, so this tenant is a sibling of ``party_id``/``anchor`` on the request, not a
        field of the anchor."""
        return (
            await self._trust.VerifyPartyAnchor(
                pb.VerifyAnchorRequest(party_id=party_id, anchor=anchor, tenant=tenant),
                timeout=timeout,
            )
        ).valid

    async def verify_party_attestation(
        self,
        party_id: str,
        attestation: ev.ChainHeadAttestation,
        *,
        timeout: float = DEFAULT_TIMEOUT_S,
    ) -> bool:
        """Verify a counterparty's signed chain-head attestation against the registry-pinned key (A14
        network mode). Returns ``True`` iff the attestation's Ed25519 signature checks out against the
        pubkey registered for ``party_id``; ``False`` for an unknown party or any tamper (a boolean
        verdict, never an exception) — mirroring :meth:`verify_party_anchor`, except that this
        attestation's own ``tenant`` field scopes the lookup, whereas ``verify_party_anchor`` takes
        ``tenant`` as a request-level argument since ``Anchor`` carries no tenant of its own. Since
        seam-runtime #835 step 4 that ``tenant`` is SIGNED: a non-empty one verifies under the v2 framing
        only, so a v1 attestation relabelled to a tenant comes back ``False``."""
        return (
            await self._trust.VerifyPartyAttestation(
                pb.VerifyAttestationRequest(party_id=party_id, attestation=attestation),
                timeout=timeout,
            )
        ).valid

    async def get_commitment_proof(
        self,
        decision_id: str,
        *,
        credential: Optional[Agent] = None,
        clearance: Optional[str] = None,
        timeout: float = DEFAULT_TIMEOUT_S,
    ) -> pb.CommitmentProof:
        _check_clearance("get_commitment_proof", clearance)
        return await self._credentialed_call(
            credential,
            "/seam.api.v1.SeamCoordination/GetCommitmentProof",
            decision_id,
            None,
            lambda md: self._coord.GetCommitmentProof(
                pb.DecisionRef(decision_id=decision_id),
                timeout=timeout,
                metadata=_with_clearance(md, clearance),
            ),
            timeout=timeout,
        )

    async def verify_decision(
        self,
        decision_id: str,
        expected_issuer: str,
        *,
        credential: Optional[Agent] = None,
        clearance: Optional[str] = None,
        timeout: float = DEFAULT_TIMEOUT_S,
        sealed_at_ms: Optional[int] = None,
    ) -> bool:
        """Async twin of :meth:`seam_sdk.SeamClient.verify_decision` — zero-server-trust local TCT
        verification against the caller-pinned issuer; raises :class:`IssuerMismatchError` on an
        attempted key substitution. ``True`` only when nothing is missing, as there. ``sealed_at_ms`` is
        the evidence-grade binding, as there."""
        proof = await self.get_commitment_proof(
            decision_id, credential=credential, clearance=clearance, timeout=timeout
        )
        if proof.issuer_aid != expected_issuer:
            raise IssuerMismatchError(proof.issuer_aid, expected_issuer)
        c = proof.commitment
        # #1687: the decision id names the session every sealed voter record must come from.
        decision = _decision_of(decision_id)
        if decision is None:
            return False
        return verify_tct(
            expected_issuer,
            c.signed_artifact.decode(),
            commitment_view(c),
            decision=decision,
            sealed_at_ms=sealed_at_ms,
            # P4: the evidence grade binds the jti to the record this proof was asked for.
            decision_id=decision_id if sealed_at_ms is not None else None,
            # A v7 record's reader rules are about one decision, whatever the grade.
            _asked_decision_id=decision_id,
        )
