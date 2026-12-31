"""Ergonomic Seam client over the generated gRPC stubs + the stock crypto shim.

`SeamClient.run_decision` owns the full binding path (admit via the pinned-key PoP, then decide+seal in
one call); `verify_decision` fetches a sealed decision's proof and verifies its rooted TCT locally — zero
server trust beyond the fetch.
"""

from __future__ import annotations

import json
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterable, Mapping, Optional, Sequence, TypeVar

import grpc
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ._clearance import _check_clearance, _with_clearance
from ._transport import channel_credentials
from ._authorize import (
    AuthorizeResult,
    TicketCache,
    _resolve_canonical,
    build_authorize_request,
    credential_metadata,
    result_of,
)
from .crypto import (
    CallSigDecision,
    EnrollProof,
    VoterPop,
    aid_from_pubkey,
    build_presentation,
    enroll_pop,
    new_enroll_pop_nonce,
    verify_tct,
)
from .errors import (  # noqa: F401  (SeamError re-exported)
    FailedPreconditionError,
    IssuerMismatchError,
    SeamError,
    SeamRpcError,
    UnauthenticatedError,
    UnavailableError,
    _MappedStream,
    _MappedStub,
    _authorize_record_error,
    is_config_stale,
    is_retryable,
    is_version_drained,
)
from ._outcome import (
    LabelClassArg,
    ObservedAt,
    OutcomeRetry,
    check_label_fields,
    check_outcome_fields,
)
from ._requester import requester_pb
from ._flow import ExpectedFlow, _decision_signer
from .ids import InvalidDecisionIdError, parse_decision_id, validate_session_id
from ._lifecycle import AnswerLike, GateCase, GateUnit, gate_fields, prepare_request
from ._lifecycle import person_decisions_pb as _person_decisions_pb
from .resend import ResendWhenFull, _Deadline, _wait_before_next
from .selection import selection_block_of
from .tenant import TenantInterceptor

# The generated transport stubs are ROOTED subpackages (`scripts/root_gen.py` rewrites the
# raw buf output), so they import like any other module — no sys.path injection, no global
# `seam` namespace collision with installed packages. BEHAVIOR CHANGE for anyone who
# imported `seam.api.v1` directly off the old path hack: import `seam_sdk._gen.seam.api.v1`
# (the public `seam_sdk` API is unchanged).
from seam_sdk._gen.seam.api.v1 import seam_pb2 as pb
from seam_sdk._gen.seam.api.v1 import seam_pb2_grpc as rpc
from seam_sdk._gen.seam.event.v1 import seam_event_pb2 as ev  # noqa: F401  (re-exported)

_T = TypeVar("_T")

# The credentialed writes the runtime's seen-proof cache burns at admission (seam-runtime
# ``authorize.rs`` ``replay_guarded``: every credentialed write but ``ReportOutcome``, and from runtime
# 0.72.0 ``SeamContext/RegisterContext`` too — ``ResolveContext`` writes nothing, so it is exempt like a
# read and a resend may carry the same signature). It burns
# BEFORE the session lease is taken and before the tenant-move check (seamd ``session.rs``
# ``refuse_moving``), and before a commit-time refusal's audit write (Authorize D3), so a
# ``SESSION_UNAVAILABLE``, ``TENANT_MOVING`` or ``REFUSAL_UNRECORDED`` refusal — exactly the
# :func:`~seam_sdk.errors.is_retryable` set — has already spent the signature, and so has a
# ``CONFIG_STALE`` refusal (seam-runtime#2761: the seal admission hook checks freshness after the
# burn), which the opt-in load-shed classifier re-sends: re-signing the same
# body under the same ticket yields the same bytes, refused ``request_replayed``. :meth:`SeamClient._forget_burned_ticket` drops that ticket so a retry
# re-admits and signs fresh bytes.
_REPLAY_GUARDED = frozenset(
    "/seam.api.v1.SeamCoordination/" + verb
    for verb in (
        "OpenSession",
        "SubmitProposal",
        "SubmitEvaluation",
        "SubmitObjection",
        "SubmitVote",
        "SubmitCommit",
        "SubmitApprovalRequest",
        "PrepareDecision",
        "SubmitBallot",
        "CancelSession",
        "ExpireSession",
    )
) | {
    # A FULL path, not a verb name: RegisterContext lives in the SeamContext service, not
    # SeamCoordination, so it cannot ride the prefix above.
    "/seam.api.v1.SeamContext/RegisterContext",
}


# ``SeamError`` and ``IssuerMismatchError`` are defined in :mod:`seam_sdk.errors` and imported above; they
# stay importable from here (``from seam_sdk.client import SeamError``) for backward compatibility.


def _voter_proof_pb(proof, where: str) -> "pb.VoterProof":
    """A ``VoterProof`` from a :class:`~seam_sdk.crypto.VoterPop` (what :func:`sign_voter_pop` returns)
    or a generated ``VoterProof``. Anything else is a caller bug, refused before the wire."""
    if isinstance(proof, VoterPop):
        if len(proof.signature) != 64:
            raise ValueError(f"{where}: voter proof signature must be 64 bytes")
        return proof.to_pb(pb)
    if isinstance(proof, pb.VoterProof):
        return proof
    raise TypeError(
        f"{where}: proof must be a seam_sdk.VoterPop (sign_voter_pop) or a VoterProof, "
        f"got {type(proof).__name__}"
    )


def _vote_messages(votes) -> list:
    """`run_decision`'s ballot: per vote a generated ``Vote``, or ``(agent, value, reason, proof)``,
    ``(agent, value, reason)`` or ``(agent, value)``, mixed.

    Shape only. An entry of any other length is a caller bug in THIS process, refused before the
    wire with the vote's index; the reason's content is the runtime's to judge, never checked here.
    Since runtime 0.87.0 (#1687) every vote needs its voter's ``seam-voter-pop-v1`` proof: a 2- or
    3-element vote sends none and the runtime refuses the decision ``voter_proof_required``.
    """
    out = []
    for i, vote in enumerate(votes):
        if isinstance(vote, pb.Vote):
            out.append(vote)
            continue
        # Any non-string sequence, as the old `for a, v in votes` unpacking accepted; a str/bytes of
        # length 2-4 would otherwise unpack into characters and send a nonsense vote.
        if (
            isinstance(vote, (str, bytes))
            or not isinstance(vote, Sequence)
            or len(vote) not in (2, 3, 4)
        ):
            raise TypeError(
                f"votes[{i}] must be a Vote, or an (agent, value[, reason[, proof]]) tuple"
            )
        agent, value, *rest = vote
        msg = pb.Vote(agent=agent, value=value, reason=rest[0] if rest else "")
        if len(rest) == 2:
            msg.proof.CopyFrom(_voter_proof_pb(rest[1], f"votes[{i}]"))
        out.append(msg)
    return out


def _decision_of(decision_id: str) -> Optional[tuple[str, str]]:
    """``(tenant, session_id)`` of a decision id, or ``None`` when it is not one.

    A Stage B v2 id ``dec:{tenant}:{flow_id}:{l|s<version>}:{uuidv7}`` (five parts, strictly parsed by
    :func:`seam_sdk.ids.parse_decision_id`) names its session in the last part. Otherwise it is read
    as v1 ``dec:{tenant}:{session_id}``: the tenant holds no ``:``, the session id is everything after
    it (unvalidated, as before — the binding check downstream is what refuses a wrong one)."""
    if decision_id.count(":") == 4:
        try:
            v2 = parse_decision_id(decision_id)
        except InvalidDecisionIdError:
            return None
        return v2.tenant, v2.session_id
    prefix, _, rest = decision_id.partition(":")
    tenant, sep, session = rest.partition(":")
    if prefix != "dec" or not sep or not tenant or not session:
        return None
    return tenant, session


def _now_ms() -> int:
    import time

    return int(time.time() * 1000)


def _reopen_once_on_drain(attempt: Callable[[], _T]) -> _T:
    """Run ``attempt()``; on ``VERSION_DRAINED`` run it exactly once more (D-VERSION-DRAINED).

    Only the two verbs that ADMIT a pin use it — :meth:`SeamClient.run_decision` and
    :meth:`SeamClient.open_session`. Neither request names a version: the runtime resolves the Active
    pin from its installed tenant snapshot at admission (seam-kernel ``admit_composition``), so a
    reopen is the same call re-admitted against the current snapshot. ``attempt`` must therefore build
    its request afresh — a new challenge and presentation — never resend the refused bytes. Same
    ``session_id``: the refusal registered and sealed nothing, and on ``RunDecision`` the id is the
    idempotency key (a resubmit of a sealed decision returns the stored record, seam-runtime #882).
    No wait: the refusal carries no ``RetryInfo``. A second refusal, and every other error,
    propagates typed — this is not a loop. Inert on a runtime that never sends ``VERSION_DRAINED``:
    every other outcome of the first attempt is returned or raised exactly as before."""
    try:
        return attempt()
    except FailedPreconditionError as e:
        if not is_version_drained(e):
            raise
    return attempt()


# ``timeout`` is PER-RPC, not an overall budget for the call. Decided, not accidental — and it has a
# consequence callers must size around, so it is stated here rather than discovered.
#
# Every public method takes ``timeout`` (seconds) and propagates it as the gRPC deadline on each
# wire call it makes. Most methods make exactly one, so per-RPC and overall coincide. These do not:
#
#   * ``authorize`` may make up to SIX: an admit (challenge + Admit = 2) when the ticket is cold or
#     stale, the Authorize itself (1), and — on ``UNAUTHENTICATED`` — a refresh (another 2) plus one
#     retried Authorize (1). So the worst case is 6x the value passed, not the 1x it reads as.
#   * The credentialed reads — ``session_status``, ``get_decision``, ``replay_decision``,
#     ``get_commitment_proof`` (so ``verify_decision``), ``get_escalation``, ``get_authorize_record`` — and ``report_outcome``
#     have the same SIX-call bound when they carry a credential (``credential=`` or a bound agent):
#     they refresh a rejected ticket once and resend once, exactly as ``authorize`` does (#275).
#     So do the seven ``submit_*`` steps (D-SUBMIT-RETRY): the resend re-signs the same request.
#   * ``run_decision`` and ``open_session`` each begin with the challenge→Admit handshake, and on a
#     ``VERSION_DRAINED`` refusal reopen ONCE (D-VERSION-DRAINED): a fresh challenge and the call
#     again, so their worst case doubles.
#
# So a caller that needs a hard overall bound must impose its own outer clock; the adapters'
# ``Gate`` does exactly that with ``asyncio.wait_for`` around every call, and its ``timeout_s``
# is the number that actually bounds a gated tool call.
#
# Overall-budget semantics were considered and rejected for now: it would mean threading a
# deadline through the ticket lifecycle and deciding what a partially-spent budget means for the
# refresh, which is a contract change for every existing caller in exchange for a bound the one
# consumer that needs it already imposes. Recorded in ASSUMPTIONS.md.
#
# ``report_outcome`` also sends a report again, for about 5 s, while its decision is not known yet,
# on top of the bounds here.
# Otherwise the SDK never retries beyond that single ticket refresh, and only ``authorize``, the credentialed
# reads, ``report_outcome`` and the seven ``submit_*`` steps take it (the same SIX-call bound) —
# ``open_session``, ``cancel_session`` and ``expire_session`` make exactly one call (#275,
# D-WRITES-EXCLUDED). Adapters own every other retry (opt-in: ``with_session_retry``). A deadline breach surfaces as
# ``DeadlineExceededError``, distinct from a DENY verdict, and is never retried.
DEFAULT_TIMEOUT_S = 2.0


# The one shared paragraph every ``submit_*`` docstring carries (sync and aio), appended by
# :func:`_submit_retry_doc` so the seven copies cannot drift. D-SUBMIT-RETRY, #275; the runtime
# behaviour it describes is in plans/archive/post-onboarding-sdk-asks.md (Context, facts 6-8).
_SUBMIT_RETRY_NOTE = """
        **Refresh-once (#275).** With a credential (``credential=`` or a bound agent), a rejected
        ticket is refreshed once and this SAME request is re-signed under the new ticket and resent
        once; a second ``UNAUTHENTICATED`` raises :class:`UnauthenticatedError`. Resending an
        identical body is safe: the runtime refuses a reused signature as ``UNAUTHENTICATED`` and
        dedupes a byte-identical step, with no second effect and no second budget debit. So an
        application resend after a lost response, refreshed here, also lands at most once.

        * ``usage`` is NOT part of a step's identity: a resend differing only in ``usage`` is
          deduped and its ``usage`` silently dropped (not debited). A changed ``reason``, proposal
          id or value is a new message.
        * ``SessionStep`` cannot say "deduped". A duplicate of a NON-resolving step returns
          ``decision_id``, ``collective_outcome`` and ``policy_enforcement`` all unset. A resend
          after a step that SEALED the session returns the sealed ``decision_id`` but NO
          ``collective_outcome`` (``policy_enforcement`` only if the session is attestable) — so
          after a retried write, the record's copy is ``seal_attestation_of(get_decision(...))`` (``NOT_RECORDED`` on 0.61.x).
        * A resend after the session was swept, or while an Expire/Cancel seal is pending,
          raises :class:`FailedPreconditionError` (``session_not_open``) instead of returning the
          sealed id.
        * A resend whose ``reason`` trips the runtime's boundary guard adds one more
          ``boundary.data_flagged`` audit row; the step itself is still applied once.
        """


def _submit_retry_doc(fn: _T) -> _T:
    """Append :data:`_SUBMIT_RETRY_NOTE` to a ``submit_*`` docstring (sync and aio)."""
    doc = fn.__doc__ or ""  # type: ignore[attr-defined]
    fn.__doc__ = doc.rstrip() + "\n" + _SUBMIT_RETRY_NOTE  # type: ignore[attr-defined]
    return fn


class Agent:
    """An agent identity — a 32-byte seed that derives the pinned AID and signs the admission PoP."""

    def __init__(self, seed: bytes):
        if len(seed) != 32:
            raise ValueError("agent seed must be 32 bytes")
        self.seed = seed
        self._aid: Optional[str] = None

    @classmethod
    def generate(cls) -> "Agent":
        """A new agent identity from 32 CSPRNG bytes (``secrets.token_bytes``). To persist it, use
        :func:`seam_sdk.identity.create_identity_file`, which generates and writes in one step."""
        return cls(secrets.token_bytes(32))

    @property
    def aid(self) -> str:
        # Derived once — the AID keys the per-agent ticket cache on the authorize hot path.
        if self._aid is None:
            pub = (
                Ed25519PrivateKey.from_private_bytes(self.seed)
                .public_key()
                .public_bytes_raw()
            )
            self._aid = aid_from_pubkey(pub)
        return self._aid

    def enrolment_proof(
        self,
        tenant: str,
        namespace: str,
        *,
        participant_id: str = "",
        issued_at_ms: Optional[int] = None,
        nonce: Optional[str] = None,
    ) -> EnrollProof:
        """This agent's consent to being enrolled under ``tenant``/``namespace`` (seam-runtime #1157):
        the ``pop`` an operator passes to ``SeamAdminClient.enroll_tenant(..., pop=...)``. Required for
        enrolment by a tenant-scoped operator token.

        ``issued_at_ms`` defaults to now and ``nonce`` to 16 fresh random bytes as 22 base64url
        characters; both are overridable for tests. The runtime accepts the proof for 5 minutes (and
        up to 60 s ahead of its clock), so mint it just before the enrolment call.

        ``participant_id`` is signed (``seam-enroll-pop-v2``, runtime 0.87.0): ``""`` for every kind but
        ``voter``, and for a ``voter`` the participant it is being bound to, the same value the operator
        passes as ``enroll_tenant(..., kind="voter", participant_id=...)``."""
        return enroll_pop(
            self.seed,
            tenant,
            namespace,
            issued_at_ms=_now_ms() if issued_at_ms is None else issued_at_ms,
            nonce=new_enroll_pop_nonce() if nonce is None else nonce,
            participant_id=participant_id,
        )


@dataclass
class BudgetLimits:
    """Multi-dimension session budget (enterprise 6.2). Every field is optional; an unset
    dimension is unlimited.
    ``soft_pct`` is the soft-warning threshold as a percent of any limit (server default 80)."""

    messages: Optional[int] = None
    tokens: Optional[int] = None
    cost_micros: Optional[int] = None
    wall_ms: Optional[int] = None
    soft_pct: Optional[int] = None

    def to_pb(self) -> "pb.BudgetLimits":
        kwargs = {
            k: v
            for k, v in (
                ("messages", self.messages),
                ("tokens", self.tokens),
                ("cost_micros", self.cost_micros),
                ("wall_ms", self.wall_ms),
                ("soft_pct", self.soft_pct),
            )
            if v is not None
        }
        return pb.BudgetLimits(**kwargs)


@dataclass
class StepUsage:
    """Caller-reported per-step resource spend (enterprise 6.2), debited to the session ledger.
    The protocol cannot know what an agent runtime spent; the orchestrator reports it. Absent =
    zero."""

    tokens: int = 0
    cost_micros: int = 0

    def to_pb(self) -> "pb.StepUsage":
        return pb.StepUsage(tokens=self.tokens, cost_micros=self.cost_micros)


def _u32(value: int, field: str) -> int:
    """Range-check a ``uint32`` at the client boundary.

    protobuf-python raises on out-of-range assignment, but the error names the generated field and
    not the SDK argument the caller actually passed — and a ``bool`` would sail through silently as
    0/1, because ``bool`` is an ``int`` subclass. Fail here, naming the SDK argument.
    """
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{field} must be an int, got {type(value).__name__}")
    if not 0 <= value <= 0xFFFFFFFF:
        raise ValueError(f"{field} must fit in a uint32 (0..4294967295), got {value}")
    return value


class SeamClient:
    """A high-level client over a gRPC channel to a Seam server."""

    # Class-level default so a client built without ``__init__`` (``object.__new__`` in tests and
    # downstream doubles) reads as unbound rather than raising AttributeError.
    _agent: Optional[Agent] = None

    def __init__(self, channel: grpc.Channel, *, agent: Optional[Agent] = None):
        # ``agent`` binds this client to one identity (seam-sdk#202): every subject-scoped verb then
        # attaches that agent's ``seam-request-call-v1`` credential unless the call passes its own
        # ``credential=``. Unbound (the default), the credential stays opt-in per call, as before.
        self._agent = agent
        self._ch = channel
        # Stubs are wrapped so server errors surface as typed ``SeamRpcError`` subclasses (still
        # ``grpc.RpcError``) instead of bare status codes.
        self._admission = _MappedStub(rpc.SeamAdmissionStub(channel))
        self._coord = _MappedStub(rpc.SeamCoordinationStub(channel))
        self._trust = _MappedStub(rpc.SeamTrustStub(channel))
        self._context = _MappedStub(rpc.SeamContextStub(channel))
        self._authz = _MappedStub(rpc.SeamAuthorizationStub(channel))
        # Admission-ticket lifecycle (advisory Authorize path): one cache AND one lock PER AGENT AID —
        # admit-once, refresh at 80% TTL, retry exactly once on UNAUTHENTICATED.
        #
        # Per-AID, not one global lock: a hung `Admit` for agent A held the single lock for its whole
        # timeout, so agent B could not even READ its own already-cached ticket. One slow identity
        # stalling every other identity's hot path is not a property a shared client should have.
        self._tickets: Dict[str, TicketCache] = {}
        self._ticket_locks: Dict[str, threading.Lock] = {}
        # Guards the two dicts above and NOTHING else. It is never held across an RPC — only across a
        # dict lookup — which is what keeps the per-AID split from collapsing back into a global lock.
        self._registry_lock = threading.Lock()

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
        ``agent`` binds the client to that identity — see :meth:`__init__`. ``tenant`` (this caller's
        enrolled tenant id) is sent as ``x-seam-tenant`` on every call, ``IssueChallenge`` and
        ``Admit`` included, so a ``seam-cell-router`` in front can route it (k8s P15, D123) — see
        :mod:`seam_sdk.tenant`. Omitted, no header is sent: right for a direct-to-cell endpoint."""
        # Built before the channel, so a refused tenant leaves nothing open behind it.
        interceptor = TenantInterceptor(tenant) if tenant is not None else None
        creds = channel_credentials(target, credentials, allow_insecure)
        channel = (
            grpc.secure_channel(target, creds)
            if creds is not None
            else grpc.insecure_channel(target)
        )
        if interceptor is not None:
            channel = grpc.intercept_channel(channel, interceptor)
        return cls(channel, agent=agent)

    def close(self) -> None:
        """Close the underlying channel.

        The aio client has had this since it shipped; the sync one leaked a channel — and with it a
        connection and the ticket-refresh state keyed to it — for every client a process constructed.
        A long-lived worker that rebuilds its client on reconnect leaked one per reconnect.

        Idempotent: grpc tolerates a repeated close, so ``with`` plus an explicit ``close()`` is safe.
        """
        self._ch.close()

    def __enter__(self) -> "SeamClient":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def _presentation(
        self, agent: Agent, timeout: float = DEFAULT_TIMEOUT_S
    ) -> pb.PinnedPresentation:
        ch = self._admission.IssueChallenge(pb.IssueChallengeRequest(), timeout=timeout)
        body = build_presentation(agent.seed, ch.receiver_aid, ch.nonce, _now_ms())
        return pb.PinnedPresentation(presentation_json=json.dumps(body).encode())

    # ── Advisory authorization (1-RTT, unsealed) ────────────────────────────────────────────────

    def admit(self, agent: Agent, *, timeout: float = DEFAULT_TIMEOUT_S) -> bytes:
        """Run the challenge→``Admit`` handshake now and cache the resulting admission ticket.

        :meth:`authorize` calls this lazily — an explicit ``admit`` is only useful to front-load the
        2-RTT handshake (e.g. at worker startup). Returns the opaque ticket bytes."""
        cache, lock = self._cache_and_lock(agent.aid)
        with lock:
            return self._admit_locked(agent, cache, timeout)

    def _cache_and_lock(self, aid: str) -> "tuple[TicketCache, threading.Lock]":
        """The (cache, lock) pair for one agent identity, created on first use.

        Both dicts grow per distinct AID and are never evicted. That is deliberate for the shape
        this client is built for — an agent process holds one identity, occasionally a handful — and
        the entries are tiny. A gateway multiplexing thousands of identities through ONE client
        would grow them without bound; that deployment wants an LRU here, and should be treated as
        a change to make rather than a bug to discover. Noted rather than pre-solved: the eviction
        policy interacts with the refresh coalescing above (evicting a lock mid-refresh would split
        the very race it exists to serialize), so it is not a change to make speculatively.
        """
        with self._registry_lock:
            return (
                self._tickets.setdefault(aid, TicketCache()),
                self._ticket_locks.setdefault(aid, threading.Lock()),
            )

    def _admit_locked(self, agent: Agent, cache: TicketCache, timeout: float) -> bytes:
        ticket = self._admission.Admit(
            self._presentation(agent, timeout), timeout=timeout
        )
        cache.store(ticket.ticket, ticket.expires_at_ms, _now_ms())
        return ticket.ticket

    def authorize(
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
        """Ask one advisory ``(tool_name, tool_input) -> verdict`` question — 1 RTT, seals nothing.

        ``tool_input`` is the tool call's input as a plain JSON-able object; it is JCS-canonicalized
        and digested here, and the per-call ``call_sig`` binds the ticket to that exact digest.
        ``digest_only=True`` sends the digest without the raw input (audit-grade; no guard scan or
        TRANSFORM). The ticket lifecycle is owned by the client: lazy admit, cached, refreshed at 80%
        TTL, retried exactly once on ``UNAUTHENTICATED``. An unknown verdict raises
        :class:`~seam_sdk.errors.UnknownVerdictError` — never an implicit allow. An old runtime
        without the Authorize service raises ``UnimplementedError``; adapters typically degrade to
        their Observe tier on it.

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
        # Canonicalized ONCE, before the ticket is acquired and outside the closure below. Both
        # halves of that are load-bearing. Inside the closure it was re-derived on the refresh-and-
        # retry path — `build` is called twice — so a tool_input mutated during the admit RTT was
        # signed and sent with a DIFFERENT digest on the retry than on the first attempt, and the
        # request was internally consistent, so the runtime accepted it (seam-sdk#60). Before the
        # ticket, so uncanonicalizable input fails without first spending an admit round trip.
        # `ts/src/client.ts` has always hoisted it; this is the Python twin catching up.
        canonical = _resolve_canonical(tool_input, canonical)
        ticket = self._ticket_for(agent, timeout)
        build = lambda t: build_authorize_request(  # noqa: E731 — rebuilt on refresh (new call_sig)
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
            resp = self._authz.Authorize(build(ticket), timeout=timeout)
        except UnauthenticatedError:
            # Expired/rejected ticket: refresh once, retry once. A second failure propagates typed.
            ticket = self._refresh_ticket(agent, ticket, timeout)
            resp = self._authz.Authorize(build(ticket), timeout=timeout)
        return result_of(resp)

    def get_escalation(
        self,
        authorize_id: str,
        *,
        credential: Optional[Agent] = None,
        timeout: float = DEFAULT_TIMEOUT_S,
    ) -> pb.EscalationView:
        """Read back one ESCALATE verdict by the ``authorize_id`` its ``AuthorizeResponse`` returned
        (#517). NOT_FOUND for an ALLOW/DENY/TRANSFORM id, or one outside this caller's scope.
        ``credential`` carries the caller's identity in band (#508) — see :meth:`get_decision`,
        including its refresh-once-on-``UNAUTHENTICATED`` rule (#275)."""
        return self._credentialed_call(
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

    def get_authorize_record(
        self,
        authorize_id: str,
        *,
        credential: Optional[Agent] = None,
        timeout: float = DEFAULT_TIMEOUT_S,
    ) -> pb.AuthorizeRecordView:
        """Read back one Authorize record by the ``authorize_id`` its recording ``authorize(...,
        decision=...)`` call returned (``SeamAuthorization/GetAuthorizeRecord``, runtime 0.153.0+,
        seam-runtime R5b). The view's ``proof`` is always ``PROOF_NONE``: a record is the caller's own
        decision, encrypted at rest and retention-bounded, never evidence.

        Raises :class:`AuthorizeRecordNotFoundError` for every miss (unknown, out of scope, expired,
        erased, records disabled for the tenant) — one error, by status code, never by message — and
        :class:`AuthorizeRecordUnavailableError` (:func:`is_retryable`, bounded; possibly permanent)
        when the tenant's key custody refuses the open. Check :data:`WIRE_FEATURE_AUTHORIZE_RECORDS` in
        ``server_wire_features()`` to learn whether a replica serves records at all. ``credential``
        carries the caller's identity in band (#508) — see :meth:`get_decision`, including its
        refresh-once-on-``UNAUTHENTICATED`` rule (#275); with subject enforcement off the runtime
        serves only a proven subject, so pass one."""
        return self._credentialed_call(
            credential,
            "/seam.api.v1.SeamAuthorization/GetAuthorizeRecord",
            authorize_id,
            None,
            lambda md: self._get_authorize_record_send(md, authorize_id, timeout),
            timeout=timeout,
        )

    def _get_authorize_record_send(
        self, md: Optional[list], authorize_id: str, timeout: float
    ) -> pb.AuthorizeRecordView:
        # Retyped here, inside ``send``, so only the read's own status is retyped: a failure of the
        # credential's refresh ``Admit`` (``QUOTA_EXCEEDED``, ``REFUSAL_UNRECORDED``) keeps its own class.
        try:
            return self._authz.GetAuthorizeRecord(
                pb.AuthorizeRecordRef(authorize_id=authorize_id),
                timeout=timeout,
                metadata=md,
            )
        except SeamRpcError as e:
            typed = _authorize_record_error(e)
            if typed is e:
                raise
            raise typed from e

    def _refresh_ticket(self, agent: Agent, failed: bytes, timeout: float) -> bytes:
        """Re-admit after an ``UNAUTHENTICATED``, coalescing concurrent refreshes to ONE.

        The re-check inside the lock is the whole point. Unconditionally invalidating and
        re-admitting meant N concurrent callers produced N re-admits: each one threw away the
        ticket the previous caller had just minted, so every caller admitted for itself. Cold start
        already coalesced correctly (they all find an empty cache and the first one fills it) —
        which is what made this easy to miss, because the obvious test passes.

        It matters under mass revocation, which is precisely when the admission endpoint is already
        the most loaded thing in the system: every in-flight call fails at once and, before this,
        every one of them stampeded it.

        So: if the cache now holds a ticket that is NOT the one we failed on, some other caller
        already refreshed and we use theirs. Only the caller still holding the dead ticket (or
        finding none) pays for the round trip.

        **What adopting costs, when the adopted ticket is also dead.** Under a revocation that kills
        every outstanding ticket rather than one, an adopter takes a ticket that the server will
        also reject. It retries once, fails, and the ``UnauthenticatedError`` propagates typed —
        there is no second refresh, because the retry in ``authorize`` is deliberately one-shot.
        Before this change that caller would have minted its own ticket and might have succeeded.
        That is a real trade and it is the right one: the alternative is re-opening the stampede on
        exactly the failure that causes it. The bound is what matters — N callers serialize behind
        the lock, each paying at most one admit attempt, with no fan-out and no retry loop.
        """
        cache, lock = self._cache_and_lock(agent.aid)
        with lock:
            current = cache.get(_now_ms())
            if current is not None and current != failed:
                return current
            cache.invalidate()
            return self._admit_locked(agent, cache, timeout)

    def _ticket_for(self, agent: Agent, timeout: float) -> bytes:
        cache, lock = self._cache_and_lock(agent.aid)
        with lock:
            ticket = cache.get(_now_ms())
            if ticket is None:
                ticket = self._admit_locked(agent, cache, timeout)
            return ticket

    def _signer(self, credential: Optional[Agent]) -> Optional[Agent]:
        """Who signs a subject-scoped call: an explicit ``credential`` wins; otherwise the client's
        bound agent (seam-sdk#202); with neither, ``None`` — no credential is sent, opt-in per call on
        an unbound client, as since #508. The one resolve step both credentialed paths share."""
        return credential if credential is not None else self._agent

    def _signed_once(
        self,
        credential: Optional[Agent],
        rpc_full_name: str,
        resource_id: str,
        body,
        send: Callable[[Optional[list]], _T],
        *,
        timeout: float,
    ) -> _T:
        """Send a subject-scoped call that does NOT retry (``open_session``, ``cancel_session``,
        ``expire_session``: D-WRITES-EXCLUDED / plans/archive/post-onboarding-sdk-asks.md). Resolves the
        signer as :meth:`_signer` does and sends ``send(None)`` without one. Reuses the same
        cached/admitted ticket :meth:`authorize` would for this agent; never mints a second one."""
        signer = self._signer(credential)
        if signer is None:
            return send(None)
        ticket = self._ticket_for(signer, timeout)
        try:
            return send(
                credential_metadata(
                    signer.seed, ticket, rpc_full_name, resource_id, body
                )
            )
        except (UnavailableError, FailedPreconditionError) as e:
            self._forget_burned_ticket(signer, ticket, rpc_full_name, e)
            raise

    def _forget_burned_ticket(
        self, signer: Agent, ticket: bytes, rpc_full_name: str, exc: BaseException
    ) -> None:
        """On a retryable refusal (:func:`~seam_sdk.errors.is_retryable`: ``SESSION_UNAVAILABLE``,
        ``TENANT_MOVING``, ``REFUSAL_UNRECORDED``), or ``CONFIG_STALE``, for a :data:`_REPLAY_GUARDED` write, drop
        ``ticket`` (see there): the runtime burned this call's proof, so the next attempt must
        re-admit to sign new bytes. Every other error, and every read, leaves the cache alone."""
        if rpc_full_name in _REPLAY_GUARDED and (
            is_retryable(exc) or is_config_stale(exc)
        ):
            self._invalidate_ticket(signer, ticket)

    def _credentialed_call(
        self,
        credential: Optional[Agent],
        rpc_full_name: str,
        resource_id: str,
        body,
        send: Callable[[Optional[list]], _T],
        *,
        timeout: float,
        retry: bool = True,
    ) -> _T:
        """Send one subject-scoped call, refreshing a rejected ticket ONCE and resending ONCE (#275).

        ``send(metadata)`` performs the RPC; it is called once, or twice when the first attempt is
        refused ``UNAUTHENTICATED``. The rule, in the one place it lives for this client:

        * **No signer, no retry** (D-NO-CRED-NO-RETRY). Without ``credential=`` and without a bound
          agent there is no ticket to refresh, so ``send(None)`` runs once and its error propagates.
        * **Refresh through** :meth:`_refresh_ticket`, the coalesced path :meth:`authorize` uses, so
          N concurrent rejections on one AID — reads and ``authorize`` mixed — cost ONE re-admit
          (adopt-if-different under the per-AID lock). The refresh is keyed to the SIGNER: an explicit
          ``credential=`` on a bound client refreshes the credential's ticket, never the bound one's.
        * **Re-sign over the same ``body`` object.** The ``x-seam-call-sig-bin`` frames the ticket
          bytes, so a resend under a new ticket must be re-signed; the body is the identical message,
          so both attempts carry byte-identical serialized requests.
        * **Exactly once.** A second ``UNAUTHENTICATED`` propagates typed. A failure of the refresh's
          own challenge/``Admit`` (``QUOTA_EXCEEDED``/``REFUSAL_UNRECORDED``/``CONFIG_STALE`` included) propagates typed
          and is never looped. Any other status (``NOT_FOUND``, ``PERMISSION_DENIED``,
          ``DEADLINE_EXCEEDED``, …) propagates on the first attempt with no refresh.
        * **``retry=False`` is "invalidate, then raise"**: the rejected ticket is dropped from the cache
          if it is still the cached one (so the NEXT call re-admits instead of reusing it until 80% of
          its TTL), and the error propagates. No call site uses it today: it is the flip-back path
          for the ``submit_*`` steps (D-SUBMIT-RETRY) — set their ``retry=`` to ``False`` and they
          invalidate-then-raise, with no API change.

        A rejection the refresh cannot fix (an out-of-scope id, a missing subject — the runtime makes
        those indistinguishable from a dead ticket on purpose) therefore costs one re-admit and one
        resend before it raises: at most six wire calls, the same bound as :meth:`authorize`. No
        negative cache is kept, so a caller polling an out-of-scope id re-admits on every call.
        """
        signer = self._signer(credential)
        if signer is None:
            return send(None)
        ticket = self._ticket_for(signer, timeout)
        try:
            return send(
                credential_metadata(
                    signer.seed, ticket, rpc_full_name, resource_id, body
                )
            )
        except (UnavailableError, FailedPreconditionError) as e:
            self._forget_burned_ticket(signer, ticket, rpc_full_name, e)
            raise
        except UnauthenticatedError:
            if not retry:
                self._invalidate_ticket(signer, ticket)
                raise
            # Inside the handler on purpose: a failure of the refresh itself carries the rejection
            # that caused it as ``__context__``.
            ticket = self._refresh_ticket(signer, ticket, timeout)
        # Outside it: the resend's own failure is the error, not a chained "during handling of".
        try:
            return send(
                credential_metadata(
                    signer.seed, ticket, rpc_full_name, resource_id, body
                )
            )
        except (UnavailableError, FailedPreconditionError) as e:
            self._forget_burned_ticket(signer, ticket, rpc_full_name, e)
            raise

    def _invalidate_ticket(self, agent: Agent, failed: bytes) -> None:
        """Drop ``failed`` from the cache if it is still the cached ticket — compare-and-invalidate
        under the per-AID lock, so a ticket another caller has since refreshed in is never thrown
        away (the same rule as :meth:`_refresh_ticket`'s adopt-if-different)."""
        cache, lock = self._cache_and_lock(agent.aid)
        with lock:
            if cache.get(_now_ms()) == failed:
                cache.invalidate()

    def run_decision(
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

        ``features`` are optional pre-decision request features (e.g. ``{"amount_band": "high"}``) that the
        advisory learning classifier keys ``context_class`` on. They **never** affect the sealed record —
        the decision seals identically with or without them. Absent ⇒ no features (non-breaking). Mirrors
        the Rust reference's ``run_decision_with_features``.

        ``on_behalf_of`` names the end-user data subjects this decision is made for (Phase 0b). The
        engine never reads them; the kernel folds each into the sealed record's participation as an
        inert ``subject:<i>`` declaration, which is what makes GDPR erasure find the record. The
        ``subject:`` prefix is reserved — supplying it here is the server's INVALID_ARGUMENT to raise.

        ``votes`` is a sequence of ``(agent, value)``, ``(agent, value, reason)`` or ``(agent, value, reason,
        proof)``, mixed freely; the runtime refuses a vote without its proof. ``reason`` is the voter's stated reason, sealed in that vote's envelope
        (``Vote.reason``, seam-runtime #804/#851) exactly as :meth:`submit_vote`'s is. A pair, or an
        empty reason, sends no reason — byte-identical to a vote without one. The runtime bounds it
        (4096 bytes, redacted, classified) and REQUIRES it — non-empty after trimming whitespace — on
        every vote when the governing policy sets ``rules["x-com.zer07labs.seam"].capture_dissent``, refusing the whole
        decision otherwise; neither rule is mirrored here. A malformed entry (not a 2-, 3- or 4-element
        non-string sequence) raises ``TypeError`` before any RPC.

        **Decision lifecycle (L0.5c, dark).** ``gate_case`` (:class:`seam_sdk.GateCase`), ``unit``
        (:class:`seam_sdk.GateUnit`), ``prepare_id``, ``prepared_answer`` (:class:`seam_sdk.GateAnswer`) and
        ``decision_id`` set the matching ``RunDecisionRequest`` fields. Each is absent by default, and an absent
        one leaves its field unset, so the request bytes are unchanged. ``decision_id`` (a v2 id) travels with
        ``prepare_id`` (the one :meth:`prepare_decision` returned) and never without it. All are checked before
        the challenge. A runtime that does not implement the lifecycle refuses each with ``INVALID_ARGUMENT``
        ``GATE_LIFECYCLE_NOT_BUILT`` (:func:`seam_sdk.is_lifecycle_not_built`, :func:`seam_sdk.gate_refusal_field`).
        Runtimes after 0.246.0 take ``gate_case`` and ``unit`` here and still refuse the other three.
        Every vote signs both: give :func:`seam_sdk.vote_content_digest` the same ``gate_case`` and ``unit``.

        **A business event is decided once** by such a runtime: when ``unit`` names an event that was decided before,
        this call decides nothing, and the response's ``earlier_decision`` is the id of that first decision.

        ``items`` is what the decision is about: links to other systems or decisions, or the caller's own data
        (``pb.DecisionItem``), sealed with the decision and covered by its signature. The runtime checks them,
        not this SDK. **The decided amount** is the item ``pb.DecisionItem(decided_amount=pb.DecidedAmount(
        action="refund", number=125000, decimals=2, unit="EUR"))`` (1250.00 EUR). Leave ``number``,
        ``decimals`` and ``unit`` out together for "no amount", which is not 0. A runtime that does not take an
        amount yet refuses the whole request with ``INVALID_ARGUMENT`` ``decided_amount_not_served``; nothing
        is decided then.

        ``split_unit`` is the value of the thing that a comparison divides by, where the decision point's settings
        name one, such as the customer's id. Send the same value for the same thing. It is sent as given: a value
        that is absent, empty or over 256 bytes never refuses the decision, which is then in no comparison. The runtime
        keeps a keyed tag of it, never the value. A voter's signature does not cover it. A runtime up to 0.246.0
        does not know the field and ignores it.

        ``expected_flow`` (:class:`seam_sdk.ExpectedFlow`) names the flow this decision must run in. The runtime
        checks it against the flow of the caller's namespace and decides nothing when it is another one:
        :class:`~seam_sdk.PermissionDeniedError`, :func:`seam_sdk.flow_refusal` ``FLOW_MISMATCH``. The assertion counts
        only when the whole request is signed by the agent that decides, so the call is then signed by ``agent``.
        ``credential`` signs the call with that agent instead, with or without ``expected_flow``; one that is not
        ``agent`` cannot assert a flow (``FLOW_ASSERTION_UNSIGNED``). With neither argument the call is not signed, also
        on a client with a bound agent: the presentation alone proves who decides.

        A ``VERSION_DRAINED`` refusal (the version this decision was admitted under was drained before it
        sealed; nothing sealed) is answered by ONE automatic reopen — a fresh challenge and the same
        request, which the runtime admits on the current version. A second one propagates typed
        (:func:`seam_sdk.is_version_drained`). See :data:`seam_sdk.VERSION_DRAINED_REASON`.
        """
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

        return self._run_decision_once(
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

    def _run_decision_once(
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
        """One decision attempt (with its one ``VERSION_DRAINED`` reopen). ``rpc_timeout()`` is read
        before each wire call, so :meth:`run_decision_resending` can bound them by the caller's deadline."""

        def attempt() -> pb.DecisionResponse:
            req = pb.RunDecisionRequest(
                session_id=session_id,
                participants=list(participants),
                votes=votes_pb,
                presentation=self._presentation(agent, rpc_timeout()),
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
                return send(None)
            return self._signed_once(
                signer,
                "/seam.api.v1.SeamCoordination/RunDecision",
                "",
                req,
                send,
                timeout=rpc_timeout(),
            )

        return _reopen_once_on_drain(attempt)

    def run_decisions(
        self,
        frames: Iterable[pb.DecisionStreamRequest],
        *,
        timeout: Optional[float] = None,
    ) -> _MappedStream:
        """Run many decisions over one ``RunDecisions`` stream. A thin pass-through: ``frames`` is
        an iterable of ``pb.DecisionStreamRequest``, sent as given, and the returned stream
        yields one ``pb.DecisionStreamResponse`` per frame, matched by ``id`` and in completion order.

        A frame asks either for a block of admission nonces or for one decision, exactly as
        ``RunDecision`` takes it. Build each decision's presentation with :func:`build_presentation`
        from a nonce and the ``receiver_aid`` of a ``pb.NonceBlock``; each nonce is spent once.

        A refused frame is an ANSWER (``refusal``: the status code, message and details the unary verb
        would have raised) and the stream goes on. Only the stream's own failure raises, as a typed
        :class:`~seam_sdk.errors.SeamRpcError`, while you iterate; frames not answered by then have an
        unknown result. Nothing is checked, resent or reopened for you, unlike :meth:`run_decision`.

        ``timeout`` bounds the WHOLE stream and is absent by default; bound one frame with its
        ``timeout_ms``. The returned stream's ``cancel()`` ends the call.
        ``frames`` is read on another thread."""
        return _MappedStream(self._coord.RunDecisions(frames, timeout=timeout))

    def run_decision_resending(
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
        """:meth:`run_decision`, sent again with the same ``session_id`` while the runtime refuses it for
        overload, until ``deadline_s`` seconds from now (opt-in; :mod:`seam_sdk.resend` has the rules).

        ``deadline_s`` bounds the whole call — waits and every wire call — instead of ``timeout``'s
        per-RPC bound. Only an overload refusal (:func:`seam_sdk.is_overloaded`) is resent, with a
        random, growing wait; every other error, and the last refusal when the next wait would reach
        the deadline, is raised typed. ``resend`` tunes it (default :class:`seam_sdk.ResendWhenFull`);
        ``ResendWhenFull(enabled=False)`` makes one attempt bounded by the deadline."""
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
        sleep = policy.sleep if policy.sleep is not None else time.sleep
        signer = _decision_signer(agent, expected_flow, credential)
        attempt = 1
        while True:
            try:
                return self._run_decision_once(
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
                sleep(delay)
            attempt += 1

    # ── Incremental session lifecycle (enterprise 6.2 budget surface) ───────────────────────────
    # open → propose/vote → commit, with resume/cancel/expire/status. Budgets are first-class:
    # multi-dimension ``limits`` at open, per-step ``usage``, and the dimension-raising resume.
    # A step returns a ``SessionStep`` whose ``state == "Suspended"`` when a hard budget dimension
    # is breached (an ``Ok`` step, not an error — the R9 approver then resumes with a raise). A
    # scope-floor denial surfaces as a gRPC ``PERMISSION_DENIED`` error.

    def open_session(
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
        """Admit (the PoP handshake) → open an incremental session. ``limits`` sets the 6.2
        budget dimensions; absent, the message count is the server default (currently 32, the server
        owns the number). The legacy ``budget`` count is gone (deep-cleanup 3.3 S3-O3); use
        ``limits=BudgetLimits(messages=n)``. ``on_behalf_of`` binds
        end-user data subjects to the session (see :meth:`run_decision`). ``credential`` is the
        per-request identity (#508), defaulting to the bound agent (#202) — see :meth:`get_decision`. ``requester`` is the
        human principal the session was opened for, as the control plane's pseudonymous ``p_…`` id (RT4,
        runtime 0.95.0); it is optional, sent with kind ``REQUESTER_KIND_HUMAN``, and an id the runtime
        would refuse raises ``ValueError`` before any RPC, without echoing it. ``items`` is as in
        :meth:`run_decision`, fixed at the open. ``split_unit`` is as in :meth:`run_decision`, fixed at the
        open too; it never refuses the open. A runtime up to 0.247.0 does not know the field here and ignores it. When the
        unit is erased while the session is open, the session's commit is refused ``SUBJECT_ERASED``; it never gets
        a record, so open a new one.

        ``gate_case`` (:class:`seam_sdk.GateCase`) is the case this session decides and ``unit``
        (:class:`seam_sdk.GateUnit`) the unit its decision belongs to. Both are fixed at the open and checked before the
        challenge. With one of them, every vote, ballot and objection of the session signs both: give
        :func:`seam_sdk.vote_content_digest` the same ``gate_case`` and ``unit``. A plain :meth:`submit_commit` states
        neither and goes by these; :meth:`prepare_decision` and a commit with a ``prepare_id`` state the same ones. In a
        flow with a Gate a plain commit of such a session is refused (``INVALID_CASE``): call :meth:`prepare_decision`,
        then commit with its ``prepare_id``. There ``unit`` without ``gate_case`` is refused at the open, with the same
        reason. A runtime that does not know the two fields ignores them, and refuses votes signed with them.

        ``session_id`` must be a
        UUIDv7 (:func:`seam_sdk.new_session_id`); any other form raises
        :class:`~seam_sdk.InvalidSessionIdError` before any RPC, so it spends no admission challenge.

        A ``VERSION_DRAINED`` refusal (nothing was registered) is answered by ONE automatic reopen on the
        current version, exactly as :meth:`run_decision` does; the reopen signs fresh bytes (its
        presentation is new), so the cached ticket is kept. A second one propagates typed."""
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

        def attempt() -> pb.SessionStep:
            req = pb.OpenSessionRequest(
                session_id=session_id,
                participants=list(participants),
                mode=mode,
                presentation=self._presentation(agent, timeout),
                on_behalf_of=list(on_behalf_of),
                items=items,
                split_unit=split_unit,
            )
            if limits is not None:
                req.limits.CopyFrom(limits.to_pb())
            if requester_msg is not None:
                req.requester.CopyFrom(requester_msg)
            gate.apply(req)
            return self._signed_once(
                credential,
                "/seam.api.v1.SeamCoordination/OpenSession",
                "",
                req,
                lambda md: self._coord.OpenSession(req, timeout=timeout, metadata=md),
                timeout=timeout,
            )

        return _reopen_once_on_drain(attempt)

    @_submit_retry_doc
    def submit_proposal(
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
        return self._credentialed_call(
            credential,
            "/seam.api.v1.SeamCoordination/SubmitProposal",
            "",
            req,
            lambda md: self._coord.SubmitProposal(req, timeout=timeout, metadata=md),
            timeout=timeout,
            retry=True,  # D-SUBMIT-RETRY (#275): see _SUBMIT_RETRY_NOTE
        )

    @_submit_retry_doc
    def submit_vote(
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
        proposal's option (with the ``gate_case`` and ``unit`` that the session was opened with, if any), and the
        entry ``{"kind": "vote", "participant": voter, "proposal_id":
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
        return self._credentialed_call(
            credential,
            "/seam.api.v1.SeamCoordination/SubmitVote",
            "",
            req,
            lambda md: self._coord.SubmitVote(req, timeout=timeout, metadata=md),
            timeout=timeout,
            retry=True,  # D-SUBMIT-RETRY (#275): see _SUBMIT_RETRY_NOTE
        )

    @_submit_retry_doc
    def submit_evaluation(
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
        """Submit a MACP evaluation for a proposal.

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
        return self._credentialed_call(
            credential,
            "/seam.api.v1.SeamCoordination/SubmitEvaluation",
            "",
            req,
            lambda md: self._coord.SubmitEvaluation(req, timeout=timeout, metadata=md),
            timeout=timeout,
            retry=True,  # D-SUBMIT-RETRY (#275): see _SUBMIT_RETRY_NOTE
        )

    @_submit_retry_doc
    def submit_objection(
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
        """Submit a MACP objection against a proposal.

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
        return self._credentialed_call(
            credential,
            "/seam.api.v1.SeamCoordination/SubmitObjection",
            "",
            req,
            lambda md: self._coord.SubmitObjection(req, timeout=timeout, metadata=md),
            timeout=timeout,
            retry=True,  # D-SUBMIT-RETRY (#275): see _SUBMIT_RETRY_NOTE
        )

    def prepare_decision(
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
        Give the ``gate_case`` and ``unit`` that the session was opened with, or the runtime refuses ``INVALID_CASE``. For
        a session opened with neither, a case can be stated here only while the session has no signed vote, ballot or
        objection, and a vote that lands during the call stops it: open the session with the case instead.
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
        return self._credentialed_call(
            credential,
            "/seam.api.v1.SeamCoordination/PrepareDecision",
            "",
            req,
            lambda md: self._coord.PrepareDecision(req, timeout=timeout, metadata=md),
            timeout=timeout,
            retry=True,  # the resend re-signs the identical body: the same ask_id, the same ask
        )

    @_submit_retry_doc
    def submit_commit(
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

        **A person's decision (person-decision.v1).** ``person_decisions`` (at most one) is the person's
        signed decision on the case the prepared answer routed (:func:`seam_sdk.sign_person_decision`, or
        a generated ``PersonDecision``); the runtime seals it as a ``person_decided`` Gate seal. It travels
        with ``prepare_id`` only. Refused before any RPC (:class:`~seam_sdk.InvalidGateRequestError`):
        ``person_decision_without_prepare``, ``person_decisions_too_many``. Absent or empty, the request
        bytes are unchanged.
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
        return self._credentialed_call(
            credential,
            "/seam.api.v1.SeamCoordination/SubmitCommit",
            "",
            req,
            lambda md: self._coord.SubmitCommit(req, timeout=timeout, metadata=md),
            timeout=timeout,
            retry=True,  # D-SUBMIT-RETRY (#275): see _SUBMIT_RETRY_NOTE
        )

    # ── Quorum-mode-only steps (`macp.mode.quorum.v1`) ─────────────────────────────────────────
    # request → ballot × N → submit_commit (reused unchanged). Both verbs are rejected with a typed
    # mode-mismatch error against a session opened in any other mode. That check is the server's to
    # make and is deliberately NOT mirrored here: a client-side copy of a server-side rule is a
    # second grammar to keep in sync, and the first thing to drift.

    @_submit_retry_doc
    def submit_approval_request(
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
        return self._credentialed_call(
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
    def submit_ballot(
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
        return self._credentialed_call(
            credential,
            "/seam.api.v1.SeamCoordination/SubmitBallot",
            "",
            req,
            lambda md: self._coord.SubmitBallot(req, timeout=timeout, metadata=md),
            timeout=timeout,
            retry=True,  # D-SUBMIT-RETRY (#275): see _SUBMIT_RETRY_NOTE
        )

    def cancel_session(
        self,
        session_id: str,
        *,
        credential: Optional[Agent] = None,
        timeout: float = DEFAULT_TIMEOUT_S,
    ) -> pb.TerminalResponse:
        req = pb.SessionRef(session_id=session_id)
        return self._signed_once(
            credential,
            "/seam.api.v1.SeamCoordination/CancelSession",
            "",
            req,
            lambda md: self._coord.CancelSession(req, timeout=timeout, metadata=md),
            timeout=timeout,
        )

    def expire_session(
        self,
        session_id: str,
        *,
        credential: Optional[Agent] = None,
        timeout: float = DEFAULT_TIMEOUT_S,
    ) -> pb.TerminalResponse:
        req = pb.SessionRef(session_id=session_id)
        return self._signed_once(
            credential,
            "/seam.api.v1.SeamCoordination/ExpireSession",
            "",
            req,
            lambda md: self._coord.ExpireSession(req, timeout=timeout, metadata=md),
            timeout=timeout,
        )

    def session_status(
        self,
        session_id: str,
        *,
        credential: Optional[Agent] = None,
        timeout: float = DEFAULT_TIMEOUT_S,
    ) -> pb.SessionStatusResponse:
        return self._credentialed_call(
            credential,
            "/seam.api.v1.SeamCoordination/SessionStatus",
            session_id,
            None,
            lambda md: self._coord.SessionStatus(
                pb.SessionRef(session_id=session_id), timeout=timeout, metadata=md
            ),
            timeout=timeout,
        )

    def get_decision(
        self,
        decision_id: str,
        *,
        credential: Optional[Agent] = None,
        clearance: Optional[str] = None,
        timeout: float = DEFAULT_TIMEOUT_S,
    ) -> pb.DecisionRecordView:
        """``credential``, when supplied, carries the caller's identity in band (#508) — the sound
        posture on a deployment that strips ``x-seam-subject`` at its edge. Reuses the same
        cached/admitted ticket :meth:`authorize` would for this agent. Omitted, it defaults to the
        agent the client is bound to (``SeamClient(channel, agent=...)``, seam-sdk#202); on an unbound
        client no credential is sent.

        With a credential, an ``UNAUTHENTICATED`` refreshes the signer's ticket once and resends once
        (#275) — the same rule for every credentialed read (``session_status``, ``replay_decision``,
        ``get_commitment_proof``, ``get_escalation``) and ``report_outcome``. A second rejection
        raises :class:`~seam_sdk.errors.UnauthenticatedError`. The runtime answers a scope refusal
        (an out-of-scope or absent id) with the same ``UNAUTHENTICATED`` as a dead ticket, so such a
        call also pays one re-admit before it raises; without a credential nothing is retried.

        Returns the raw view. Read its policy enforcement with
        :func:`~seam_sdk.policy_enforcement_of` and its seal attestation with
        :func:`~seam_sdk.seal_attestation_of` (runtime 0.61.0+) and its experiment allocation with
        :func:`~seam_sdk.allocation_of` (runtime 0.76.0+) rather than the raw fields.

        ``clearance`` (one of :data:`~seam_sdk.CLEARANCES`, exact) sends ``x-seam-clearance`` on this
        read; the same option is on :meth:`replay_decision` (runtime 0.101.0+),
        :meth:`get_commitment_proof` and :meth:`verify_decision`. ``None`` (the default) sends no
        header. Anything else raises ``ValueError`` before any RPC. The runtime honours it only on an
        ``allow``-posture plane; elsewhere the read stays at ``Public`` (see ``COMPATIBILITY.md``)."""
        _check_clearance("get_decision", clearance)
        return self._credentialed_call(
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

    def replay_decision(
        self,
        decision_id: str,
        *,
        credential: Optional[Agent] = None,
        clearance: Optional[str] = None,
        timeout: float = DEFAULT_TIMEOUT_S,
    ) -> pb.ReplayView:
        _check_clearance("replay_decision", clearance)
        return self._credentialed_call(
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

    def report_outcome(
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
        """Report a delayed correctness outcome for a sealed decision (advisory, Plan R). The sealed
        record is never mutated; this only emits a LEARNING_OUTCOME. ``verified_by`` records the source
        (downstream system / reviewer). Returns whether it was recorded. NOT_FOUND if the id is unknown.

        ``idempotency_key`` is **required** (seam-runtime #1154): 1–128 printable ASCII characters,
        checked here before any network call. It must be **stable per logical outcome**. A retry of the
        same report must reuse the key, which makes the retry a no-op that answers ``recorded`` again.
        Another measure, or a second reporter, needs a NEW key. Send one final value per measure: a report
        without a label can't be corrected yet. Reusing a key with a different
        ``correct``/``verified_by`` is refused with ``INVALID_ARGUMENT``. Derive it from your own outcome
        identity (for example your review or ticket id), never from a fresh random value per attempt,
        which would turn every retry into a second report. It is stored durably and never erased, so keep
        personal data out of it.

        ``correct`` is ``True`` (the decision was right), ``False`` (it was wrong) or ``None`` (nobody said). ``None``
        needs a ``label``, ``label_class``, ``reward`` or ``metrics``, because without one the report says nothing. Send
        ``None`` only while :meth:`server_wire_features` lists :data:`~seam_sdk.WIRE_FEATURE_OUTCOME_RESULT`: an
        older runtime records it as wrong.

        ``reward``, ``metrics`` and ``observed_at`` (Branchpoint BP-2 / OI-R1) are optional and
        **gated by the runtime**: send them only while :meth:`server_wire_features` lists
        :data:`~seam_sdk.WIRE_FEATURE_OUTCOME_REWARD_METRICS` (``reward``/``metrics``) or
        :data:`~seam_sdk.WIRE_FEATURE_OUTCOME_OBSERVED_AT` (``observed_at``), and never probe for
        support with a real report — an outcome is permanent. A runtime that does not accept them
        (0.71.0 and 0.72.x) refuses the report with ``INVALID_ARGUMENT``; a runtime older
        than 0.71.0 **silently drops them** and records the outcome without them. ``reward`` is a finite
        float; ``metrics`` maps at most 16 keys matching ``^[a-z][a-z0-9_]{0,62}$`` to finite floats
        (an empty mapping is the same as none); ``observed_at`` is the source-event time, a
        timezone-aware ``datetime`` or integer milliseconds since the Unix epoch, and the runtime
        refuses one earlier than the decision's seal or more than 300 s past its clock. Every check but
        that last one runs here, before any network call (``TypeError``/``ValueError``). They are part
        of the outcome the key identifies: a replay of the key with a different value is refused.

        ``label``, ``label_class``, ``source_event_id`` and ``decision_context`` (decision lifecycle,
        learn-from-decisions) are optional and **off on the runtime by default**: a runtime that does not
        take them (its ``SEAM_OUTCOME_LABELS`` switch off, or a build before it) refuses a report that sets
        any of them with ``INVALID_ARGUMENT`` ``GATE_LIFECYCLE_NOT_BUILT`` — it never drops them in silence.
        Each one left at ``None`` stays off the wire, so a call without them sends the same bytes as
        before. ``label`` is the observed label, one of the domain's options: 1–128 characters, none in
        Unicode category Cc. ``label_class`` is a ``seam.api.v1.LabelClass`` number or its full enum name
        (``"LABEL_CLASS_SETTLED"``); ``UNSPECIFIED`` sent explicitly and an unknown class are refused. A
        label is required with ``SETTLED``, ``PROVISIONAL`` and ``ADJUDICATION`` and refused with
        ``EXECUTION``; with no ``label_class`` the runtime decides from the domain. ``source_event_id`` is
        your own id for the source event, 1–256 UTF-8 bytes. ``decision_context`` is the opaque value the
        decision's response carried. These checks run here, before any network call
        (``TypeError``/``ValueError``); the runtime adds the domain's own rules. The fields are part of the
        outcome the key identifies.

        ``credential`` opts in to the in-band request credential (#508). The digest covers the whole
        request message; this is what makes the verb callable on a header-denied plane. With a
        credential (explicit or the bound agent), an ``UNAUTHENTICATED`` refreshes the ticket once and
        re-signs and resends the SAME request once (#275) — safe because the key above makes a resend
        of a report that already landed a no-op. A second rejection raises ``UnauthenticatedError``.

        **A decision that is not known yet.** Right after a decision the runtime can refuse the report because
        it cannot read the decision yet (``FAILED_PRECONDITION``, reason ``RECORD_UNAVAILABLE``). Only that
        refusal is tried again, with the same key, for about 5 seconds; then it is raised. So the call can last
        that long on top of ``timeout``, which bounds each attempt. A lost reply is not tried again: the error
        carries ``may_have_happened = True``, and sending the same report with the same key is safe. A call that you
        cancel yourself (async) carries no such note and may have been recorded too."""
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
        # Refresh-once (#275): ReportOutcome is idempotent on its signed ``idempotency_key`` and exempt
        # from the runtime's write replay guard, so the resend re-signs the SAME ``req`` — if the
        # first attempt had landed, the resend is a no-op returning the original response.
        retry = OutcomeRetry()

        def send(md):
            while True:
                try:
                    return self._coord.ReportOutcome(req, timeout=timeout, metadata=md)
                except SeamRpcError as e:
                    delay = retry.wait_after(e)
                    if delay is None:
                        raise
                time.sleep(delay)

        return self._credentialed_call(
            credential,
            "/seam.api.v1.SeamCoordination/ReportOutcome",
            "",
            req,
            send,
            timeout=timeout,
        ).recorded

    # ── Context binding (data plane) ─────────────────────────────────────────────────────────────

    def register_context(
        self,
        content: bytes,
        fidelity: str,
        derived_from: Optional[Sequence[str]] = None,
        *,
        credential: Optional[Agent] = None,
        timeout: float = DEFAULT_TIMEOUT_S,
    ) -> str:
        """Register context content at a given ``fidelity`` (``Digest`` | ``Reference`` | ``Value``);
        returns its content ref (a ``sha256:`` ref or an ``acdp://`` remote id).

        **A credential is required from runtime 0.72.0** (B1 Phase 2): ``SeamContext`` serves only a
        proven subject — this in-band request credential (#508) or a cert-bound mTLS identity — and
        scopes the registration by that subject's enrolment. ``credential`` defaults to the bound agent
        (``SeamClient(channel, agent=...)``); on an unbound client with no ``credential=`` and no
        cert-bound mTLS, a 0.72.0 runtime refuses the call ``UNAUTHENTICATED``. Against an older runtime
        the headers pass through unchecked and the call behaves as before.

        The signature binds the bodied framing: an empty resource id and a digest of the whole
        serialized request. ``RegisterContext`` is replay-guarded (see :data:`_REPLAY_GUARDED`), so a
        resend is never the same bytes: an ``UNAUTHENTICATED`` refreshes the ticket once and re-signs
        the SAME request under the fresh ticket once (#275); a second rejection raises
        :class:`~seam_sdk.errors.UnauthenticatedError`."""
        req = pb.RegisterContextRequest(
            content=content,
            fidelity=fidelity,
            derived_from=list(derived_from or []),
        )
        return self._credentialed_call(
            credential,
            "/seam.api.v1.SeamContext/RegisterContext",
            "",
            req,
            lambda md: self._context.RegisterContext(req, timeout=timeout, metadata=md),
            timeout=timeout,
        ).content_ref

    def resolve_context(
        self,
        refs: Sequence[str],
        *,
        credential: Optional[Agent] = None,
        timeout: float = DEFAULT_TIMEOUT_S,
    ) -> Sequence[pb.ContextBinding]:
        """Resolve context refs to their bindings.

        **A credential is required from runtime 0.72.0** (B1 Phase 2), exactly as for
        :meth:`register_context`: ``credential`` (default: the bound agent) is sent as a bodied #508
        request credential (empty resource id, whole-message digest), and the runtime resolves only
        refs within the proven subject's scope. ``ResolveContext`` writes nothing, so it is NOT
        replay-guarded: an ``UNAUTHENTICATED`` refreshes the ticket once and resends once (#275), like
        every credentialed read.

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
            self._credentialed_call(
                credential,
                "/seam.api.v1.SeamContext/ResolveContext",
                "",
                req,
                lambda md: self._context.ResolveContext(
                    req, timeout=timeout, metadata=md
                ),
                timeout=timeout,
            ).bindings
        )

    # ── Trust / verification (data plane) ────────────────────────────────────────────────────────

    def issuer_aid(self, *, timeout: float = DEFAULT_TIMEOUT_S) -> str:
        return self._trust.IssuerAid(pb.Empty(), timeout=timeout).issuer_aid

    def server_info(self, *, timeout: float = DEFAULT_TIMEOUT_S) -> str:
        """The runtime's version (seam.api.v1 ``SeamTrust/ServerInfo``, runtime 0.63.0+).

        A semver string such as ``"0.63.0"`` — the seamd crate version, which the runtime always sets —
        returned verbatim, not parsed or normalised. Like :meth:`issuer_aid` it needs no credential or ticket (only TLS/mTLS gates
        it), and the SDK never retries it. A runtime older than 0.63.0 raises
        :class:`~seam_sdk.errors.UnimplementedError`: fall back to an explicitly configured version
        or to control-plane discovery. The value is server-asserted and unsigned — an input for
        picking a compatible SDK or adapter, never a trust signal.
        """
        return self._trust.ServerInfo(pb.Empty(), timeout=timeout).runtime_version

    def server_wire_features(
        self, *, timeout: float = DEFAULT_TIMEOUT_S
    ) -> tuple[str, ...]:
        """The wire features this runtime replica accepts (``ServerInfoResponse.wire_features``, OI-R6),
        sorted, for example ``("enroll.kind", "outcome.observed_at", "outcome.reward_metrics")``.

        Same call as :meth:`server_info` (no credential, never retried). A gated request field is sent
        only while its feature is listed (:data:`~seam_sdk.WIRE_FEATURE_OUTCOME_REWARD_METRICS`,
        :data:`~seam_sdk.WIRE_FEATURE_OUTCOME_OBSERVED_AT`, :data:`~seam_sdk.WIRE_FEATURE_ENROLL_KIND`).
        The list is a build constant of the replica that answers: behind a load balancer during a
        rolling deploy, re-check per connection or per cycle rather than caching it for the process.
        A runtime 0.63.0-0.70.x returns ``()``; one older than 0.63.0 raises
        :class:`~seam_sdk.errors.UnimplementedError`."""
        return tuple(self._trust.ServerInfo(pb.Empty(), timeout=timeout).wire_features)

    def who_am_i(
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
        return self._credentialed_call(
            credential,
            "/seam.api.v1.SeamTrust/WhoAmI",
            "",
            None,
            lambda md: self._trust.WhoAmI(pb.Empty(), timeout=timeout, metadata=md),
            timeout=timeout,
        )

    def verify_commitment(
        self,
        commitment: pb.Commitment,
        signed_artifact: bytes,
        *,
        timeout: float = DEFAULT_TIMEOUT_S,
    ) -> bool:
        """Server-side verification of a rooted commitment (the ``SeamTrust`` path). For zero-server-trust
        verification prefer :meth:`verify_decision`, which verifies locally against a pinned issuer.

        The runtime's answer, relayed (``VerifyResponse.valid``), not a verdict this SDK reached. The message
        this sends carries the caller's ``Commitment`` as given, v8 ``items`` and ``requester`` (fields 16 and
        17) included, each with its ``raw`` body when the caller has it; what the runtime makes of them is its
        answer, not this SDK's."""
        return self._trust.VerifyCommitment(
            pb.VerifyCommitmentRequest(
                commitment=commitment, signed_artifact=signed_artifact
            ),
            timeout=timeout,
        ).valid

    def verify_party_anchor(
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
        return self._trust.VerifyPartyAnchor(
            pb.VerifyAnchorRequest(party_id=party_id, anchor=anchor, tenant=tenant),
            timeout=timeout,
        ).valid

    def verify_party_attestation(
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
        return self._trust.VerifyPartyAttestation(
            pb.VerifyAttestationRequest(party_id=party_id, attestation=attestation),
            timeout=timeout,
        ).valid

    def get_commitment_proof(
        self,
        decision_id: str,
        *,
        credential: Optional[Agent] = None,
        clearance: Optional[str] = None,
        timeout: float = DEFAULT_TIMEOUT_S,
    ) -> pb.CommitmentProof:
        _check_clearance("get_commitment_proof", clearance)
        return self._credentialed_call(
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

    def verify_decision(
        self,
        decision_id: str,
        expected_issuer: str,
        *,
        credential: Optional[Agent] = None,
        clearance: Optional[str] = None,
        timeout: float = DEFAULT_TIMEOUT_S,
        sealed_at_ms: Optional[int] = None,
    ) -> bool:
        """Fetch a sealed decision's proof and verify its rooted TCT locally — zero server trust.

        `expected_issuer` is the issuer AID the caller **pinned out of band** (or TOFU-cached). The TCT is
        verified against it, and the server-supplied `proof.issuer_aid` must match — so a malicious server
        cannot substitute its own key. Get the issuer once via `issuer_aid()` and pin it; never trust the
        per-response issuer as the verification anchor.

        Returns ``True`` iff the rooted TCT is cryptographically valid for the pinned issuer and nothing is
        missing (:func:`~seam_sdk.crypto.verify_tct`: a v8 record whose items are not shown is ``False``),
        ``False`` for an ordinary invalid decision. Raises :class:`IssuerMismatchError` when the proof's issuer AID does
        not match `expected_issuer` — a distinct security signal (an attempted key substitution), never
        downgraded to a bland ``False``. Mirrors the Rust reference's distinct ``ClientError::Crypto``.

        ``credential`` is passed to the proof fetch (:meth:`get_commitment_proof`); omitted, it defaults
        to the client's bound agent, which a credential-only deployment needs for this subject-scoped read.

        **Evidence grade needs ``sealed_at_ms``** (S-4, runtime 0.123.0): the ``sealed_at`` of this
        decision's **chained** ``DECISION_SEALED`` link — e.g. from a streamed event
        :func:`~seam_sdk.admin.verify_streamed_record_digest` accepted — never the served
        ``DecisionRecordView.sealed_at``. Given, the TCT's self-asserted ``iat`` must equal
        ``sealed_at_ms // 1000`` (:func:`~seam_sdk.crypto.verify_tct`), which refuses a token backdated
        with a leaked seal key, and its ``jti`` must be :func:`~seam_sdk.crypto.tct_jti` over ``decision_id``
        and ``sealed_at_ms`` (seam-runtime 0.127.0 P4), which refuses another record's genuine seal served
        for this one. Without it, this proves a certified seal key signed the statement, not when or for
        which record.
        """
        proof = self.get_commitment_proof(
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


# The lowercase words `seam-explanation-digest:v2` frames, by `ExplanationKind` value. An unknown or
# UNSPECIFIED kind maps to a word the digest refuses, so verification fails closed rather than guessing.
_EXPLANATION_KIND_WORDS = {
    pb.EXPLANATION_KIND_VOTE: "vote",
    pb.EXPLANATION_KIND_EVALUATION: "evaluation",
    pb.EXPLANATION_KIND_OBJECTION: "objection",
    pb.EXPLANATION_KIND_BALLOT: "ballot",
    pb.EXPLANATION_KIND_PROPOSAL: "proposal",
    pb.EXPLANATION_KIND_PERSON_DECISION: "person_decision",
}


def commitment_view(c: "pb.Commitment") -> dict:
    """The dict :func:`~seam_sdk.crypto.verify_tct` takes, from a served ``Commitment``.

    Carries the committer and the sealed explanation (entries AND the published digest), so
    verification checks the entries against the digest before binding it (seam-commitment-digest:v5).
    Explicit presence is preserved: an absent ``confidence`` / ``rationale_ref`` stays ``None``, and
    so does an absent ``governing_doc_sha256`` (an ungoverned decision, v5 field 11 = ``0x00``). A
    present one is passed through as served, so a wrong length fails the digest closed rather than
    reading as ungoverned. Flows (#420): ``gate_body`` (the served ``gate.body``, the exact ``0x05``
    body) and ``env`` keep explicit presence too; under v6 the verifier rebuilds the raw trailers from
    them and ``governing_doc_sha256`` (:func:`~seam_sdk.crypto.served_commitment_trailers`). Record
    format v8: ``items`` (``digest``, ``critical_types``, ``raw`` when shown) and ``requester`` (``digest``,
    ``raw`` when shown) are carried with explicit presence, so the reader checks each digest and calls a
    v8 record a yes only when its content is complete."""
    return {
        "id": c.id,
        "action": c.action,
        "authority": c.authority,
        "auth_method": c.auth_method,
        "trust_basis": c.trust_basis,
        # v3 frames absent and present-empty differently (a presence byte), so explicit presence
        # must survive: `c.supersedes or ""` turned every unsuperseding commitment into a
        # present-empty one and its TCT would never verify.
        "supersedes": c.supersedes if c.HasField("supersedes") else None,
        "committer": c.committer,
        # v5 field 11 (#1711): `optional bytes`, so presence is explicit and must survive.
        "governing_doc_sha256": bytes(c.governing_doc_sha256)
        if c.HasField("governing_doc_sha256")
        else None,
        # Option selection (runtime 0.90.0): `optional SelectionRecord`, explicit presence. Absent is
        # "not a selection decision" (field 9 = 0x00); present is framed and the winner recomputed.
        "selection": selection_block_of(c.selection)
        if c.HasField("selection")
        else None,
        # Flows (#420): the Gate block's exact `0x05` body and the governed env, both explicit presence.
        # Under v6 the verifier rebuilds the raw trailers from these and `governing_doc_sha256`
        # (crypto.served_commitment_trailers); v5 refuses either.
        "gate_body": bytes(c.gate.body) if c.HasField("gate") else None,
        # Record format v7: the exact Gate body v2/v3 (field 15); v7 digests it, v5/v6 refuse it.
        "gate_v2": bytes(c.gate_v2.body) if c.HasField("gate_v2") else None,
        "env": c.env if c.HasField("env") else None,
        # Record format v8 (fields 16 and 17): both `optional` messages, so absent stays absent
        # (the reader frames the empty sentinel); `raw` is `optional bytes` in each, and shown
        # only when present, so the reader can tell "shown" from "held back".
        "items": {
            "digest": bytes(c.items.digest),
            "critical_types": list(c.items.critical_types),
            **({"raw": bytes(c.items.raw)} if c.items.HasField("raw") else {}),
        }
        if c.HasField("items")
        else None,
        "requester": {
            "digest": bytes(c.requester.digest),
            **({"raw": bytes(c.requester.raw)} if c.requester.HasField("raw") else {}),
        }
        if c.HasField("requester")
        else None,
        # proto3 bytes cannot say "absent": empty means not published, and the entries decide.
        "explanation_digest": bytes(c.explanation_digest) or None,
        "explanation": [
            {
                "kind": _EXPLANATION_KIND_WORDS.get(e.kind, f"<unknown kind {e.kind}>"),
                "participant": e.participant,
                "proposal_id": e.proposal_id,
                "value": e.value,
                "reason": e.reason,
                "confidence": e.confidence if e.HasField("confidence") else None,
                "rationale_ref": e.rationale_ref
                if e.HasField("rationale_ref")
                else None,
                "voter_verification": _voter_record_view(e.voter_verification)
                if e.HasField("voter_verification")
                else None,
            }
            for e in c.explanation
        ],
    }


# The method words `seam-explanation-digest:v2` frames, by `VoterVerification` value (#1687). UNSPECIFIED
# and an unknown value map to a word the digest refuses, so verification fails closed.
_VOTER_METHOD_WORDS = {
    pb.VOTER_VERIFICATION_POP: "pop",
    pb.VOTER_VERIFICATION_CP_SIGNED: "cp_signed",
}


def _voter_record_view(v: "pb.VoterVerificationRecord") -> dict:
    """A sealed ``VoterVerificationRecord``, field for field, as the digest and voter checks take it."""
    return {
        "method": _VOTER_METHOD_WORDS.get(v.method, f"<unknown method {v.method}>"),
        "principal": v.principal,
        "content_digest": bytes(v.content_digest),
        "issued_at_ms": v.issued_at_ms,
        "expires_at_ms": v.expires_at_ms,
        "signature": bytes(v.signature),
        "signer_certificate": bytes(v.signer_certificate),
        "tenant": v.tenant,
        "namespace": v.namespace,
        "session_id": v.session_id,
        "opened_at_millis": v.opened_at_millis,
        "issuer": v.issuer,
        "audience": v.audience,
        "accepted_at_ms": v.accepted_at_ms,
    }


def _set_outcome_fields(
    req: "pb.ReportOutcomeRequest",
    reward: Optional[float],
    metrics: Optional[Mapping[str, float]],
    observed_at: Optional[ObservedAt],
) -> None:
    """Validate the BP-2 outcome fields (before any RPC) and set them on ``req``. An argument left at
    ``None`` (and an empty ``metrics``) leaves its field unset, so a caller that passes none of them
    sends the same bytes as before. Shared by the sync and async clients."""
    r, m, t = check_outcome_fields(reward, metrics, observed_at)
    if r is not None:
        req.reward = r
    if m:
        req.metrics.update(m)
    if t is not None:
        req.observed_at_millis = t


def _set_result(req: "pb.ReportOutcomeRequest", correct: Optional[bool]) -> None:
    """Say right, wrong or not given: ``correct=False`` alone is the same bytes as no answer. Called last,
    because "not given" needs one of the other fields. Shared by the sync and async clients."""
    if correct is not None:
        req.result = pb.OUTCOME_RESULT_RIGHT if req.correct else pb.OUTCOME_RESULT_WRONG
        return
    if not (
        req.HasField("label")
        or req.HasField("label_class")
        or req.HasField("reward")
        or req.metrics
    ):
        raise ValueError(
            "correct=None says nothing without a label, label_class, reward or metrics; "
            "the runtime refuses it with INVALID_ARGUMENT"
        )
    req.result = pb.OUTCOME_RESULT_NOT_GIVEN


def _set_label_fields(
    req: "pb.ReportOutcomeRequest",
    label: Optional[str],
    label_class: Optional[LabelClassArg],
    source_event_id: Optional[str],
    decision_context: Optional[str],
) -> None:
    """Validate the outcome label fields (before any RPC) and set them on ``req``. An argument left at
    ``None`` leaves its field unset, so a caller that passes none of them sends the same bytes as before.
    Shared by the sync and async clients."""
    lb, n, sid, ctx = check_label_fields(
        label, label_class, source_event_id, decision_context
    )
    if lb is not None:
        req.label = lb
    if n is not None:
        req.label_class = n
    if sid is not None:
        req.source_event_id = sid
    if ctx is not None:
        req.decision_context = ctx


def _check_idempotency_key(key: str) -> str:
    """The runtime's ``ReportOutcome`` key rule (#1154), checked before any network call: 1–128
    printable ASCII characters (U+0020..U+007E). Shared by the sync and async clients."""
    if not isinstance(key, str):
        raise TypeError(f"idempotency_key must be a str, got {type(key).__name__}")
    if not 1 <= len(key) <= 128 or not all(" " <= ch <= "~" for ch in key):
        raise ValueError(
            "idempotency_key must be 1-128 printable ASCII characters (U+0020..U+007E); "
            "the runtime refuses anything else with INVALID_ARGUMENT"
        )
    return key
