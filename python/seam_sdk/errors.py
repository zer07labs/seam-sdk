"""Seam SDK error taxonomy.

``SeamError`` is the base of everything the SDK raises. ``IssuerMismatchError`` is the one *client-side*
semantic error (a key-substitution signal from ``verify_decision``). Server-returned gRPC failures are
mapped to typed ``SeamRpcError`` subclasses keyed by status code — but each is **also** a
``grpc.RpcError`` with the usual ``.code()``/``.details()``, so existing ``except grpc.RpcError`` handlers
and ``.code()`` checks keep working unchanged. This is purely additive.

**This module is import-light, and that is a contract — not an accident.** It may import the standard
library and ``grpc``, and nothing else: no ``seam_sdk._gen``, no package-relative imports, and the
whole ``SeamError`` hierarchy stays defined *here* rather than split across modules.

``seam-adapters`` depends on that. It is adding a scheduled lane that loads **this one file** with
``importlib.util.spec_from_file_location`` and diffs the class hierarchy against its own
classification rosters, to catch a new non-RPC ``SeamError`` before a release rather than after — an
unclassified one resolves as a ``TransportFailure`` there, and under ``FAIL_OPEN`` that runs a gated
tool ungated. It reads the file rather than installing the package because ``_gen/`` is gitignored
and ``__init__.py`` imports it at import time, so a git install yields an unimportable package.

So an import added here has a cost that is invisible from inside this repo. ``buf``-free and
credential-free is the point. Enforced by ``python/tests/test_errors_is_import_light.py``; the
constraint and its escape hatch are stated in `seam-sdk#54
<https://github.com/zer07labs/seam-sdk/issues/54>`_ — if it ever needs to change, say so there
first, don't discover it downstream.
"""

from __future__ import annotations

import enum
import re
from typing import Optional

import grpc


class SeamError(Exception):
    """Base class for all Seam SDK errors."""


class CanonicalizationError(SeamError, ValueError, TypeError):
    """A tool input could not be JCS-canonicalized — raised by :func:`seam_sdk.canonicalize_tool_input`
    and by every public ``Authorize`` path.

    **Why it inherits three bases.** This is a widening, not a swap. Canonicalization already failed
    with a builtin ``ValueError`` (NaN, an integer JCS cannot render as itself) or a builtin
    ``TypeError`` (a non-string object key, an unserializable type), and a caller cannot predict which
    one a given input will trigger — so any existing ``except ValueError`` or ``except TypeError``
    around a canonicalizing call keeps working unchanged, while new code can classify it as a
    ``SeamError``. ``RecordDigestStripError`` subclasses ``ValueError`` for the same reason.

    **Why that classification matters here specifically** (seam-sdk#60, seam-adapters#59). A builtin
    escaping an SDK call is indistinguishable from a bug in the consumer's own code, so it lands in
    whatever generic arm treats failures as *availability* — and under ``FAIL_OPEN`` an availability
    failure runs the gated tool with zero RPCs sent. Naming the failure is what lets a consumer route
    it as an input error instead of an outage.

    **Residual, stated rather than hidden.** ``jcs_canonicalize`` called directly still raises
    builtins — both as ``seam_sdk.crypto.jcs_canonicalize`` and, more discoverably, as
    ``seam_sdk.jcs_canonicalize``, which is the same raw function re-exported at the package root. ``crypto.py`` may import ``cryptography`` and nothing else — seam-runtime's
    ``sdk-digest-parity`` gate loads that one file standalone — so it cannot import this module, while
    this module is where the taxonomy must live. Use :func:`seam_sdk.canonicalize_tool_input` to get
    the typed error. Tracked on seam-sdk#54, where the import-light contract is owned.
    """


class IssuerMismatchError(SeamError):
    """The fetched proof's issuer AID does not match the issuer the caller pinned out of band.

    Raised by :meth:`SeamClient.verify_decision`. This is a **distinct security signal** — a malicious
    server attempting to substitute its own issuer key — and must never be conflated with an ordinary
    cryptographically-invalid decision (which returns ``False``). Mirrors the Rust reference
    (``ClientError::Crypto("issuer AID mismatch…")``).
    """

    def __init__(self, proof_issuer: str, expected_issuer: str):
        self.proof_issuer = proof_issuer
        self.expected_issuer = expected_issuer
        super().__init__(
            f"issuer AID mismatch: proof carried {proof_issuer!r}, expected {expected_issuer!r}"
        )

    def __reduce__(self):
        # Same rebuild-from-real-arguments discipline as SeamRpcError below: Exception's default
        # pickling replays __init__ with the formatted message, which this two-arg __init__ rejects.
        return (type(self), (self.proof_issuer, self.expected_issuer))


class UnknownVerdictError(SeamError):
    """``Authorize`` returned a verdict this SDK version does not recognize (including the proto zero
    value ``AUTHORIZE_VERDICT_UNSPECIFIED``, which a correct server never emits).

    Growth policy (normative, from the proto): an unrecognized verdict MUST route to the adapter's
    FailPolicy — never to an implicit allow. Raising a typed error is how this SDK enforces that."""

    def __init__(self, raw_value: int, authorize_id: str = ""):
        self.raw_value = raw_value
        self.authorize_id = authorize_id
        super().__init__(
            f"unrecognized AuthorizeVerdict value {raw_value} "
            f"(authorize_id={authorize_id or '<none>'}); treat as failure, never allow"
        )

    def __reduce__(self):
        # Same rebuild-from-real-arguments discipline as SeamRpcError below.
        return (type(self), (self.raw_value, self.authorize_id))


class UnknownCollectiveVerdictError(SeamError):
    """A ``collective_outcome`` — on a ``DecisionResponse``, a ``SessionStep``, or inside a
    ``DecisionRecordView``'s recorded ``seal_attestation`` (read via
    :func:`~seam_sdk.seal_attestation_of`) — carried a ``CollectiveVerdict`` this SDK version does
    not recognize, including the proto zero value ``COLLECTIVE_VERDICT_UNSPECIFIED``, which a correct
    server never emits.

    ``decision_id`` may be ``""``: it is required on ``DecisionResponse`` and ``DecisionRecordView``
    but ``optional`` on ``SessionStep``, and an absent one renders as ``<none>`` rather than
    blocking the raise.

    Growth policy (normative, copied verbatim into the proto from ``AuthorizeVerdict``'s): any value
    a client does not recognize, INCLUDING ``COLLECTIVE_VERDICT_UNSPECIFIED``, MUST route to the
    adapter's FailPolicy, never to allow. Raising a typed error is how this SDK enforces that, for
    the same reason :class:`UnknownVerdictError` does on the Authorize path.

    Why an exception rather than a falsy return: proto3 makes ``0`` the silent default, so an
    unrecognized verdict read as a plain value is indistinguishable from "nothing was decided" — and
    the natural negative test (``verdict != DECLINED``) would then ALLOW on it, which is precisely
    the inversion the growth policy forbids."""

    def __init__(self, raw_value: int, decision_id: str = ""):
        self.raw_value = raw_value
        self.decision_id = decision_id
        super().__init__(
            f"unrecognized CollectiveVerdict value {raw_value} "
            f"(decision_id={decision_id or '<none>'}); treat as failure, never allow"
        )

    def __reduce__(self):
        # Same rebuild-from-real-arguments discipline as SeamRpcError below.
        return (type(self), (self.raw_value, self.decision_id))


class ProtocolViolationError(SeamError):
    """The server answered something the wire contract forbids — e.g. a TRANSFORM verdict with no
    ``transformed_input``. Typed (not a bare ``SeamError``) so adapters can route it to their
    hard-deny path: a caller that gated on truthiness would otherwise execute the ORIGINAL,
    unredacted input."""

    def __init__(self, message: str, authorize_id: str = ""):
        self.authorize_id = authorize_id
        super().__init__(message)


def _normalized_trailing_metadata(raw):
    """Reduce whatever a gRPC error hands back for trailing metadata to plain, picklable builtins.

    **Why normalize instead of storing the object.** The three shapes that reach here are
    ``grpc.aio.Metadata`` (aio), a tuple of ``grpc._common._Metadatum`` namedtuples (sync), and a
    plain tuple of pairs (hand-rolled stubs and interceptors). Storing any of them directly puts a
    grpc internal into ``__reduce__``'s payload, which makes unpickling depend on that class still
    living at the same import path in the *receiving* interpreter. ``grpc.aio.Metadata`` does pickle
    on grpcio 1.83, but this package's floor is ``grpcio>=1.64`` and nothing promises it there — so
    the property would be true by observation, which is the kind of guarantee this repo keeps
    finding out was never a guarantee. A tuple of ``(key, value)`` pairs is picklable by
    construction on every version.

    Values are passed through untouched: ``-bin`` keys carry ``bytes`` and everything else carries
    ``str``, and coercing either would corrupt the ``grpc-status-details-bin`` payload this exists to
    preserve. Keys are not lowercased — what the wire sent is what a caller gets.

    Returns ``None`` when there is nothing to record, which is deliberately distinct from ``()``.
    See :meth:`SeamRpcError.trailing_metadata`.
    """
    if raw is None:
        return None
    try:
        return tuple((k, v) for k, v in raw)
    except Exception:
        # A non-iterable, or items that are not pairs. "We have nothing from the wire" is the honest
        # answer; raising here would replace the server's real error with an error about reading it.
        return None


class SeamRpcError(SeamError, grpc.RpcError):
    """A server-returned gRPC error, typed by status code.

    Subclasses :class:`SeamError` **and** ``grpc.RpcError`` — so it is catchable as either, and exposes the
    standard ``code()``/``details()``/``trailing_metadata()`` accessors. Prefer catching a specific subclass
    (e.g. :class:`PermissionDeniedError`); the raw ``except grpc.RpcError`` still works too.
    """

    #: Set by ``report_outcome`` on the error it raises: ``True`` when the reply was lost, so the report may
    #: have been recorded (send it again with the SAME ``idempotency_key``), ``False`` when the runtime refused
    #: it. ``None`` when nothing is stated: every other call, and a failure before the report was sent.
    may_have_happened: bool | None = None

    def __init__(self, code: grpc.StatusCode, details: str, trailing_metadata=None):
        self._code = code
        self._details = details
        self._trailing_metadata = _normalized_trailing_metadata(trailing_metadata)
        super().__init__(f"{code.name}: {details}" if details else code.name)

    def __reduce__(self):
        # Exception's default pickling replays __init__ with `args` — the FORMATTED message, not the
        # (code, details) pair this __init__ takes — so unpickling raised TypeError. Rebuilding from
        # the real constructor arguments keeps these errors picklable across multiprocessing /
        # concurrent.futures boundaries, where a worker's typed error must survive the trip back.
        #
        # The third element is normalized to builtins by __init__, so widening this tuple did not
        # widen what pickle has to be able to reach. An OLD two-element pickle still loads, because
        # the third parameter has a default.
        args = (self._code, self._details, self._trailing_metadata)
        if self.may_have_happened is None:
            return (type(self), args)
        return (type(self), args, {"may_have_happened": self.may_have_happened})

    def code(self) -> grpc.StatusCode:
        return self._code

    def details(self) -> str:
        return self._details

    def trailing_metadata(self):
        """The server's trailing metadata as a tuple of ``(key, value)`` pairs, or ``None``.

        This is where ``grpc-status-details-bin`` travels, and with it any ``google.rpc.Status``
        detail — ``ErrorInfo``, ``RetryInfo``, ``BadRequest``. Before this existed a consumer could
        only reach them by walking ``__cause__`` until it found the raw ``grpc.RpcError``, which
        worked but rested on an implementation detail nothing documented and nothing tested
        (seam-sdk#119, asked by ``seam-adapters``).

        **``None`` and ``()`` are different answers, and the difference is the point.** ``None``
        means no trailing metadata was ever observed — the error was constructed directly, or the
        raw error had no such accessor. ``()`` means the wire was read and carried nothing. A
        consumer that conflates them cannot tell "the server told us nothing" from "we never
        asked", which is exactly the false green seam-sdk#119 raised.

        **Decoding is deliberately not done here.** Turning the ``-bin`` value into a
        ``google.rpc.Status`` needs ``google.rpc`` / ``grpc_status``, and this module may import the
        standard library and ``grpc`` and nothing else — see the module docstring and seam-sdk#54.
        Carrying the raw pairs needs no import at all; a caller that wants the decoded form imports
        the decoder itself, where the cost is theirs and visible.
        """
        return self._trailing_metadata

    def _seam_error_info(self):
        for type_url, value in _status_details(self._trailing_metadata):
            if type_url != _ERROR_INFO_TYPE:
                continue
            try:
                reason, domain, metadata = _decode_error_info(value)
            except (ValueError, UnicodeDecodeError):
                return None
            if domain == SEAM_ERROR_DOMAIN:
                return reason, metadata
        return None

    @property
    def reason(self) -> str | None:
        """Seam's error class — ``ErrorInfo.reason`` (domain ``seam.zer07labs.com``) from
        ``grpc-status-details-bin`` — or ``None`` when the server sent no such detail.

        ``PROTOCOL`` means MACP refused the call and :attr:`macp_code` names why; ``POLICY_DENIED``
        (``PERMISSION_DENIED``) is the bound policy refusing a commitment; ``QUOTA_EXCEEDED``
        (``RESOURCE_EXHAUSTED``) is load-shed, with :attr:`retry_after` — including, since
        seam-runtime#2761, ``IssueChallenge`` refusing because the runtime's nonce store is at
        capacity (it was ``UNAVAILABLE`` ``CHALLENGE_REFUSED``) — **retryable** after
        :attr:`retry_after`, never an identity failure and never a hard fault. ``REFUSAL_UNRECORDED``
        and ``CONFIG_STALE`` (``FAILED_PRECONDITION``) are a fault the runtime refused rather than
        risk, and a stale replica; ``COORDINATION`` (``INVALID_ARGUMENT``) also names a session id
        already in use (it was ``ALREADY_EXISTS`` ``SESSION_ALREADY_EXISTS``). Branch on these, never
        on message text.
        """
        info = self._seam_error_info()
        return info[0] if info else None

    @property
    def error_metadata(self) -> dict[str, str] | None:
        """``ErrorInfo.metadata`` of the Seam-domain error detail, as a fresh ``dict``, or ``None``
        when the server sent no such detail.

        This is where a refusal's structured facts travel. ``WRONG_CELL``
        (:data:`WRONG_CELL_REASON`) carries ``cell``, ``root_snapshot_id`` and ``root_generated_at``;
        ``PROTOCOL`` carries ``macp_code`` (also :attr:`macp_code`). Keys are whatever the server
        sent, unfiltered: the runtime grows them on its own schedule, and a client that cannot name
        a key must still be able to log it. A copy, so mutating it changes nothing on the error.
        """
        info = self._seam_error_info()
        return dict(info[1]) if info else None

    @property
    def macp_code(self) -> str | None:
        """MACP's own error code (``ErrorInfo.metadata["macp_code"]``) on a ``PROTOCOL`` refusal, or
        ``None``.

        Returned as the **raw string**, not an enum: MACP grows codes on its own schedule, and a client
        that cannot name a new code must still be able to log and route it. Present **only** when
        :attr:`reason` is ``PROTOCOL`` — every other error class has no ``macp_code`` by contract
        (seam-runtime ``docs/specs/error-model.md``), so a stray key on another reason is ignored rather
        than surfaced as if it were one.
        """
        info = self._seam_error_info()
        if not info or info[0] != PROTOCOL_REASON:
            return None
        return info[1].get("macp_code")

    @property
    def retry_after(self) -> float | None:
        """The server's ``google.rpc.RetryInfo.retry_delay`` in seconds, or ``None`` when it sent none.

        Carried on a load-shed refusal (``RESOURCE_EXHAUSTED``, reason ``QUOTA_EXCEEDED``, which since
        seam-runtime#2761 includes a full nonce store on ``IssueChallenge``) and on
        ``FAILED_PRECONDITION`` ``REFUSAL_UNRECORDED`` (1s, or jittered 0.5–1.5s on the seal verbs) and ``CONFIG_STALE`` (5s); it is read off
        whatever status carries it, not only ``RESOURCE_EXHAUSTED``. The SDK **does not retry for
        you**: it surfaces the delay so the caller's own retry policy can honour it before re-issuing.
        A refused admission challenge was never issued, so a retry asks for a fresh one.
        """
        for type_url, value in _status_details(self._trailing_metadata):
            if type_url == _RETRY_INFO_TYPE:
                try:
                    return _decode_retry_delay(value)
                except ValueError:
                    return None
        return None


#: The ``ErrorInfo.domain`` every Seam refusal carries (seam-runtime ``docs/specs/error-model.md``).
SEAM_ERROR_DOMAIN = "seam.zer07labs.com"
#: The one ``ErrorInfo.reason`` that carries a ``macp_code`` — MACP's own protocol refusals.
PROTOCOL_REASON = "PROTOCOL"
#: ``UNAVAILABLE`` (HTTP 503) with ``RetryInfo``: another runtime replica holds the live session's
#: lease, or the shared live-session store is briefly unreachable (seam-runtime k8s P6,
#: ``docs/specs/error-model.md``). The same call is safe to re-issue after the delay — the step
#: either never ran or its session write was dropped. A single-replica runtime never returns it.
SESSION_UNAVAILABLE_REASON = "SESSION_UNAVAILABLE"
#: ``PERMISSION_DENIED`` (HTTP 403): a subject the request binds (the opener/trust subject or an
#: ``on_behalf_of`` subject) carries a GDPR erasure tombstone in the tenant (seam-runtime#1774, runtime
#: 0.96.0). **Not retryable**: the same request is always refused. The message is a fixed string that
#: names no subject or commitment, so there is nothing to parse; branch on this reason only.
SUBJECT_ERASED_REASON = "SUBJECT_ERASED"
#: ``FAILED_PRECONDITION``: the call reached a cell that does not hold the caller's tenant
#: (seam-runtime k8s P15, D123; runtime 0.58.0). :attr:`SeamRpcError.error_metadata` names the
#: ``cell`` that answered and the fleet root it routed by (``root_snapshot_id``,
#: ``root_generated_at``). **Never retryable:** the same call to the same endpoint reaches the same
#: cell; the remedy is the routing (a stale router root, or a wrong ``x-seam-tenant``), not a retry.
WRONG_CELL_REASON = "WRONG_CELL"
#: ``FAILED_PRECONDITION`` with ``RetryInfo``: the caller's tenant is moving between cells
#: (seam-runtime k8s P16, ``docs/design/cells.md`` §7; runtime 0.59.0). New opens, authorizes and
#: one-shot decisions are refused while the source cell drains and seals; live sessions finish.
#: :attr:`SeamRpcError.error_metadata` names the ``move_id`` and the ``target_cell``, and
#: :attr:`SeamRpcError.retry_after` the delay (5s today). **Retryable:** the refusal lands before
#: any write, so the same call is safe to re-issue after the delay. Once the control plane flips the
#: tenant, a routed client reaches the target cell; a client pinned to the source cell gets
#: :data:`WRONG_CELL` instead, which is not retryable. A move outlasts its live sessions, so wrap
#: it with a ``budget_s`` sized for the drain, not the default.
TENANT_MOVING_REASON = "TENANT_MOVING"
#: ``FAILED_PRECONDITION`` with ``RetryInfo`` (HTTP 409 + ``Retry-After``): the runtime reached a
#: commit-time refusal (a policy or scope denial) but could not write its chained audit entry, so the
#: refusal is **not delivered as final** (seam-runtime Authorize D3, ``docs/specs/error-model.md``
#: §REFUSAL_UNRECORDED). The call applied nothing: an interactive session stays open, a one-shot run is
#: dropped. **Never an allow** — it is a refusal of unknown outcome, so no fail policy may run the action
#: on it. **Retryable:** re-issue the same call after :attr:`SeamRpcError.retry_after` (1s on most paths;
#: Authorize and Admit draw it per refusal from [0.5s, 1.5s), so HTTP ``Retry-After`` reads 1 or 2 —
#: seam-runtime FAILOPEN-2); it is evaluated afresh and usually answers the refusal itself. It is not a
#: session-lease refusal (:func:`is_session_unavailable` is False). The proof of a replay-guarded write
#: was burned at admission, so the client drops that ticket exactly as for ``TENANT_MOVING``. Branch on
#: this reason, never the message.
REFUSAL_UNRECORDED_REASON = "REFUSAL_UNRECORDED"
#: ``FAILED_PRECONDITION`` with ``RetryInfo`` 5s (HTTP 409 + ``Retry-After``): this replica has not
#: confirmed its governing config with the control plane inside the staleness bound, so it refuses
#: before admitting anything. Since seam-runtime#2761 a stale tenant directory answers it on
#: ``IssueChallenge`` and on every admission. The call applied nothing; the remedy is to wait out the
#: replica's sync, then send the same call again — the opt-in
#: :func:`~seam_sdk.retry.load_shed_retry_classifier` does that. Not in :func:`is_retryable` (a blind
#: re-invoke is not its remedy) and never an allow. Which config is stale is in the message text only,
#: so branch on this reason, never the message.
CONFIG_STALE_REASON = "CONFIG_STALE"
#: ``UNAVAILABLE`` (HTTP 503), no ``RetryInfo``: the tenant's key custody refused to open a key (a KEK
#: revoked or disabled, a KMS unreachable).
#: On ``GetAuthorizeRecord`` it surfaces as :class:`AuthorizeRecordUnavailableError`. Deliberately
#: **not** :func:`is_retryable` on its own: on a write the refusal's side effects are the call's, not
#: the SDK's, to judge.
KEY_ACCESS_DENIED_REASON = "KEY_ACCESS_DENIED"
#: ``FAILED_PRECONDITION`` (HTTP 409), no ``RetryInfo``: the control plane drained the agent version
#: this open or one-shot decision was admitted under, and the drain floor passed the snapshot
#: generation it was admitted at (seam-runtime DC2 S5). Returned only by ``OpenSession`` (at
#: registration) and ``RunDecision`` (at its one-shot seal); nothing is registered or sealed.
#: :attr:`SeamRpcError.error_metadata` carries ``admitted_generation`` and ``floor_generation``
#: (decimal strings). **Not retryable as the same call** (never :func:`is_retryable`): the remedy is
#: to REOPEN, which re-admits against the current snapshot, and the runtime resolves the pin
#: server-side — no request names a version. :meth:`seam_sdk.SeamClient.run_decision` and
#: :meth:`~seam_sdk.SeamClient.open_session` reopen ONCE by themselves (D-VERSION-DRAINED); a second
#: refusal propagates typed. Any other verb that surfaces it means the session is gone: open a new one.
#: A runtime that never sends it leaves every call unchanged.
VERSION_DRAINED_REASON = "VERSION_DRAINED"
#: ``FAILED_PRECONDITION`` (HTTP 409), no ``RetryInfo``: an earlier release of the runtime opened this session and
#: did not seal it, and the runtime's stored form has changed since. Every call on the session gets it, and it is
#: never sealed. **Final** (never :func:`is_retryable`): open a new session with a new id. A session that was sealed
#: before the upgrade still answers with its record. Runtimes after 0.247.0 send it.
SESSION_FROM_OLD_RELEASE_REASON = "SESSION_FROM_OLD_RELEASE"

#: The flow that the caller asserted is not the flow of its namespace, or the namespace has none. Never names
#: the real flow. Read it with :func:`flow_refusal`.
FLOW_MISMATCH = "FLOW_MISMATCH"
#: A flow was asserted, but the call is not signed by the agent that decides. Read it with :func:`flow_refusal`.
FLOW_ASSERTION_UNSIGNED = "FLOW_ASSERTION_UNSIGNED"

#: ``INVALID_ARGUMENT`` (HTTP 413), no ``RetryInfo``: the decision is over a size limit of the door. Final:
#: the same request is refused every time. :func:`content_refusal` says which limit.
TOO_LARGE_REASON = "TOO_LARGE"

#: ``FAILED_PRECONDITION`` (HTTP 409), no ``RetryInfo``: the request has a message part, but this cell has
#: no store for parts. Final, like :data:`TOO_LARGE_REASON`.
NO_CONTENT_STORE_REASON = "NO_CONTENT_STORE"

_STATUS_DETAILS_KEY = "grpc-status-details-bin"
_ERROR_INFO_TYPE = "type.googleapis.com/google.rpc.ErrorInfo"
_RETRY_INFO_TYPE = "type.googleapis.com/google.rpc.RetryInfo"


class _Truncated(ValueError):
    pass


def _varint(buf: bytes, i: int):
    shift = 0
    out = 0
    while True:
        if i >= len(buf) or shift > 63:
            raise _Truncated()
        b = buf[i]
        i += 1
        out |= (b & 0x7F) << shift
        if not b & 0x80:
            return out, i
        shift += 7


def _fields(buf: bytes):
    """Yield ``(field_number, wire_type, value)`` over one protobuf message. Length-delimited values
    are ``bytes``, varints are ``int``; fixed32/fixed64 are skipped over. Raises on a malformed buffer.

    Hand-rolled on purpose: decoding ``google.rpc.Status`` with the real classes needs
    ``googleapis-common-protos``, and this module may import the standard library and ``grpc`` only
    (seam-sdk#54). Three message shapes are read — ``Status``, ``Any``, ``ErrorInfo``/``RetryInfo`` —
    and nothing here is trusted beyond "a string the server sent".
    """
    i = 0
    while i < len(buf):
        key, i = _varint(buf, i)
        num, wt = key >> 3, key & 7
        if wt == 0:
            v, i = _varint(buf, i)
        elif wt == 2:
            n, i = _varint(buf, i)
            if i + n > len(buf):
                raise _Truncated()
            v, i = buf[i : i + n], i + n
        elif wt == 1:
            i += 8
            v = None
        elif wt == 5:
            i += 4
            v = None
        else:
            raise _Truncated()
        if i > len(buf):
            raise _Truncated()
        yield num, wt, v


def _status_details(trailing) -> list:
    """The ``(type_url, value)`` pairs of ``google.rpc.Status.details`` in ``trailing``, or ``[]``.

    A malformed or absent payload yields ``[]`` — the typed error must never be displaced by a failure
    to read metadata about it, which is the same rule :func:`map_rpc_error` applies to the accessor.
    """
    if not trailing:
        return []
    raw = None
    for k, v in trailing:
        if isinstance(k, str) and k.lower() == _STATUS_DETAILS_KEY:
            raw = v
    if not isinstance(raw, (bytes, bytearray)):
        return []
    out = []
    try:
        for num, wt, v in _fields(bytes(raw)):
            if num == 3 and wt == 2:
                type_url, value = "", b""
                for an, awt, av in _fields(v):
                    if an == 1 and awt == 2:
                        type_url = av.decode("utf-8")
                    elif an == 2 and awt == 2:
                        value = av
                out.append((type_url, value))
    except (ValueError, UnicodeDecodeError):
        return []
    return out


def _decode_error_info(value: bytes):
    reason, domain, metadata = "", "", {}
    for num, wt, v in _fields(value):
        if wt != 2:
            continue
        if num == 1:
            reason = v.decode("utf-8")
        elif num == 2:
            domain = v.decode("utf-8")
        elif num == 3:
            mk, mv = "", ""
            for en, ewt, ev in _fields(v):
                if en == 1 and ewt == 2:
                    mk = ev.decode("utf-8")
                elif en == 2 and ewt == 2:
                    mv = ev.decode("utf-8")
            metadata[mk] = mv
    return reason, domain, metadata


def _decode_retry_delay(value: bytes):
    for num, wt, v in _fields(value):
        if num == 1 and wt == 2:
            seconds, nanos = 0, 0
            for dn, dwt, dv in _fields(v):
                if dn == 1 and dwt == 0:
                    seconds = dv - (1 << 64) if dv >= 1 << 63 else dv
                elif dn == 2 and dwt == 0:
                    nanos = dv - (1 << 64) if dv >= 1 << 63 else dv
            return seconds + nanos / 1e9
    return None


class InvalidArgumentError(SeamRpcError):
    """`INVALID_ARGUMENT` — e.g. an empty erasure ``tenant`` or a wrong ``confirm_count``."""


class FailedPreconditionError(SeamRpcError):
    """`FAILED_PRECONDITION` — the server's state does not admit the request yet.

    **A policy refusal of a session commit is no longer this error.** Until the protocol pass it was;
    the runtime now answers a ``POLICY_DENIED`` with ``PERMISSION_DENIED``, the MACP error-code
    registry's status (RFC-MACP-0006 §13) — see :class:`PermissionDeniedError`. A refusal the runtime
    could not record is this error with reason ``REFUSAL_UNRECORDED`` (:func:`is_refusal_unrecorded`):
    retryable, and never an allow.
    """


class PermissionDeniedError(SeamRpcError):
    """`PERMISSION_DENIED` — shared by five refusal classes, so **branch on** :attr:`reason`, **never
    on the status or the message text**:

    * ``POLICY_DENIED`` — the bound coordination policy refused the commitment (ballots, objections,
      evaluation, or a round with no APPROVE/REJECT ballot at all, seam-runtime#565). Replay refusals
      (policy unavailable, policy mismatch, replay diverged) are ``POLICY_DENIED`` too. **Not
      terminal and not retryable as-is**: the session is still live; do the missing thing (cast
      ballots, address objections) and commit again. No ``macp_code`` by contract.
    * ``SCOPE_DENIED`` — the caller's credential lacks the scope for the action (the R8 floor).
    * ``FACT_ATTESTOR_REJECTED`` — a fact's attestor is not accepted.
    * ``PROTOCOL`` with :attr:`macp_code` ``FORBIDDEN`` — MACP refused the sender.
    * ``SUBJECT_ERASED`` — a subject the request binds has been erased in the tenant (runtime 0.96.0).
      **Not retryable**; see :func:`is_subject_erased`.
    """


class UnauthenticatedError(SeamRpcError):
    """`UNAUTHENTICATED` — a missing or invalid management operator token, or a refused admission
    ticket / request credential on the data plane.

    On the data plane the SDK has already refreshed the ticket once before you see this from
    ``authorize``, a credentialed read (``session_status``, ``get_decision``, ``replay_decision``,
    ``get_commitment_proof``/``verify_decision``, ``get_escalation``) or ``report_outcome`` (#275):
    raised from those, it is the SECOND rejection. Every other credentialed write raises it on the
    first. The runtime gives every ticket failure, and some scope refusals, one byte-identical
    message, so do not branch on the text.
    """


class NotFoundError(SeamRpcError):
    """`NOT_FOUND` — e.g. an unknown decision id."""


class AlreadyExistsError(SeamRpcError):
    """`ALREADY_EXISTS`."""


class ResourceExhaustedError(SeamRpcError):
    """`RESOURCE_EXHAUSTED` — e.g. an erasure exceeding the per-call cap."""


class UnavailableError(SeamRpcError):
    """`UNAVAILABLE` — transport/server not reachable, or a capacity refusal the caller may retry.

    A runtime from before seam-runtime#2761 answers a full nonce store on ``IssueChallenge`` with
    :attr:`reason` ``CHALLENGE_REFUSED`` here (HTTP 503 on the REST surface): **retryable** after
    :attr:`retry_after` with a fresh challenge. A current runtime never sends it: a full store is
    ``RESOURCE_EXHAUSTED`` ``QUOTA_EXCEEDED`` on :class:`ResourceExhaustedError` (HTTP 429 +
    ``Retry-After``), a store fault is ``FAILED_PRECONDITION`` ``REFUSAL_UNRECORDED``, and the HTTP
    in-flight shed is a 429 ``QUOTA_EXCEEDED`` with ``Retry-After: 1`` rather than a plain 503.
    ``GATE_UNAVAILABLE`` stays here on purpose (the Gate outage class). The SDK itself never retries a load-shed — including when it is
    the refresh ``Admit`` of a credentialed call's one ticket refresh (#275): that failure propagates
    typed, never looped.
    """


#: Stable typed governing refusal, emitted by seamd >= 0.82.0.
NOT_GOVERNED_REASON = "namespace_not_governed"


def is_not_governed(exc: BaseException) -> bool:
    """Recognise INVALID_ARGUMENT by reason, then COORDINATION's cause; never message text."""
    if not isinstance(exc, InvalidArgumentError):
        return False
    if exc.reason == NOT_GOVERNED_REASON:
        return True
    return (
        exc.reason == "COORDINATION"
        and (exc.error_metadata or {}).get("cause") == NOT_GOVERNED_REASON
    )


def flow_refusal(exc: BaseException) -> Optional[str]:
    """:data:`FLOW_MISMATCH` or :data:`FLOW_ASSERTION_UNSIGNED` when ``exc`` refuses an asserted flow, else
    ``None``. Nothing was decided. The runtime sends both as ``PERMISSION_DENIED`` ``SCOPE_DENIED``, with the
    name as the whole message."""
    if not isinstance(exc, PermissionDeniedError) or exc.reason != "SCOPE_DENIED":
        return None
    text = exc.details()
    return text if text in (FLOW_MISMATCH, FLOW_ASSERTION_UNSIGNED) else None


def is_session_unavailable(exc: BaseException) -> bool:
    """True when ``exc`` is the runtime's ``SESSION_UNAVAILABLE`` refusal: an
    :class:`UnavailableError` whose :attr:`~SeamRpcError.reason` is
    :data:`SESSION_UNAVAILABLE_REASON`. Any other ``UNAVAILABLE`` — a dead transport, a
    pre-#2761 runtime's ``CHALLENGE_REFUSED`` — is False."""
    return (
        isinstance(exc, UnavailableError) and exc.reason == SESSION_UNAVAILABLE_REASON
    )


def is_subject_erased(exc: BaseException) -> bool:
    """True when ``exc`` is the runtime's ``SUBJECT_ERASED`` refusal: a
    :class:`PermissionDeniedError` whose :attr:`~SeamRpcError.reason` is
    :data:`SUBJECT_ERASED_REASON`. Never :func:`is_retryable`."""
    return (
        isinstance(exc, PermissionDeniedError) and exc.reason == SUBJECT_ERASED_REASON
    )


def is_wrong_cell(exc: BaseException) -> bool:
    """True when ``exc`` is the runtime's ``WRONG_CELL`` refusal: a
    :class:`FailedPreconditionError` whose :attr:`~SeamRpcError.reason` is
    :data:`WRONG_CELL_REASON`. Never :func:`is_retryable`."""
    return isinstance(exc, FailedPreconditionError) and exc.reason == WRONG_CELL_REASON


def is_tenant_moving(exc: BaseException) -> bool:
    """True when ``exc`` is the runtime's ``TENANT_MOVING`` refusal: a
    :class:`FailedPreconditionError` whose :attr:`~SeamRpcError.reason` is
    :data:`TENANT_MOVING_REASON`. :func:`is_retryable`, unlike :func:`is_wrong_cell`."""
    return (
        isinstance(exc, FailedPreconditionError) and exc.reason == TENANT_MOVING_REASON
    )


def is_version_drained(exc: BaseException) -> bool:
    """True when ``exc`` is the runtime's ``VERSION_DRAINED`` refusal: a
    :class:`FailedPreconditionError` whose :attr:`~SeamRpcError.reason` is
    :data:`VERSION_DRAINED_REASON`. Never :func:`is_retryable`: re-sending the same call is not the
    remedy, reopening is (see :data:`VERSION_DRAINED_REASON`)."""
    return (
        isinstance(exc, FailedPreconditionError)
        and exc.reason == VERSION_DRAINED_REASON
    )


def is_refusal_unrecorded(exc: BaseException) -> bool:
    """True when ``exc`` is the runtime's ``REFUSAL_UNRECORDED`` refusal: a
    :class:`FailedPreconditionError` whose :attr:`~SeamRpcError.reason` is
    :data:`REFUSAL_UNRECORDED_REASON`. :func:`is_retryable`; never an allow."""
    return (
        isinstance(exc, FailedPreconditionError)
        and exc.reason == REFUSAL_UNRECORDED_REASON
    )


def is_config_stale(exc: BaseException) -> bool:
    """True when ``exc`` is the runtime's ``CONFIG_STALE`` refusal: a
    :class:`FailedPreconditionError` whose :attr:`~SeamRpcError.reason` is
    :data:`CONFIG_STALE_REASON`. Retried by the opt-in load-shed classifier after its
    :attr:`~SeamRpcError.retry_after`; not :func:`is_retryable`; never an allow."""
    return (
        isinstance(exc, FailedPreconditionError) and exc.reason == CONFIG_STALE_REASON
    )


class ContentRefusal(str, enum.Enum):
    """Why the door refused a decision's content for good. The value is the wire word, carried as
    ``ErrorInfo.metadata["reason_code"]``."""

    #: The sealed entry.
    ENTRY_TOO_LARGE = "entry_too_large"
    #: The text of a decision, or one participant's share of it.
    TEXT_BUDGET = "text_budget"
    TOO_MANY_MESSAGES = "too_many_messages"
    #: One part, or all parts together.
    PART_TOO_LARGE = "part_too_large"
    #: Too many items, or a session resumed too often (the older meaning of this code).
    TOO_MANY_ITEMS = "too_many_items"
    #: This cell has no store for message parts.
    NO_CONTENT_STORE = "no_content_store"

    def __str__(self) -> str:
        return self.value


def content_refusal(exc: BaseException) -> Optional[ContentRefusal]:
    """Which final content refusal ``exc`` is, or ``None``.

    Final: the same request is refused again, so never retry it, and never read it as "Seam is away" (it
    is not an :class:`UnavailableError`). Never :func:`is_retryable`, and no classifier of this SDK retries
    it. A used-up byte budget is another refusal (``RESOURCE_EXHAUSTED`` with a wait): ``None`` here."""
    if isinstance(exc, InvalidArgumentError) and exc.reason == TOO_LARGE_REASON:
        final = set(ContentRefusal) - {ContentRefusal.NO_CONTENT_STORE}
    elif (
        isinstance(exc, FailedPreconditionError)
        and exc.reason == NO_CONTENT_STORE_REASON
    ):
        final = {ContentRefusal.NO_CONTENT_STORE}
    else:
        return None
    code = (exc.error_metadata or {}).get("reason_code")
    return next((r for r in final if r.value == code), None)


def is_retryable(exc: BaseException) -> bool:
    """True when re-invoking the same SDK call, unchanged, is safe and is the remedy. Today that is
    exactly :func:`is_session_unavailable`, :func:`is_tenant_moving`, :func:`is_refusal_unrecorded` or
    :func:`is_authorize_record_unavailable` (a read; bounded, and possibly permanent). Deliberately narrow: the runtime's other retryable
    refusals each need a different recovery first (``QUOTA_EXCEEDED`` and ``CONFIG_STALE`` a wait for
    their hint, a fact conflict a re-read chain head), so a blind re-invoke is not their remedy. ``VERSION_DRAINED`` is
    excluded on purpose (:func:`is_version_drained`): its remedy is a reopen. Classification only:
    the SDK still never retries on its own; :func:`seam_sdk.with_session_retry` is the opt-in loop."""
    return (
        is_session_unavailable(exc)
        or is_tenant_moving(exc)
        or is_refusal_unrecorded(exc)
        or is_authorize_record_unavailable(exc)
    )


class AuthorizeRecordNotFoundError(NotFoundError):
    """``GetAuthorizeRecord`` found nothing this caller may read (runtime 0.153.0, seam-runtime R5b).

    One error for every miss: an unknown id, another tenant's id, an id outside the caller's namespace
    scope, an expired or erased record, a tenant whose ``authorize_records`` section is absent or refused,
    an unenrolled caller, and (subject enforcement off) a call with no proven subject. The runtime makes
    these indistinguishable on purpose and its message never echoes the id, so there is nothing to parse:
    catch this class. Not retryable. A :class:`NotFoundError`, so an existing ``except NotFoundError``
    still catches it."""


class AuthorizeRecordUnavailableError(UnavailableError):
    """``GetAuthorizeRecord`` could not be served right now (``UNAVAILABLE``, HTTP 503).

    In scope, the runtime answers this when the tenant's key custody refuses to open the record
    (``ErrorInfo.reason`` :data:`KEY_ACCESS_DENIED_REASON`, no ``RetryInfo``); a transport failure on
    this read is the same class. It is :func:`is_retryable` — the read writes nothing, so re-invoking it
    is safe — but only **bounded**, under :func:`seam_sdk.with_session_retry`'s attempt and budget caps.
    It may never clear: a key revoked or disabled stays refused until its owner restores it, which may
    be never. Never retry it indefinitely, and never read it as a miss. (A crypto-shredded tenant's
    records are a miss: :class:`AuthorizeRecordNotFoundError`.) An :class:`UnavailableError`, so an existing ``except UnavailableError`` still catches it."""


def _authorize_record_error(exc: SeamRpcError) -> SeamRpcError:
    """Retype a ``GetAuthorizeRecord`` failure: every ``NOT_FOUND`` is
    :class:`AuthorizeRecordNotFoundError`, every ``UNAVAILABLE`` :class:`AuthorizeRecordUnavailableError`.
    By status code only, never the message. Anything else is returned unchanged."""
    cls = {
        grpc.StatusCode.NOT_FOUND: AuthorizeRecordNotFoundError,
        grpc.StatusCode.UNAVAILABLE: AuthorizeRecordUnavailableError,
    }.get(exc.code())
    if cls is None or isinstance(exc, cls):
        return exc
    return cls(exc.code(), exc.details(), exc.trailing_metadata())


def is_authorize_record_unavailable(exc: BaseException) -> bool:
    """True when ``exc`` is :class:`AuthorizeRecordUnavailableError`. :func:`is_retryable`, bounded:
    it may be permanent (a key that stays revoked)."""
    return isinstance(exc, AuthorizeRecordUnavailableError)


class AbortedError(SeamRpcError):
    """`ABORTED` — today exactly one refusal: ``GATE_ANSWER_LOST`` (runtime 0.162.0, Stage B SB-F1).

    The Gate's answer was lost before the seal: nothing was sealed and the decision id is not claimed.
    The remedy is a **new attempt** (re-issue the commit; the runtime picks a new ``ask_id`` for the same
    decision id), never the outage path: see :func:`gate_retry`. Before 0.162.0 an ``ABORTED`` mapped to
    :class:`InternalError`; it is its own class so a caller cannot mistake it for a hard fault. Branch on
    :func:`gate_refusal`, never on this class alone: an ``ABORTED`` without a Gate reason is not a Gate
    refusal.
    """


#: The Gate refusal codes (``seam_traits::GateRefusalCode``; seam-runtime ``docs/specs/error-model.md``
#: "Gate refusals", frozen by L0.5c: codes are added, never renamed or re-classed). The wire carries each
#: as ``ErrorInfo.reason`` in the Seam domain. ``PAUSED`` and ``INVALID_CASE`` are unprefixed; every other
#: code starts ``GATE_``, and an unknown ``GATE_*`` reason is still a Gate refusal (:func:`gate_refusal`
#: returns it raw), never the outage class.
GATE_DISAGREES_REASON = "GATE_DISAGREES"
GATE_ESCALATE_REASON = "GATE_ESCALATE"
#: The one Gate **outage class** (gRPC ``UNAVAILABLE``, HTTP 503): the only Gate code a ``FAIL_OPEN``
#: policy may run ungated. :func:`is_gate_outage` is true for this reason and nothing else.
GATE_UNAVAILABLE_REASON = "GATE_UNAVAILABLE"
GATE_INVALID_RESPONSE_REASON = "GATE_INVALID_RESPONSE"
GATE_REJECTED_REASON = "GATE_REJECTED"
#: ``FAILED_PRECONDITION`` (HTTP 409): the Gate answer's act-by passed before the seal. Get a fresh
#: answer and seal again (:attr:`GateRetry.RESEAL`). Never the outage class.
GATE_ANSWER_EXPIRED_REASON = "GATE_ANSWER_EXPIRED"
#: ``ABORTED`` (HTTP 409): the Gate answer was lost; nothing sealed. Re-ask as a new attempt
#: (:attr:`GateRetry.NEW_ATTEMPT`). Never the outage class.
GATE_ANSWER_LOST_REASON = "GATE_ANSWER_LOST"
#: ``FAILED_PRECONDITION`` (HTTP 409, L0.5c): the answer is older than the ``gate_policy`` floor, or its
#: projection differs from the cached policy, after the runtime's one retry. ``retry_class`` ``fallback``.
GATE_STALE_ANSWER_REASON = "GATE_STALE_ANSWER"
#: ``FAILED_PRECONDITION`` (HTTP 409, L0.5c): the domain is paused or its automation withdrawn. Nothing is
#: sealed. ``retry_class`` ``wait``. Unprefixed on the wire.
GATE_PAUSED_REASON = "PAUSED"
#: ``INVALID_ARGUMENT`` (HTTP 400, L0.5c): the typed case fails the domain's case schema, or differs from
#: the case its unit or ``prepare_id`` is bound to. ``retry_class`` ``fix_input``. Unprefixed on the wire.
GATE_INVALID_CASE_REASON = "INVALID_CASE"
#: ``INVALID_ARGUMENT`` (HTTP 400, L0.5c): the request sets a decision-lifecycle field (or calls
#: ``PrepareDecision``) that this runtime does not implement. Refused, never ignored. ``retry_class``
#: ``upgrade``; ``field`` names the first offending field (absent for the ``PrepareDecision`` verb).
GATE_LIFECYCLE_NOT_BUILT_REASON = "GATE_LIFECYCLE_NOT_BUILT"
#: Every Gate refusal code, in the runtime's declaration order (``GateRefusalCode::ALL``, eleven). Three
#: codes were inserted for L0.5c, so positions after ``GATE_REJECTED`` moved: key on the value.
GATE_REFUSAL_REASONS = (
    GATE_DISAGREES_REASON,
    GATE_ESCALATE_REASON,
    GATE_UNAVAILABLE_REASON,
    GATE_INVALID_RESPONSE_REASON,
    GATE_REJECTED_REASON,
    GATE_STALE_ANSWER_REASON,
    GATE_PAUSED_REASON,
    GATE_INVALID_CASE_REASON,
    GATE_ANSWER_EXPIRED_REASON,
    GATE_ANSWER_LOST_REASON,
    GATE_LIFECYCLE_NOT_BUILT_REASON,
)
#: The two Gate codes without the ``GATE_`` prefix. Recognised by exact match only.
_UNPREFIXED_GATE_REASONS = frozenset((GATE_PAUSED_REASON, GATE_INVALID_CASE_REASON))
#: ``FAILED_PRECONDITION`` (seam-runtime ``docs/specs/error-model.md``): a step arrived past a gap in the
#: transcript the server holds. ``ErrorInfo.metadata["last_step_held"]`` is the highest step it holds;
#: re-send this participant's later steps, then retry. Not written until SB-F6.
STEP_GAP_REASON = "STEP_GAP"
_U32_DECIMAL = re.compile(r"0|[1-9][0-9]{0,9}")
_U32_MAX = 0xFFFF_FFFF
#: The two runtime texts of a refused admission nonce (``seam-trust-aitp``). Not test-pinned runtime-side,
#: so they are a logging hint only (:func:`refused_challenge_hint`), never what a decision keys on.
REFUSED_CHALLENGE_TEXTS = (
    "unknown or already-used admission challenge",
    "admission challenge expired",
)


class GateRetry(enum.Enum):
    """What a Gate act-by refusal asks the client to do. Both re-issue the commit; the label is for logging.

    Superseded by :class:`GateRetryClass` (:func:`gate_retry_class`), the runtime's own wire classification
    of every Gate code, in which both act-by codes are ``reask``. Kept, unchanged, for existing callers.
    """

    #: ``GATE_ANSWER_EXPIRED``: a fresh Gate answer, then seal again.
    RESEAL = "RESEAL"
    #: ``GATE_ANSWER_LOST``: re-ask as a new attempt (same decision id, new runtime-chosen ``ask_id``).
    NEW_ATTEMPT = "NEW_ATTEMPT"


class GateRetryClass(str, enum.Enum):
    """How a client recovers from a Gate refusal: the runtime's ``GateRetryClass``, carried as
    ``ErrorInfo.metadata["retry_class"]`` on every Gate refusal. The value is the wire word."""

    #: Commit the answer's instruction under the same unit before ``respond_by_ms`` (``GATE_DISAGREES``).
    COMPLY = "comply"
    #: Follow the flow's escalation path (``GATE_ESCALATE``).
    ESCALATE = "escalate"
    #: Retry later with backoff (``GATE_UNAVAILABLE``, ``GATE_INVALID_RESPONSE``).
    RETRY_LATER = "retry_later"
    #: Fix the request; never resend it unchanged (``GATE_REJECTED``, ``INVALID_CASE``).
    FIX_INPUT = "fix_input"
    #: Ask again (a new ``ask_id``) under the same decision id, then commit (the two act-by codes).
    REASK = "reask"
    #: Ask again; the runtime applies the domain's fallback if still stale. Never applied client-side
    #: (``GATE_STALE_ANSWER``).
    FALLBACK = "fallback"
    #: Wait for the domain's resume (``PAUSED``).
    WAIT = "wait"
    #: The runtime lacks the feature: upgrade it, or stop sending the field (``GATE_LIFECYCLE_NOT_BUILT``).
    UPGRADE = "upgrade"

    def __str__(self) -> str:
        # The wire word on every Python version: a (str, Enum) prints its member name on 3.11+.
        return self.value


#: The frozen code → class table (``GateRefusalCode::retry_class``). A known code's class never comes
#: from the wire: the contract fixes it, so a trailer cannot re-class it.
_GATE_RETRY_CLASS = {
    GATE_DISAGREES_REASON: GateRetryClass.COMPLY,
    GATE_ESCALATE_REASON: GateRetryClass.ESCALATE,
    GATE_UNAVAILABLE_REASON: GateRetryClass.RETRY_LATER,
    GATE_INVALID_RESPONSE_REASON: GateRetryClass.RETRY_LATER,
    GATE_REJECTED_REASON: GateRetryClass.FIX_INPUT,
    GATE_STALE_ANSWER_REASON: GateRetryClass.FALLBACK,
    GATE_PAUSED_REASON: GateRetryClass.WAIT,
    GATE_INVALID_CASE_REASON: GateRetryClass.FIX_INPUT,
    GATE_ANSWER_EXPIRED_REASON: GateRetryClass.REASK,
    GATE_ANSWER_LOST_REASON: GateRetryClass.REASK,
    GATE_LIFECYCLE_NOT_BUILT_REASON: GateRetryClass.UPGRADE,
}
_GATE_RETRY_CLASS_BY_WIRE = {c.value: c for c in GateRetryClass}


def gate_refusal(exc: BaseException) -> Optional[str]:
    """The Gate refusal code (``ErrorInfo.reason``, Seam domain) ``exc`` carries, or ``None``.

    Keyed on the reason, never on the status: the same code under ``ABORTED`` or ``FAILED_PRECONDITION``
    classifies the same. ``PAUSED`` and ``INVALID_CASE`` are recognised by exact match; an unknown
    ``GATE_*`` code is returned raw, so a newer runtime's code is still recognisably a Gate refusal.
    """
    if not isinstance(exc, SeamRpcError):
        return None
    reason = exc.reason
    if reason is None:
        return None
    if reason.startswith("GATE_") or reason in _UNPREFIXED_GATE_REASONS:
        return reason
    return None


def _gate_metadata(exc: BaseException) -> dict:
    """The Seam-domain ``ErrorInfo.metadata`` of ``exc``, or an empty dict."""
    return (exc.error_metadata if isinstance(exc, SeamRpcError) else None) or {}


def gate_retry_class(exc: BaseException) -> Optional[GateRetryClass]:
    """How to recover from the Gate refusal ``exc`` carries, or ``None`` when it carries none.

    A known code answers from the frozen table. An unknown ``GATE_*`` code answers with the wire
    ``retry_class`` when that is a known class, else ``None`` (handle it generically).
    """
    code = gate_refusal(exc)
    if code is None:
        return None
    known = _GATE_RETRY_CLASS.get(code)
    if known is not None:
        return known
    raw = _gate_metadata(exc).get("retry_class")
    return _GATE_RETRY_CLASS_BY_WIRE.get(raw) if isinstance(raw, str) else None


def gate_refusal_field(exc: BaseException) -> Optional[str]:
    """The offending request field a Gate refusal names (``ErrorInfo.metadata["field"]``), or ``None``.

    Set by ``INVALID_CASE`` and ``GATE_LIFECYCLE_NOT_BUILT`` when the refusing site knows it; never set
    for the ``PrepareDecision`` verb's own refusal. ``None`` for anything that is not a Gate refusal.
    """
    if gate_refusal(exc) is None:
        return None
    raw = _gate_metadata(exc).get("field")
    return raw if isinstance(raw, str) and raw else None


def is_lifecycle_not_built(exc: BaseException) -> bool:
    """True when ``exc`` is ``GATE_LIFECYCLE_NOT_BUILT``: the runtime does not implement the
    decision-lifecycle field or verb the call used. Upgrade the runtime, or stop sending it."""
    return gate_refusal(exc) == GATE_LIFECYCLE_NOT_BUILT_REASON


def is_gate_outage(exc: BaseException) -> bool:
    """True only for ``GATE_UNAVAILABLE``, under any status: the one Gate code a fail policy may treat as
    an outage. ``GATE_ANSWER_EXPIRED`` and ``GATE_ANSWER_LOST`` are never the outage class."""
    return gate_refusal(exc) == GATE_UNAVAILABLE_REASON


def gate_retry(exc: BaseException) -> Optional[GateRetry]:
    """:attr:`GateRetry.RESEAL` for ``GATE_ANSWER_EXPIRED``, :attr:`GateRetry.NEW_ATTEMPT` for
    ``GATE_ANSWER_LOST``, ``None`` for anything else. :func:`is_retryable` stays False for both: the
    remedy is a re-issued commit, decided by the retry helper with its own bound, not a blind replay."""
    code = gate_refusal(exc)
    if code == GATE_ANSWER_EXPIRED_REASON:
        return GateRetry.RESEAL
    if code == GATE_ANSWER_LOST_REASON:
        return GateRetry.NEW_ATTEMPT
    return None


def step_gap(exc: BaseException) -> Optional[int]:
    """``last_step_held`` of a ``STEP_GAP`` refusal, or ``None``.

    ``None`` too when the metadata is missing or is not a canonical decimal u32: a resend point is never
    guessed, and the raw error is left for the caller to raise.
    """
    if not isinstance(exc, SeamRpcError) or exc.reason != STEP_GAP_REASON:
        return None
    raw = (exc.error_metadata or {}).get("last_step_held")
    if not isinstance(raw, str) or not _U32_DECIMAL.fullmatch(raw):
        return None
    value = int(raw)
    return value if value <= _U32_MAX else None


def is_refused_challenge(exc: BaseException) -> bool:
    """True when ``exc`` is the refusal of a call's admission presentation: an
    :class:`UnauthenticatedError`. The remedy is a fresh challenge (re-admit), then the call again.

    Meaningful only for a call that carried a presentation (``open_session``, ``run_decision``, a
    credentialed step): the caller knows that, the error does not. The runtime gives every ticket and
    nonce failure one class, so this deliberately does not key on the text; see
    :func:`refused_challenge_hint` for logging.
    """
    return isinstance(exc, UnauthenticatedError)


def refused_challenge_hint(exc: BaseException) -> Optional[str]:
    """Which :data:`REFUSED_CHALLENGE_TEXTS` entry an :class:`UnauthenticatedError` carries, or ``None``.
    A logging hint only: the texts are not a pinned contract."""
    if not isinstance(exc, UnauthenticatedError):
        return None
    details = exc.details() or ""
    for text in REFUSED_CHALLENGE_TEXTS:
        if text in details:
            return text
    return None


class DeadlineExceededError(SeamRpcError):
    """`DEADLINE_EXCEEDED`."""


class UnimplementedError(SeamRpcError):
    """`UNIMPLEMENTED` — e.g. a management RPC invoked on the data plane."""


class InternalError(SeamRpcError):
    """`INTERNAL` and any other/unknown status."""


_BY_CODE = {
    grpc.StatusCode.INVALID_ARGUMENT: InvalidArgumentError,
    grpc.StatusCode.FAILED_PRECONDITION: FailedPreconditionError,
    grpc.StatusCode.PERMISSION_DENIED: PermissionDeniedError,
    grpc.StatusCode.UNAUTHENTICATED: UnauthenticatedError,
    grpc.StatusCode.NOT_FOUND: NotFoundError,
    grpc.StatusCode.ALREADY_EXISTS: AlreadyExistsError,
    grpc.StatusCode.RESOURCE_EXHAUSTED: ResourceExhaustedError,
    grpc.StatusCode.UNAVAILABLE: UnavailableError,
    grpc.StatusCode.DEADLINE_EXCEEDED: DeadlineExceededError,
    grpc.StatusCode.UNIMPLEMENTED: UnimplementedError,
    grpc.StatusCode.INTERNAL: InternalError,
    grpc.StatusCode.ABORTED: AbortedError,
}


def map_rpc_error(exc: grpc.RpcError) -> SeamRpcError:
    """Map a raw ``grpc.RpcError`` to the typed :class:`SeamRpcError` subclass for its status code.
    Already-typed errors pass through unchanged (so mapping is idempotent).

    **Every call site raises the result with ``from e``, and that is a contract.** The raw error stays
    reachable as ``__cause__`` on the typed one, so anything this mapping does not lift onto the typed
    object — ``initial_metadata``, the underlying ``AioRpcError``, the channel-level detail — remains
    available to a caller who needs it. It was already true; ``seam-adapters`` relied on it by
    observation, nothing documented it and nothing tested it, and a refactor that dropped ``from e``
    would have broken every such consumer silently, with no signature change and no version signal
    (seam-sdk#119). ``test_status_mapping.py`` now walks the package's AST and fails on a
    ``raise map_rpc_error(...)`` that has no ``from`` clause.

    Prefer :meth:`SeamRpcError.trailing_metadata` over walking the chain: it is the status details
    lifted onto the typed error, and it distinguishes "the wire carried nothing" from "we never
    reached the wire", which the chain walk cannot.
    """
    if isinstance(exc, SeamRpcError):
        return exc
    code = (
        exc.code() if callable(getattr(exc, "code", None)) else grpc.StatusCode.UNKNOWN
    )
    if code is None:
        # A code() accessor that RETURNS None (a half-built stub or interceptor error) — normalize to
        # UNKNOWN rather than letting `code.name` raise AttributeError inside the mapping layer.
        code = grpc.StatusCode.UNKNOWN
    details = (exc.details() if callable(getattr(exc, "details", None)) else "") or ""
    # Trailing metadata is read with the same defensiveness as code()/details() above, and for the
    # same reason: `grpc.RpcError` is a plain Exception subclass, so a stub or an interceptor can
    # raise one carrying no such accessor at all. A raising accessor is treated as "nothing
    # observed" rather than propagated — the server's real error must not be displaced by a failure
    # to read metadata about it.
    trailing = None
    accessor = getattr(exc, "trailing_metadata", None)
    if callable(accessor):
        try:
            trailing = accessor()
        except Exception:
            trailing = None
    return _BY_CODE.get(code, InternalError)(code, details, trailing)


class _MappedStub:
    """Wrap a blocking gRPC stub so unary calls raise the typed :class:`SeamRpcError` for their status
    code (still a ``grpc.RpcError``). Streaming responses pass through — the caller maps iteration
    errors (they surface while consuming the stream, not at call time)."""

    def __init__(self, stub):
        object.__setattr__(self, "_stub", stub)

    def __getattr__(self, name):
        attr = getattr(self._stub, name)
        if not callable(attr):
            return attr

        def call(*args, **kwargs):
            try:
                return attr(*args, **kwargs)
            except grpc.RpcError as e:
                raise map_rpc_error(e) from e

        return call


class _MappedStream:
    """Wrap a blocking streaming call so errors raised while it is consumed are typed, the twin of
    :class:`seam_sdk.aio._MappedStream`. After :meth:`cancel` the iteration ends cleanly."""

    def __init__(self, call):
        self._call = call
        self._cancelled = False

    def __iter__(self):
        return self

    def __next__(self):
        try:
            return next(self._call)
        except grpc.RpcError as e:
            if self._cancelled and e.code() is grpc.StatusCode.CANCELLED:
                raise StopIteration from None
            raise map_rpc_error(e) from e

    def cancel(self) -> bool:
        self._cancelled = True
        return self._call.cancel()
