"""Seam management-plane client (``SeamAdmin``) — GDPR erasure + governance.

The admin surface lives on a **separate management listener** (``SEAM_GRPC_MGMT_LISTEN``), never the data
plane, and is gated by an **operator token** — a compact-JWS credential the control plane mints against the
runtime's installed ``operator_keys`` trust root, enforcing a per-verb scope (the deprecated shared
``SEAM_MGMT_TOKEN`` bearer was removed in seam-runtime #175). This client is token-agnostic: when a token is
supplied it attaches ``authorization: Bearer <token>`` metadata on every call (via a channel interceptor,
so it works over the dev plaintext channel too). With the runtime in ``SEAM_DEV_INSECURE`` mode and no
``operator_keys`` root installed, the plane is dev-open and the token may be omitted.

Erasure is a **preview → confirm → erase** flow (runtime audit P0.1): ``preview_erasure`` is non-destructive;
``erase_subject`` requires a non-empty ``tenant`` scope and a ``confirm_count`` that must equal the preview's
``would_erase`` count. ``erase_subject_confirmed`` is the common, safe path that does both.
"""

from __future__ import annotations

import collections
from typing import Callable, Iterable, Iterator, Optional, Sequence, Union

import grpc

from seam_sdk._gen.seam.api.v1 import seam_pb2 as pb
from seam_sdk._gen.seam.api.v1 import seam_pb2_grpc as rpc
from seam_sdk._gen.seam.event.v1 import seam_event_pb2 as ev

from . import client as _client  # noqa: TC001 — referenced by the `raise_` annotation below
from ._locator import ChainLocator, MalformedLocatorError, chain_key_refusal
from ._transport import channel_credentials
from .errors import _MappedStub, map_rpc_error
from .crypto import (  # noqa: E402
    EnrollProof,
    UnsupportedRecordDigestVersion,
    _uint_slot,
    record_digest_v4,
    validate_enroll_pop_nonce,
)
from .dpop import (
    DEFAULT_OPERATOR_AUD,
    Clock,
    DpopError,
    DpopKeyError,
    OperatorDpopKey,
    _peek_token_claims,
    _token_cnf_jkt,
    mgmt_dpop_grpc_htu,
    mgmt_dpop_proof,
)

# Management-plane calls get their own, larger default deadline — but they DO get one.
#
# Every method here used to have none at all, including `erase_subject`, which crypto-shreds a
# subject's records. An unbounded destructive RPC is not a conservative choice: a stalled call to a
# wedged management plane hangs the operator's process forever with no way to know whether the
# erasure landed, and an interactive operator's instinct is to Ctrl-C and re-run — against a server
# that may still be working. A generous, overridable deadline is strictly better than none.
#
# 30s rather than the data plane's 2s because these are operator-cadence, not hot-path: erasure and
# retention enforcement do real work over potentially many records. Pass `timeout=` to widen it for a
# large tenant; the point is that the number exists and the caller owns it.
DEFAULT_ADMIN_TIMEOUT_S = 30.0

__all__ = [
    "SeamAdminClient",
    "EventStream",
    "KNOWN_KINDS",
    "DEFAULT_ADMIN_TIMEOUT_S",
    "ENROLMENT_KIND_AGENT",
    "ENROLMENT_KIND_OUTCOME_REPORTER",
    "ENROLMENT_KIND_VOTER",
    "ENROLMENT_KINDS",
    "verify_streamed_record_digest",
]

# What an AID is enrolled FOR (runtime 0.71.0, OI-R2a): the CLOSED set the runtime parses strictly on
# `EnrollTenantRequest.kind`, and the value `TenantView.kind` / `WhoAmIResponse.kind` report. Name a
# kind with these rather than hand-typing the string — any other value, `""` included, is the
# runtime's INVALID_ARGUMENT. An `outcome_reporter` credential is refused
# PERMISSION_DENIED (`SUBJECT_KIND_CONFINED`) on every verb outside its kind. A `voter` (runtime 0.87.0,
# #1687) is signer-only: it permits no data-plane verb and exists to sign `seam-voter-pop-v1` proofs for
# the one `participant_id` it is bound to.
ENROLMENT_KIND_AGENT = "agent"
ENROLMENT_KIND_OUTCOME_REPORTER = "outcome_reporter"
ENROLMENT_KIND_VOTER = "voter"
ENROLMENT_KINDS = frozenset(
    {
        ENROLMENT_KIND_AGENT,
        ENROLMENT_KIND_OUTCOME_REPORTER,
        ENROLMENT_KIND_VOTER,
    }
)

# The `seam-event.v1` kinds the SDK knows about. A consumer MAY use this to branch on typed payloads, but
# MUST still tolerate an unknown kind (the wire is a tolerant reader — new kinds are additive): iterate
# `stream_events` and pass anything not in this set through opaque, never erroring on it.
KNOWN_KINDS = frozenset(
    {
        "DECISION_SEALED",
        "LEARNING_DECISION",
        "LEARNING_OUTCOME",
        "AUDIT_ENTRY",
        "BUDGET_BREACH",
        "ERASURE_CERTIFICATE",
        "SESSION_LIFECYCLE",
        "CHAIN_HEAD_ATTESTATION",
        "AUTHORIZE_EVALUATED",
        # `POLICY_DENIED` (tag 24) is retired (Authorize D3, seam-runtime#2073): a commit-time policy
        # refusal is one chained `AUDIT_ENTRY` with action `commit.policy_deny`.
    }
)


def verify_streamed_record_digest(event: ev.SeamEvent) -> bool:
    """Recompute a streamed ``DECISION_SEALED``'s record digest from its payload and compare it to the wire
    ``digest`` (tag 19) — live authenticity for a single record, the in-client counterpart of
    ``seam-verify chain --issuer``'s design-a. Recomputes **v4 only** (``seam.audit.record-digest.v4``).
    Returns ``True`` iff they match; ``False`` for a rewritten payload or a record stripped of its
    ``ciphertext_digest`` (tag 10).

    Raises :class:`~seam_sdk.crypto.UnsupportedRecordDigestVersion` — a ``ValueError`` subclass meaning
    **cannot-verify** — for any ``schema_version`` other than 4. v1-v3 were retired by the runtime's
    protocol pass (P7); recomputing a record of another version under the v4 tag would report a spurious
    ``False`` on a genuine record, and defaulting to an older formula is what the spec forbids. Raises
    plain :class:`ValueError` for a non-``DECISION_SEALED`` event or an event with no wire digest.

    Raises :class:`~seam_sdk.crypto.RecordDigestStripError` — a ``ValueError`` subclass, and deliberately
    **not** a ``False`` — when the record is missing a mandatory field: ``context_digest`` (11),
    ``participation_digest`` (12), ``classification`` (14), ``participants_digest`` (15),
    ``trust_basis_commitment`` (16) or ``auth_method`` (17). The spec requires a strip to be reported
    distinctly from a digest mismatch; that distinction is enforced in
    :func:`~seam_sdk.crypto.record_digest_v4`, and this helper's job is to hand it the wire values
    unaltered rather than to re-implement the check beside it.

    **Presence on tags 10-17 is length, not ``HasField``.** All eight are singular proto3 fields, so no
    presence bit is generated. ``seam-event.v1.md`` §"Presence on the wire" pins the consumer rule as a
    total mapping — ``len == 0`` means absent however the bytes arose. ``mode``/``policy_version``/
    ``supersedes`` (tags 4/5/7) are the opposite case: they *are* ``optional``, because the empty string is
    a real value there, so those keep ``HasField`` and ``None`` stays distinct from ``""``.

    The tag-13 mapping is the one that would silently corrupt a verdict if skipped: an absent
    ``policy_rules_digest`` frames as ``opt(None)`` (one byte), while the decoded empty value passed
    through as-is would frame ``opt(Some(b""))`` (five bytes) and report a mismatch on a genuine record.
    The mandatory tags need no mapping — passing the empty value through is precisely what raises the
    strip error."""
    if event.kind != "DECISION_SEALED":
        raise ValueError(f"not a DECISION_SEALED event: {event.kind}")
    p = event.payload
    if p.schema_version != 4:
        raise UnsupportedRecordDigestVersion(p.schema_version)
    if not event.HasField("digest"):
        raise ValueError("event carries no wire digest to compare against")
    if not p.ciphertext_digest:
        # A tag-10 strip. Spec §Ordering & integrity Verification (c) makes this a REFUSE — i.e. the
        # record fails, which for a helper answering "does this verify?" is exactly `False`. Unlike
        # tags 11-17, the spec attaches no distinct-reporting requirement to tag 10, so this stays a
        # boolean. It precedes the strip checks, so a record stripped of tag 10 AND a mandatory tag
        # reports `False` rather than the strip raise: the record still FAILS either way.
        return False
    mode = p.mode if p.HasField("mode") else None
    policy_version = p.policy_version if p.HasField("policy_version") else None
    supersedes = p.supersedes if p.HasField("supersedes") else None
    policy_rules = bytes(p.policy_rules_digest)
    recomputed = record_digest_v4(
        p.decision_id,
        p.tenant,
        p.namespace,
        bytes(p.ciphertext_digest),
        p.sealed_at,
        p.outcome,
        mode,
        policy_version,
        supersedes,
        bytes(p.context_digest),
        bytes(p.participation_digest),
        policy_rules if policy_rules else None,  # len == 0 ⇒ absent ⇒ opt(None)
        p.classification,
        bytes(p.participants_digest),
        p.trust_basis_commitment,
        p.auth_method,
        p.schema_version,
    )
    return recomputed == bytes(event.digest)


class _ClientCallDetails(
    collections.namedtuple(
        "_ClientCallDetails",
        (
            "method",
            "timeout",
            "metadata",
            "credentials",
            "wait_for_ready",
            "compression",
        ),
    ),
    grpc.ClientCallDetails,
):
    """Mutable-metadata view of a call's details, so the interceptor can append the bearer header."""


def _tenant_metadata(tenant: Optional[str]) -> dict:
    """The placer-named tenant on a legal-hold place/release (runtime #1037): the ``x-seam-tenant``
    metadata when ``tenant`` is given, else no ``metadata`` kwarg at all — so an omitted tenant leaves
    the call byte-identical to the pre-#1037 one. Presence, not truthiness: ``""`` is sent, and the
    runtime refuses it as present-but-empty."""
    if tenant is None:
        return {}
    return {"metadata": (("x-seam-tenant", tenant),)}


def _require_stream_id(stream_id: str) -> None:
    """Refuse an empty delivery-stream binding before it is sent (k8s P7). The runtime refuses it too,
    but a runtime older than the field ignores it, and there an empty binding would consume."""
    if not stream_id:
        raise ValueError(
            "stream_id is required: pass this relay's configured SEAM_STREAM_ID "
            "(it is never discovered from the server it exists to check)"
        )


def _position(name: str, at: Union[ChainLocator, ev.ChainLocator]) -> ev.ChainLocator:
    """A log position as its wire message, refused here when the runtime would refuse it as malformed."""
    if not isinstance(at, (ChainLocator, ev.ChainLocator)):
        raise TypeError(f"{name} takes a ChainLocator, not {type(at).__name__}")
    error = chain_key_refusal(at.tenant, at.flow_id, at.env, at.version, at.stripe)
    if error is not None:
        raise MalformedLocatorError(error)
    return ev.ChainLocator(
        tenant=at.tenant,
        flow_id=at.flow_id,
        env=at.env,
        version=_uint_slot(f"{name}.version", at.version, 32),
        stripe=_uint_slot(f"{name}.stripe", at.stripe, 32),
        flow_seq=_uint_slot(f"{name}.flow_seq", at.flow_seq, 64),
    )


def _stream_cursor(
    positions: Iterable[Union[ChainLocator, ev.ChainLocator]],
) -> list[ev.ChainLocator]:
    """The wire form of a ``from_locators`` cursor: decision chains only, each named once."""
    cursor: list[ev.ChainLocator] = []
    chains = set()
    for at in positions:
        loc = _position("from_locators", at)
        if loc.env == "":
            raise ValueError(
                "from_locators names a _control chain: it carries no sealed decision events"
            )
        chain = (loc.tenant, loc.flow_id, loc.env, loc.version, loc.stripe)
        if chain in chains:
            raise ValueError(
                f"from_locators names chain {loc.tenant}/{loc.flow_id} more than once"
            )
        chains.add(chain)
        cursor.append(loc)
    return cursor


class _BearerAuthInterceptor(
    grpc.UnaryUnaryClientInterceptor, grpc.UnaryStreamClientInterceptor
):
    """Attach ``authorization: Bearer <token>`` to every call. Works with an *insecure* channel (grpc's
    ``CallCredentials`` require TLS; a client interceptor does not), which the dev/loopback path needs."""

    def __init__(self, token: str):
        self._header = ("authorization", f"Bearer {token}")

    def _with_auth(self, details: grpc.ClientCallDetails) -> _ClientCallDetails:
        metadata = list(details.metadata or [])
        metadata.append(self._header)
        return _ClientCallDetails(
            details.method,
            details.timeout,
            metadata,
            details.credentials,
            details.wait_for_ready,
            details.compression,
        )

    def intercept_unary_unary(self, continuation, details, request):
        return continuation(self._with_auth(details), request)

    def intercept_unary_stream(self, continuation, details, request):
        return continuation(self._with_auth(details), request)


class _DpopAuthInterceptor(
    grpc.UnaryUnaryClientInterceptor, grpc.UnaryStreamClientInterceptor
):
    """Attach ``authorization: DPoP <token>`` and a fresh ``dpop`` proof to every call (seam-sdk#290).

    The proof is signed per invocation, over the exact request message, so every attempt — including an
    SDK-level retry, which re-enters here — carries a proof the runtime has not yet burned. An interceptor
    and not ``CallCredentials``: credentials cannot see the request message (``seam_bd`` needs it) and
    require TLS, which the loopback path does not use."""

    def __init__(
        self, token: str, key: OperatorDpopKey, aud: str, clock: Optional[Clock]
    ):
        self._token = token
        self._key = key
        self._aud = aud
        self._clock = clock
        self._auth = ("authorization", f"DPoP {token}")

    def _with_proof(
        self, details: grpc.ClientCallDetails, request
    ) -> _ClientCallDetails:
        method = details.method
        if isinstance(method, bytes):
            method = method.decode("ascii")
        # The stub serialises with this same method, and no management request carries a map field, so
        # these are the bytes on the wire.
        proof = mgmt_dpop_proof(
            self._key,
            self._token,
            htm="POST",
            htu=mgmt_dpop_grpc_htu(method, self._aud),
            body=request.SerializeToString(),
            iat=None if self._clock is None else self._clock(),
        )
        metadata = list(details.metadata or [])
        metadata.append(self._auth)
        metadata.append(("dpop", proof))
        return _ClientCallDetails(
            details.method,
            details.timeout,
            metadata,
            details.credentials,
            details.wait_for_ready,
            details.compression,
        )

    def intercept_unary_unary(self, continuation, details, request):
        return continuation(self._with_proof(details, request), request)

    def intercept_unary_stream(self, continuation, details, request):
        return continuation(self._with_proof(details, request), request)


def _resolve_operator_aud(explicit: Optional[str], claims: dict) -> str:
    """The ``htu`` authority: the explicit ``aud`` wins, then the token's single-string ``aud``, then
    ``seam-runtime``. A list ``aud`` is refused rather than guessed: the wrong authority is a 401."""
    if explicit is not None:
        aud = explicit
    elif "aud" not in claims:
        aud = DEFAULT_OPERATOR_AUD
    elif isinstance(claims["aud"], str):
        aud = claims["aud"]
    else:
        raise DpopKeyError(
            "the operator token's aud is not a single string; pass aud= with the runtime's "
            "SEAM_RUNTIME_AUD (default 'seam-runtime')"
        )
    mgmt_dpop_grpc_htu(
        "/", aud
    )  # refuses an aud that cannot form an htu, before any call
    return aud


def _management_auth(
    token: Optional[str],
    dpop_key: Optional[OperatorDpopKey],
    aud: Optional[str],
    clock: Optional[Clock],
):
    """The interceptor ``connect`` installs, or ``None``. Every misuse that is GUARANTEED to fail at the
    runtime fails here instead, by name, before a channel exists."""
    if dpop_key is None:
        if aud is not None or clock is not None:
            raise DpopError("aud= and clock= apply only with dpop_key=")
        if not token:
            return None
        try:
            bound = "cnf" in _peek_token_claims(token)
        except DpopError:
            bound = False  # an opaque Bearer token (dev, tests): the runtime judges it
        if bound:
            raise DpopKeyError(
                "this operator token is DPoP-bound (it carries cnf); pass the key revealed with it as "
                "dpop_key= — sent as Bearer it is refused with scheme_mismatch"
            )
        return _BearerAuthInterceptor(token)
    if not isinstance(dpop_key, OperatorDpopKey):
        raise DpopError(
            "dpop_key must be an OperatorDpopKey (OperatorDpopKey.from_jwk(...))"
        )
    if not token:
        raise DpopKeyError("dpop_key= needs token=, the operator token it is bound to")
    if clock is not None:
        # Probe once, so `lambda: time.time()` (a float) fails here rather than on every call.
        sample = clock() if callable(clock) else None
        if not isinstance(sample, int) or isinstance(sample, bool) or sample < 0:
            raise DpopError("clock must be a callable returning integer seconds")
    claims = _peek_token_claims(token)
    jkt = _token_cnf_jkt(claims)
    if jkt is None:
        raise DpopKeyError(
            "this operator token is not DPoP-bound (no cnf.jkt); omit dpop_key= and send it as Bearer"
        )
    if jkt != dpop_key.jkt:
        raise DpopKeyError(
            f"the token is bound to key {jkt}, but dpop_key is {dpop_key.jkt}; load the JWK revealed "
            "with this token"
        )
    return _DpopAuthInterceptor(
        token, dpop_key, _resolve_operator_aud(aud, claims), clock
    )


class EventStream:
    """One ``StreamEvents`` call: iterable like the generator it replaced, plus deliberate cancellation.

    **Lazy**, exactly as the generator was: nothing is sent — the RPC, and with it any ``ack`` — until
    the first iteration. Iteration errors surface typed (:class:`~seam_sdk.errors.SeamRpcError`), at
    iteration time, unchanged.

    :meth:`cancel` is the deliberate way OUT of a ``follow=True`` live tail, which otherwise ends only
    when the server drains on shutdown. After ``cancel()`` the iteration ends cleanly (``StopIteration``,
    not an error — the caller asked for it); called before the first iteration, the RPC is never sent
    at all."""

    def __init__(self, start: Callable[[], Iterator[ev.SeamEvent]]):
        self._start = start
        self._call = None
        self._cancelled = False

    def __iter__(self) -> "EventStream":
        return self

    def __next__(self) -> ev.SeamEvent:
        if self._call is None:
            if self._cancelled:
                raise StopIteration
            self._call = self._start()
        try:
            return next(self._call)
        except grpc.RpcError as e:
            code = e.code() if callable(getattr(e, "code", None)) else None
            if self._cancelled and code is grpc.StatusCode.CANCELLED:
                # Our own deliberate cancel coming back around — a clean end, never an error.
                raise StopIteration from None
            raise map_rpc_error(e) from e

    def cancel(self) -> bool:
        """Cancel the underlying RPC (ending a live tail deliberately). Idempotent. Returns whether
        the cancellation took — always ``True`` before the first iteration (the RPC is then simply
        never sent)."""
        self._cancelled = True
        if self._call is not None:
            return self._call.cancel()
        return True


class SeamAdminClient:
    """High-level client over the ``SeamAdmin`` management-plane service."""

    def __init__(self, channel: grpc.Channel):
        self._ch = channel
        self._admin = _MappedStub(rpc.SeamAdminStub(channel))
        # Streaming stub for the governance outbox; iteration errors are mapped in stream_events.
        self._events = rpc.SeamEventsStub(channel)

    def close(self) -> None:
        """Close the underlying channel. Idempotent — grpc tolerates a repeated close."""
        self._ch.close()

    def __enter__(self) -> "SeamAdminClient":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    @classmethod
    def connect(
        cls,
        target: str,
        *,
        token: Optional[str] = None,
        credentials: Optional[grpc.ChannelCredentials] = None,
        dpop_key: Optional[OperatorDpopKey] = None,
        aud: Optional[str] = None,
        clock: Optional[Clock] = None,
        allow_insecure: bool = False,
    ) -> "SeamAdminClient":
        """Connect to a Seam **management** endpoint (``SEAM_GRPC_MGMT_LISTEN``, distinct from the data
        plane). ``token`` is a control-plane-minted **operator token**; when set, every call carries
        ``authorization: Bearer <token>``. Omit it only against a dev-open server (``SEAM_DEV_INSECURE`` with
        no ``operator_keys`` root installed). Transport is **TLS by default**: with no ``credentials`` a non-loopback ``target`` gets
        ``grpc.ssl_channel_credentials()`` (verified TLS, system roots). Plaintext is used only for a loopback
        target (``localhost``, ``127.0.0.0/8``, ``[::1]``, ``unix:``) or when ``allow_insecure=True`` is passed
        explicitly; ``credentials`` together with ``allow_insecure=True`` raises :class:`ValueError`. Pass
        ``credentials=`` for a private CA or mTLS. A remote
        target therefore never receives the operator token over cleartext unless ``allow_insecure=True``
        says so.

        **DPoP-bound tokens** (runtime 0.54.0+). A token minted with a key binding — the management
        console reveals it once together with a private JWK — must be paired with that key::

            key = OperatorDpopKey.from_jwk(revealed_jwk_json)
            admin = SeamAdminClient.connect(target, token=token, dpop_key=key)

        Every call then carries ``authorization: DPoP <token>`` and a fresh ``dpop`` proof signed over
        that call's request. ``aud`` is the runtime's ``SEAM_RUNTIME_AUD``; it defaults to the token's
        own ``aud`` claim, else ``"seam-runtime"``. The proof's ``iat`` must be within 60 s of the
        runtime's clock. ``clock`` (``() -> int`` seconds) overrides the local clock, for tests only.

        Raises :class:`~seam_sdk.dpop.DpopKeyError` — before any connection — for a pairing the runtime
        is guaranteed to refuse: ``dpop_key`` without ``token``, a token with no ``cnf.jkt``, a key that is
        not the one the token is bound to, a bound token without ``dpop_key``, or a token whose ``aud``
        is a list (pass ``aud=``)."""
        auth = _management_auth(token, dpop_key, aud, clock)
        creds = channel_credentials(target, credentials, allow_insecure)
        channel = (
            grpc.secure_channel(target, creds)
            if creds is not None
            else grpc.insecure_channel(target)
        )
        if auth is not None:
            channel = grpc.intercept_channel(channel, auth)
        return cls(channel)

    # ── GDPR erasure (preview → confirm → erase) ─────────────────────────────────────────────────

    def preview_erasure(
        self, tenant: str, subject: str, *, timeout: float = DEFAULT_ADMIN_TIMEOUT_S
    ) -> pb.ErasurePreview:
        """Non-destructive: what WOULD be crypto-shredded (``would_erase``), what a legal hold pins
        (``held``), and what is already shredded (``already_erased``) for ``subject`` in ``tenant``."""
        return self._admin.PreviewErasure(
            pb.ErasureRequest(subject=subject, tenant=tenant), timeout=timeout
        )

    def erase_subject(
        self,
        tenant: str,
        subject: str,
        confirm_count: int,
        *,
        timeout: float = DEFAULT_ADMIN_TIMEOUT_S,
    ) -> ev.ErasureCertificate:
        """Crypto-shred every record bound to ``subject`` in ``tenant`` and return the signed,
        chain-anchored certificate. ``tenant`` is REQUIRED (empty ⇒ server rejects); ``confirm_count``
        MUST equal the preview's ``len(would_erase)`` or the server rejects (``INVALID_ARGUMENT``).
        The run time is always the server's clock: runtime 0.67.0 removed ``now_millis`` from
        ``ErasureRequest`` (seam-sdk#315)."""
        req = pb.ErasureRequest(
            subject=subject, tenant=tenant, confirm_count=confirm_count
        )
        return self._admin.EraseSubject(req, timeout=timeout)

    def erase_subject_confirmed(
        self,
        tenant: str,
        subject: str,
        *,
        timeout: float = DEFAULT_ADMIN_TIMEOUT_S,
    ) -> ev.ErasureCertificate:
        """The common, safe path: preview, then erase with the preview's ``would_erase`` count.

        ``timeout`` applies to EACH of the two calls, not to the pair — so the worst case is 2x it.
        Stated rather than left to be discovered: this is the same arithmetic the adapters'
        SessionBinder documents for its own two-call failure path."""
        preview = self.preview_erasure(tenant, subject, timeout=timeout)
        return self.erase_subject(
            tenant,
            subject,
            len(preview.would_erase),
            timeout=timeout,
        )

    # ── Governance / tenancy ─────────────────────────────────────────────────────────────────────

    def enroll_tenant(
        self,
        subject_aid: str,
        tenant: str,
        namespace: str,
        *,
        pop: Optional[EnrollProof | pb.EnrollPop] = None,
        kind: Optional[str] = None,
        participant_id: Optional[str] = None,
        timeout: float = DEFAULT_ADMIN_TIMEOUT_S,
    ) -> pb.TenantView:
        """Bind an agent identity to a tenant/namespace.

        ``pop`` is the subject AID's proof-of-possession for exactly this ``tenant``/``namespace``
        (seam-runtime #1157), produced by the AGENT — ``Agent.enrolment_proof(tenant, namespace)`` —
        not by the operator making this call. It is **required when the operator token is
        tenant-scoped**; a fleet token may omit it, and then no ``pop`` is sent. Accepts an
        :class:`~seam_sdk.crypto.EnrollProof` or a generated ``EnrollPop``. A malformed one (a nonce
        outside 1..=128 chars of ``[A-Za-z0-9_-]``, a signature that is not 64 bytes) raises
        :class:`ValueError` here, before any RPC.

        ``kind`` is what the AID is enrolled FOR — one of :data:`ENROLMENT_KINDS` (runtime 0.71.0,
        OI-R2a). Omitted, no kind is sent and the runtime enrols an ``agent``, exactly as before. A
        value outside the closed set raises :class:`ValueError` before any RPC. Re-enrolling an active
        AID with a different kind is ``FailedPreconditionError`` (``ENROLMENT_KIND_CONFLICT``): revoke
        first. A runtime older than 0.71.0 does not know the field and enrols ``agent`` regardless, so
        send ``kind`` only to a runtime that advertises the ``enroll.kind`` wire feature, and read
        the kind it stored on the returned view's ``kind``.

        ``participant_id`` (runtime 0.87.0, #1687) is the participant a ``voter`` AID votes as. It is
        REQUIRED with ``kind="voter"`` and refused with any other kind (the runtime's INVALID_ARGUMENT),
        and it is SIGNED by ``pop`` (``seam-enroll-pop-v2``), so mint the proof with the same value:
        ``Agent.enrolment_proof(tenant, namespace, participant_id=...)``. A ``voter`` enrolment needs a
        ``pop`` even with a fleet token. At most one active voter per (tenant, namespace, participant):
        binding a held participant is ``FailedPreconditionError`` (revoke first). Omitted, no field is
        sent."""
        req = pb.EnrollTenantRequest(
            subject_aid=subject_aid,
            tenant=tenant,
            namespace=namespace,
            pop=_enroll_pop_pb(pop),
        )
        if kind is not None:
            if kind not in ENROLMENT_KINDS:
                raise ValueError(
                    f"enroll_tenant: kind {kind!r} is not one of {sorted(ENROLMENT_KINDS)}"
                )
            req.kind = kind
        if participant_id is not None:
            req.participant_id = participant_id
        return self._admin.EnrollTenant(req, timeout=timeout)

    def list_tenants(
        self, *, timeout: float = DEFAULT_ADMIN_TIMEOUT_S
    ) -> Sequence[pb.TenantView]:
        """Every enrolled tenant view."""
        return list(self._admin.ListTenants(pb.Empty(), timeout=timeout).tenants)

    def revoke_tenant(
        self, subject_aid: str, *, timeout: float = DEFAULT_ADMIN_TIMEOUT_S
    ) -> None:
        """Revoke (soft-delete) a subject AID's enrollment — the inverse of ``enroll_tenant``. The
        durable row is tombstoned (never deleted), the in-memory binding is evicted with no
        restart, and a ``tenant_revoked`` entry is chained. Idempotent: revoking an
        already-revoked AID succeeds. An AID with no enrollment row AND no live ``enroll:`` chain
        entry gets ``NotFoundError``; a tenant-scoped operator gets the same success as an
        idempotent re-revoke instead, so it cannot use this to probe another tenant's AIDs
        (seam-runtime #951). A chain-only enrollment (a chain entry with no row) is revoked by
        chaining a ``tenant_revoked`` entry same as any other. Requires the ``tenant:revoke``
        operator scope."""
        self._admin.RevokeTenant(
            pb.RevokeTenantRequest(subject_aid=subject_aid), timeout=timeout
        )

    def register_party(
        self, party_id: str, pubkey: bytes, *, timeout: float = DEFAULT_ADMIN_TIMEOUT_S
    ) -> None:
        """Register a counterparty's raw 32-byte ed25519 public key (network mode). Requires the
        ``grant:create`` operator scope; a fleet-wide (no-tenant-claim) operator is refused
        (seam-runtime #903 Phase 1). The party is bound to the *calling operator's own* ``tenant``
        claim — never a request field — so that same tenant is what to pass to
        :meth:`SeamClient.verify_party_anchor`'s ``tenant`` to verify this party later."""
        self._admin.RegisterParty(
            pb.RegisterPartyRequest(party_id=party_id, pubkey=pubkey), timeout=timeout
        )

    def remove_party(
        self, party_id: str, *, timeout: float = DEFAULT_ADMIN_TIMEOUT_S
    ) -> None:
        """Revoke a previously-registered party's verifying key (chained + durable). Requires the
        ``grant:revoke`` operator scope."""
        self._admin.RemoveParty(
            pb.RemovePartyRequest(party_id=party_id), timeout=timeout
        )

    # ── Cross-namespace read grants (§D2) ────────────────────────────────────────────────────────

    def place_grant(
        self,
        tenant: str,
        from_ns: str,
        to_ns: str,
        grantor: str,
        expires_at: int,
        *,
        timeout: float = DEFAULT_ADMIN_TIMEOUT_S,
    ) -> None:
        """Grant subjects enrolled in ``from_ns`` read access to ``to_ns`` records of the SAME
        ``tenant`` until ``expires_at`` (unix millis, must be in the future) — cross-tenant reads are
        never grantable. Chained to the audit trail. Requires the ``grant:create`` operator scope."""
        self._admin.PlaceGrant(
            pb.PlaceGrantRequest(
                tenant=tenant,
                from_ns=from_ns,
                to_ns=to_ns,
                grantor=grantor,
                expires_at=expires_at,
            ),
            timeout=timeout,
        )

    def revoke_grant(
        self,
        tenant: str,
        from_ns: str,
        to_ns: str,
        revoker: str,
        *,
        timeout: float = DEFAULT_ADMIN_TIMEOUT_S,
    ) -> None:
        """Revoke a cross-namespace grant (idempotent). Chained to the audit trail. Requires the
        ``grant:revoke`` operator scope."""
        self._admin.RevokeGrant(
            pb.RevokeGrantRequest(
                tenant=tenant, from_ns=from_ns, to_ns=to_ns, revoker=revoker
            ),
            timeout=timeout,
        )

    def list_grants(
        self, *, timeout: float = DEFAULT_ADMIN_TIMEOUT_S
    ) -> Sequence[pb.GrantView]:
        """Every stored cross-namespace grant. Requires the ``grant:revoke`` operator scope."""
        return list(self._admin.ListGrants(pb.Empty(), timeout=timeout).grants)

    # ── Session governance ───────────────────────────────────────────────────────────────────────

    def resume_session(
        self,
        session_id: str,
        approver: str,
        *,
        tenant: str = "",
        namespace: str = "",
        raise_: Optional["_client.BudgetLimits"] = None,
        timeout: float = DEFAULT_ADMIN_TIMEOUT_S,
    ) -> pb.SessionStep:
        """Resume a Suspended session — the R9 approver action, on the **management** plane (rt-D: this
        moved off the data plane; the ``SeamClient.resume_session`` tombstone is removed). It requires
        the ``session:resume`` operator scope. ``approver`` is a **required**, non-empty attribution for the
        approval (an R9 approval must name who granted it). ``raise_`` raises any budget dimension; absent,
        the message count is raised by the server default (currently 32). The legacy ``budget`` count is
        gone (deep-cleanup 3.3 S3-O3); use ``raise_=BudgetLimits(messages=n)``.
        ``tenant``/``namespace`` scope the lookup — leave empty to resolve the session by id alone."""
        req = pb.AdminResumeRequest(
            session_id=session_id,
            approver=approver,
            tenant=tenant,
            namespace=namespace,
        )
        if raise_ is not None:
            # `raise` is a Python keyword, so the generated field is reached via getattr.
            getattr(req, "raise").CopyFrom(raise_.to_pb())
        return self._admin.ResumeSession(req, timeout=timeout)

    def cancel_session(
        self,
        session_id: str,
        reason: str,
        *,
        tenant: str = "",
        namespace: str = "",
        timeout: float = DEFAULT_ADMIN_TIMEOUT_S,
    ) -> pb.AdminCancelResponse:
        """The tenant stop (runtime 0.102.0, RT3/#1771): an operator cancels a live session on the
        **management** plane. The runtime seals a ``Cancelled`` record after one chained ``session_cancelled``
        audit entry, whose actor is the token's ``sub``. Requires the ``session:cancel`` operator scope.

        This is not :meth:`SeamClient.cancel_session`, which is a participant's own cancel on the data
        plane. The verb is **destructive**: every call needs a fresh DPoP ``jti`` (the auth interceptor mints
        one per call), and this method makes exactly one call and never retries.

        ``reason`` is required and non-empty, and lands verbatim in the chained audit entry. ``tenant`` and
        ``namespace`` are the session's scope: give both, or leave both empty (fleet operator, enforcement
        off). Exactly one empty is ``INVALID_ARGUMENT``. A tenant-scoped operator must name its own tenant
        (``PERMISSION_DENIED``). Another tenant's session and an unknown id are the same ``NOT_FOUND``.

        The response's ``already_terminal`` is true when the session was already terminal. Nothing was
        cancelled, sealed or audited, and ``state`` is the state it already held."""
        return self._admin.CancelSession(
            pb.AdminCancelRequest(
                session_id=session_id,
                reason=reason,
                tenant=tenant,
                namespace=namespace,
            ),
            timeout=timeout,
        )

    # ── Retention & legal hold ───────────────────────────────────────────────────────────────────

    def list_legal_holds(
        self,
        *,
        tenant: Optional[str] = None,
        cursor: Optional[str] = None,
        limit: Optional[int] = None,
        timeout: float = DEFAULT_ADMIN_TIMEOUT_S,
    ) -> pb.ListLegalHoldsResponse:
        """One page of legal holds, ordered by ``decision_id``. To page, pass the previous response's
        ``next_cursor`` as ``cursor``; ``next_cursor`` is present only when the page was full.

        ``tenant=None`` applies no filter. ``tenant=""`` is a different request: it filters the reserved
        legacy tenant ``""`` and is NOT fleet-wide. A Scoped operator may only name its own tenant.
        ``limit`` is clamped server-side to 1..=1000; ``None`` takes the server default (100).

        **Not every row is a live hold** (runtime #1186). A row carrying ``released_at`` is a hold
        released inside the deployment's release grace and not placed again. Retention still treats
        the record as held until ``purge_eligible_at``, and re-placing the hold before then undoes the
        release. Test ``row.HasField("released_at")`` before treating a row as live. The response's
        ``release_grace_millis`` is that grace; ``0`` means no released rows are listed."""
        req = pb.ListLegalHoldsRequest()
        # Presence is meaningful on all three, so only set what the caller set.
        if tenant is not None:
            req.tenant = tenant
        if cursor is not None:
            req.cursor = cursor
        if limit is not None:
            req.limit = limit
        return self._admin.ListLegalHolds(req, timeout=timeout)

    def place_legal_hold(
        self,
        decision_id: str,
        *,
        tenant: Optional[str] = None,
        timeout: float = DEFAULT_ADMIN_TIMEOUT_S,
    ) -> None:
        """Pin a decision against erasure and retention until the hold is released.

        ``tenant`` names the tenant the hold is placed for (runtime #1037), sent as the ``x-seam-tenant``
        metadata — no proto field. Name it on a **preemptive** hold (a decision id not yet sealed) so the
        hold's audit entry is tenant-bound. An unenrolled or mismatched tenant is refused
        (``PERMISSION_DENIED``); ``tenant=""`` is present-but-empty and refused (``INVALID_ARGUMENT``).
        ``None`` sends no metadata — the request is exactly the pre-#1037 one."""
        self._admin.PlaceLegalHold(
            pb.DecisionRef(decision_id=decision_id),
            timeout=timeout,
            **_tenant_metadata(tenant),
        )

    def release_legal_hold(
        self,
        decision_id: str,
        *,
        tenant: Optional[str] = None,
        timeout: float = DEFAULT_ADMIN_TIMEOUT_S,
    ) -> None:
        """Release a legal hold, making the decision eligible for erasure/retention again.

        ``tenant`` is sent as the ``x-seam-tenant`` metadata exactly as on :meth:`place_legal_hold`;
        ``None`` sends none."""
        self._admin.ReleaseLegalHold(
            pb.DecisionRef(decision_id=decision_id),
            timeout=timeout,
            **_tenant_metadata(tenant),
        )

    def enforce_retention(
        self,
        full_days: int,
        sealed_digest_days: int,
        commitment_only_days: int,
        *,
        timeout: float = DEFAULT_ADMIN_TIMEOUT_S,
    ) -> Sequence[str]:
        """Crypto-shred decisions past their tiered retention windows; returns the purged decision ids.

        The windows are measured from the server's clock: runtime 0.67.0 removed ``now_millis`` from
        ``RetentionRequest`` (seam-sdk#315)."""
        req = pb.RetentionRequest(
            full_days=full_days,
            sealed_digest_days=sealed_digest_days,
            commitment_only_days=commitment_only_days,
        )
        return list(self._admin.EnforceRetention(req, timeout=timeout).purged)

    def audit_trail(
        self, *, timeout: float = DEFAULT_ADMIN_TIMEOUT_S
    ) -> Sequence[pb.AuditEntry]:
        """The management plane's audit entries."""
        return list(self._admin.AuditTrail(pb.Empty(), timeout=timeout).entries)

    # ── Governance event stream (seam-event.v1 outbox) ───────────────────────────────────────────

    def stream_events(
        self,
        *,
        stream_id: str,
        from_seq: int = 0,
        from_locators: Optional[Iterable[Union[ChainLocator, ev.ChainLocator]]] = None,
        follow: bool = False,
        ack: bool = False,
        timeout: Optional[float] = None,
    ) -> "EventStream":
        """Server-stream the ``seam-event.v1`` governance outbox. Two modes:

        * **drain** (``follow=False``, default): yield the current unpublished backlog, then stop.
          ``ack=True`` marks exactly the yielded rows published (the at-least-once relay watermark);
          ``from_seq`` is advisory in this mode.
        * **live tail** (``follow=True``): yield the backlog from ``from_seq``, then keep yielding new
          events as they arrive — cursor-based, never acks. Resume from the last ``seq + 1`` and dedup
          by ``event_id``. The stream ends cleanly when the server drains on shutdown.

        **On a Raft cell** (runtime 0.217.0) there is no ``seq``: resume by position, with
        ``from_locators``. Each entry names a chain and the NEXT ``flow_seq`` to deliver on it, so keep one
        per chain and advance it past each event handled::

            at = locator_of(event)
            cursor[at.chain] = dataclasses.replace(at, flow_seq=at.flow_seq + 1)
            ...
            admin.stream_events(stream_id=..., from_locators=cursor.values(), follow=True)

        A chain not listed starts at 0, so an empty cursor reads everything. Only sealed decisions are
        streamed, ordered within a chain and not across chains; dedup by ``event_id``. With
        ``follow=False`` the stream closes after at most 1000 events, caught up or not: repeat from the
        advanced cursor until it yields nothing. The wrong cursor for the cell is ``FAILED_PRECONDITION``
        (``offset_cursor_on_raft_cell`` / ``locator_cursor_on_outbox_cell``), as is a position past the
        chain's end (``locator_ahead_of_chain``). ``from_locators`` with a non-zero ``from_seq`` or with
        ``ack=True``, a malformed or ``_control`` position, or a chain named twice raises
        :class:`ValueError` here.

        ``stream_id`` is REQUIRED: the delivery stream this relay is bound to, its configured
        ``SEAM_STREAM_ID`` (k8s P7). The runtime refuses a stream that is not its own, empty included,
        with ``FAILED_PRECONDITION`` (``stream_id_mismatch``) before reading any event, so a relay
        pointed at the wrong cell fails instead of consuming. It is never discovered from the server it
        exists to check; an empty value raises :class:`ValueError` here without a round trip.

        ``ack`` is **drain-only** by contract; ``ack=True`` with ``follow=True`` raises
        :class:`ValueError` here rather than sending a request the proto declares meaningless.

        Returns an :class:`EventStream` of :class:`ev.SeamEvent` — iterable exactly like the generator
        it replaced, and **lazy** like it too: NOTHING is sent (the ack included) until the first
        iteration, so constructing the stream commits to nothing. The handle adds :meth:`EventStream.cancel`
        for deliberately ending a live tail. Iterate in a thread/task for ``follow=True`` (it blocks).

        ``timeout`` defaults to ``None`` — **no deadline** — and that is the one deliberate exception
        to this client's every-call-is-bounded rule. A gRPC deadline bounds the whole STREAM, not the
        gap between events, so any finite value silently kills a healthy live tail the moment it
        outlives the number. Set it only for a bounded drain (``follow=False``), where "this should
        have finished by now" is a meaningful statement."""
        _require_stream_id(stream_id)
        if ack and follow:
            raise ValueError(
                "ack is drain-only: ack=True cannot be combined with follow=True "
                "(a live tail is cursor-based and never acks)"
            )
        if from_locators is not None:
            if from_seq:
                raise ValueError(
                    "pass from_seq or from_locators, not both: an outbox cell resumes by seq, "
                    "a Raft cell by position"
                )
            if ack:
                raise ValueError(
                    "ack=True cannot be combined with from_locators: a Raft cell has no ack drain"
                )
        req = pb.StreamEventsRequest(
            stream_id=stream_id,
            from_seq=from_seq,
            from_locators=_stream_cursor(from_locators or ()),
            ack=ack,
            follow=follow,
        )
        return EventStream(lambda: self._events.StreamEvents(req, timeout=timeout))

    def report_events_consumed(
        self,
        consumed_cursor: int,
        *,
        stream_id: str,
        timeout: float = DEFAULT_ADMIN_TIMEOUT_S,
    ) -> None:
        """Report the relay's durably-consumed outbox cursor so the runtime can bound its outbox (R1).

        ``consumed_cursor`` is the FIRST outbox offset the relay has NOT yet durably delivered downstream
        (its contiguous-delivery resume offset). The runtime advances a monotone GC watermark from it and
        prunes only rows *below* it, so it can never delete a row the relay still needs. A lower re-report
        is a durable no-op (the watermark is monotone); a value past the outbox head is clamped by the
        runtime. Requires the destructive ``events:consume`` operator scope.

        ``stream_id`` is REQUIRED: the stream ``consumed_cursor`` is an offset of (k8s P7). Only that
        stream's watermark advances; a stream that is not the runtime's own, empty included, is
        ``FAILED_PRECONDITION`` (``stream_id_mismatch``) and advances nothing. Empty raises
        :class:`ValueError` here."""
        _require_stream_id(stream_id)
        try:
            self._events.ReportEventsConsumed(
                pb.ReportConsumedRequest(
                    consumed_cursor=consumed_cursor, stream_id=stream_id
                ),
                timeout=timeout,
            )
        except grpc.RpcError as e:
            raise map_rpc_error(e) from e

    def redrive_events(
        self,
        tenant: str,
        from_seq: int,
        *,
        to_seq: Optional[int] = None,
        event_id: Optional[str] = None,
        timeout: float = DEFAULT_ADMIN_TIMEOUT_S,
    ) -> Sequence[pb.RedriveOutcome]:
        """Re-drive existing outbox events by reference (seam-runtime #1176, DLQ retry option C).

        Names events by their coordinates — ``tenant`` plus the global outbox ``from_seq`` (a DLQ letter's
        ``tenant``/``seq`` headers), optionally a bounded inclusive range up to ``to_seq`` (at most 1000
        seqs), or a single seq cross-checked by ``event_id``. The runtime re-reads ITS OWN stored row for
        each and appends one advisory ``EVENT_REDRIVEN`` wrapper carrying it verbatim; a DLQ letter's own
        bytes never reach the stream. Returns one :class:`pb.RedriveOutcome` per requested seq, in seq
        order, whose ``status`` is ``redriven`` | ``not_found`` | ``pruned`` | ``not_redrivable`` |
        ``event_id_mismatch``. Requires the ``events:redrive`` operator scope (not ``events:consume``)."""
        if not tenant:
            raise ValueError("tenant is required: the tenant whose events to re-drive")
        _uint_slot("from_seq", from_seq, 64)
        req = pb.RedriveEventsRequest(tenant=tenant, from_seq=from_seq)
        if to_seq is not None:
            _uint_slot("to_seq", to_seq, 64)
            req.to_seq = to_seq
        if event_id is not None:
            req.event_id = event_id
        try:
            return list(self._events.RedriveEvents(req, timeout=timeout).outcomes)
        except grpc.RpcError as e:
            raise map_rpc_error(e) from e

    def redrive_events_at(
        self,
        tenant: str,
        from_locator: Union[ChainLocator, ev.ChainLocator],
        *,
        to_flow_seq: Optional[int] = None,
        event_id: Optional[str] = None,
        timeout: float = DEFAULT_ADMIN_TIMEOUT_S,
    ) -> Sequence[pb.RedriveOutcome]:
        """:meth:`redrive_events` for a **Raft cell** (runtime 0.217.0), which has no outbox ``seq``: names
        sealed events by log position.

        ``from_locator`` is the event's position (:func:`locator_of`) on one of ``tenant``'s decision chains;
        ``to_flow_seq`` is an optional inclusive end on the same chain (at most 1000 positions), and
        ``event_id`` cross-checks a single position. Returns one :class:`pb.RedriveOutcome` per position, in
        order, each with its ``locator`` (``seq`` is 0). Each cell refuses the other's form with
        ``FAILED_PRECONDITION``: ``offset_cursor_on_raft_cell`` / ``locator_cursor_on_outbox_cell``. A
        malformed position, another tenant's chain or an end before the start raises :class:`ValueError`
        here. Requires the ``events:redrive`` operator scope."""
        if not tenant:
            raise ValueError("tenant is required: the tenant whose events to re-drive")
        at = _position("from_locator", from_locator)
        if at.tenant != tenant:
            raise ValueError("from_locator names another tenant's chain")
        req = pb.RedriveEventsRequest(tenant=tenant, from_locator=at)
        if to_flow_seq is not None:
            _uint_slot("to_flow_seq", to_flow_seq, 64)
            if to_flow_seq < at.flow_seq:
                raise ValueError(
                    f"to_flow_seq {to_flow_seq} is below from_locator's flow_seq {at.flow_seq}"
                )
            req.to_flow_seq = to_flow_seq
        if event_id is not None:
            req.event_id = event_id
        try:
            return list(self._events.RedriveEvents(req, timeout=timeout).outcomes)
        except grpc.RpcError as e:
            raise map_rpc_error(e) from e


# ── Enrolment proof-of-possession (#205) ─────────────────────────────────────────────────────────


def _enroll_pop_pb(pop: Optional[EnrollProof | pb.EnrollPop]) -> Optional[pb.EnrollPop]:
    """Validate an enrolment proof client-side and convert it to the wire message; ``None`` stays
    ``None`` so the field is left unset (a fleet token's enrolment)."""
    if pop is None:
        return None
    if not isinstance(pop, (EnrollProof, pb.EnrollPop)):
        raise TypeError(
            "pop must be an EnrollProof (Agent.enrolment_proof) or an EnrollPop, "
            f"got {type(pop).__name__}"
        )
    validate_enroll_pop_nonce(pop.nonce)
    _uint_slot("pop.issued_at_ms", pop.issued_at_ms, 64)
    if isinstance(pop.signature, str):
        raise TypeError(
            "pop.signature must be the raw signature bytes, not the REST base64url string"
        )
    signature = bytes(pop.signature)
    if len(signature) != 64:
        raise ValueError(
            f"pop.signature must be the raw 64-byte Ed25519 signature, got {len(signature)} bytes"
        )
    return pb.EnrollPop(
        issued_at_ms=pop.issued_at_ms, nonce=pop.nonce, signature=signature
    )
