"""Transport-agnostic core of the advisory ``Authorize`` verb — shared by the sync and aio clients.

Everything here is pure computation (digesting, signing, cache arithmetic, verdict decoding); the
clients own only their transport and their lock discipline. Keeping one core is what stops the sync
and async ticket lifecycles from drifting apart.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Mapping, Optional, Sequence

from seam_sdk._gen.seam.api.v1 import seam_pb2 as pb

from .crypto import (
    CallSigDecision,
    call_sig_v4,
    jcs_canonicalize,
    request_sig,
    tool_input_digest,
)
from .errors import (
    CanonicalizationError,
    ProtocolViolationError,
    UnknownVerdictError,
)

# The closed verdict set this SDK version understands. GROWTH POLICY (proto, normative): any value NOT
# in this map — including AUTHORIZE_VERDICT_UNSPECIFIED — must surface as a typed failure the adapter's
# FailPolicy consumes, NEVER as an implicit allow.
_VERDICT_NAMES = {
    pb.ALLOW: "ALLOW",
    pb.DENY: "DENY",
    pb.TRANSFORM: "TRANSFORM",
    pb.ESCALATE: "ESCALATE",
}


@dataclass(frozen=True)
class AuthorizeResult:
    """One advisory verdict. ``transformed_input`` is the guard-redacted canonical JSON, set iff
    ``verdict == "TRANSFORM"``. ``authorize_id`` correlates the advisory event — it is NOT a
    decision_id; nothing was sealed."""

    verdict: str  # "ALLOW" | "DENY" | "TRANSFORM" | "ESCALATE" — the closed set, enforced below
    reason: str
    transformed_input: Optional[bytes]
    authorize_id: str
    policy_version: str

    @property
    def allowed(self) -> bool:
        return self.verdict == "ALLOW"


def result_of(resp: "pb.AuthorizeResponse") -> AuthorizeResult:
    """Decode a response into :class:`AuthorizeResult`, raising :class:`UnknownVerdictError` for
    UNSPECIFIED or any enum value this SDK doesn't know (fail-safe, never an implicit allow)."""
    name = _VERDICT_NAMES.get(resp.verdict)
    if name is None:
        raise UnknownVerdictError(int(resp.verdict), resp.authorize_id)
    if name == "TRANSFORM" and not resp.transformed_input:
        # A TRANSFORM that carries no rewrite is a protocol violation; surfacing it as a result
        # would hand a truthiness-gating caller the ORIGINAL (unredacted) input to execute.
        raise ProtocolViolationError(
            f"TRANSFORM verdict without transformed_input (authorize_id={resp.authorize_id or '<none>'}); "
            "treat as failure, never execute the original input",
            resp.authorize_id,
        )
    return AuthorizeResult(
        verdict=name,
        reason=resp.reason,
        transformed_input=resp.transformed_input if name == "TRANSFORM" else None,
        authorize_id=resp.authorize_id,
        policy_version=resp.policy_version,
    )


class TicketCache:
    """Client-owned admission-ticket lifecycle: cached after one ``Admit``, treated as stale at 80% of
    its TTL (so a refresh lands before expiry, not after a failed call). Time is injected in ms so
    tests never sleep. NOT lock-aware — the owning client serializes access with its own lock
    (``threading.Lock`` / ``asyncio.Lock``)."""

    def __init__(self) -> None:
        self._ticket: Optional[bytes] = None
        self._refresh_at_ms: int = 0

    def get(self, now_ms: int) -> Optional[bytes]:
        if self._ticket is not None and now_ms < self._refresh_at_ms:
            return self._ticket
        return None

    def store(self, ticket: bytes, expires_at_ms: int, now_ms: int) -> None:
        ttl_ms = expires_at_ms - now_ms
        if ttl_ms <= 0 or not ticket:
            # An already-expired or empty ticket is never cached — the next call re-admits.
            self.invalidate()
            return
        self._ticket = ticket
        self._refresh_at_ms = now_ms + (ttl_ms * 8) // 10

    def invalidate(self) -> None:
        self._ticket = None
        self._refresh_at_ms = 0


def canonicalize_tool_input(tool_input) -> bytes:
    """JCS-canonicalize a tool input to the exact bytes the digest is taken over, raising
    :class:`~seam_sdk.errors.CanonicalizationError` instead of a builtin.

    This is the entry point a caller should use when it needs the canonical bytes (or the digest)
    *before* the call — recording them on a handle row, say. Pair it with the ``canonical=``
    parameter so the value is derived exactly once: two derivations of one caller-supplied
    object, separated by a round trip, can disagree, and the failure lands in an availability arm
    (seam-sdk#60, seam-adapters#59).

    ``None`` canonicalizes to ``b"{}"``, matching a no-argument tool call.

    **Every** failure becomes a ``CanonicalizationError``, not only the ones this SDK raises itself.
    That is the point rather than defensive breadth: the motivating case,
    ``RuntimeError: dictionary changed size during iteration``, comes from CPython's dict iterator,
    and a ``str``/``int`` subclass can raise anything at all from the dunders JCS reads it through.
    ``BaseException`` is deliberately not caught, so ``KeyboardInterrupt`` and ``SystemExit`` still
    propagate; ``RecursionError`` from a deeply nested input is caught, because to a caller that is an
    input error like any other. The original is always preserved as ``__cause__``, which is what keeps
    a genuine SDK bug diagnosable after being typed as an input error.
    """
    try:
        return jcs_canonicalize(tool_input if tool_input is not None else {})
    except CanonicalizationError:
        raise  # already typed — re-wrapping would bury the real cause one level deeper
    except Exception as e:
        # Formatting the cause is itself untrusted work. If a subclass can raise anything from the
        # dunders JCS reads it through, it can also raise one whose own __str__ raises — and that
        # exception would escape from inside this handler, untyped, defeating the whole function.
        try:
            detail = f"{type(e).__name__}: {e}"
        except Exception:
            detail = "an exception whose own repr could not be rendered"
        raise CanonicalizationError(
            f"tool_input could not be JCS-canonicalized ({detail})"
        ) from e


def _resolve_canonical(tool_input, canonical: Optional[bytes]) -> bytes:
    """Return the canonical bytes for exactly one of ``tool_input`` / ``canonical``.

    ``bytearray`` and ``memoryview`` are rejected along with ``str``. Not pedantry: a mutable buffer
    could be changed between the digest being taken and the bytes being assembled onto the request,
    which is a smaller version of the same two-derivations-disagree bug in a place a caller would
    never think to look.
    """
    if canonical is None:
        return canonicalize_tool_input(tool_input)
    if tool_input is not None:
        raise CanonicalizationError(
            "tool_input and canonical are mutually exclusive — pass the object OR the bytes you "
            "already derived from it, never both. Accepting both would mean choosing one silently, "
            "which is the failure this parameter exists to remove (seam-sdk#60)."
        )
    if not isinstance(canonical, bytes):
        raise CanonicalizationError(
            f"canonical must be bytes, got {type(canonical).__name__}. A str would have to be "
            "encoded here, and a bytearray/memoryview could still change after the digest is taken."
        )
    if not canonical:
        raise CanonicalizationError(
            "canonical is empty; JCS never produces zero bytes (a no-argument call is b'{}'). An "
            "empty value would digest to something no re-derivation can reproduce."
        )
    return canonical


#: `AuthorizeDecision.outcome`'s closed shape (seam.proto): 1–64 bytes of `[a-z0-9_.-]`. It rides the
#: un-shredable event outbox, so a value outside it (personal data, most likely) is refused here rather
#: than sent; the runtime refuses it at ingress with INVALID_ARGUMENT too, and is authoritative.
_OUTCOME_RE = re.compile(r"[a-z0-9_.-]{1,64}")
#: `AuthorizeDecision.data`'s ceiling (seam.proto): at most 65536 bytes.
MAX_DECISION_DATA_BYTES = 65536


def _check_decision(decision: Optional[CallSigDecision]) -> Optional[CallSigDecision]:
    """Refuse a decision the runtime would refuse at ingress, before a ticket or a signature is spent.

    Advisory: the server is authoritative. ``data`` must be ``bytes`` (not a ``bytearray`` or a
    ``memoryview``) for the reason ``canonical`` must be: a mutable buffer could change between the
    digest ``call_sig`` signs and the bytes put on the wire.
    """
    if decision is None:
        return None
    if not isinstance(decision, CallSigDecision):
        raise TypeError(
            f"decision must be a seam_sdk.CallSigDecision or None, got {type(decision).__name__}"
        )
    if not isinstance(decision.outcome, str) or not _OUTCOME_RE.fullmatch(
        decision.outcome
    ):
        raise ValueError(
            "decision.outcome must be 1-64 characters of [a-z0-9_.-]: a closed-vocabulary label, "
            "never personal data (it rides the un-shredable event outbox). An empty outcome is NOT "
            "'no decision': pass decision=None for that."
        )
    if not isinstance(decision.data, bytes):
        raise TypeError(
            f"decision.data must be bytes, got {type(decision.data).__name__}: a mutable buffer could "
            "change between the digest call_sig signs and the bytes sent."
        )
    if len(decision.data) > MAX_DECISION_DATA_BYTES:
        raise ValueError(
            f"decision.data is {len(decision.data)} bytes; the ceiling is {MAX_DECISION_DATA_BYTES}."
        )
    return decision


def build_authorize_request(
    *,
    ticket: bytes,
    agent_seed: bytes,
    tool_name: str,
    tool_input=None,
    canonical: Optional[bytes] = None,
    digest_only: bool = False,
    features: Optional[Mapping[str, str]] = None,
    session_id: str = "",
    subjects: Sequence[str] = (),
    agent_id: str = "",
    client_request_id: str = "",
    decision: Optional[CallSigDecision] = None,
) -> "pb.AuthorizeRequest":
    """Canonicalize → digest → sign → assemble one ``AuthorizeRequest`` (the 1-RTT ticket path).

    ``tool_input`` is the tool call's input as a plain JSON-able object; it is JCS-canonicalized here
    (the digest is computed over those exact bytes, so client and server can never disagree on what
    was hashed). ``digest_only=True`` omits the raw bytes — the audit-grade mode for sensitive tools;
    the guard scan and TRANSFORM are unavailable without the input.

    ``canonical`` is the alternative: already-canonical JCS bytes the caller derived itself, via
    :func:`canonicalize_tool_input`. It is **mutually exclusive** with ``tool_input``, and the two
    together are an error rather than a precedence rule — silently preferring one is exactly the
    shape of failure this parameter exists to remove (seam-sdk#60). Supplying it means the value is
    derived once, by the caller, so there is no second derivation to disagree with the first.

    **The SDK does not re-canonicalize ``canonical`` to check it**, and that is the point rather than
    an omission: re-deriving to validate would reinstate the very second derivation being removed.
    Only what can be checked *without* re-deriving is checked — that it is ``bytes`` and non-empty.
    Canonicality is the caller's assertion, and a caller can only misrepresent its own input, which
    it already controls, under its own signature.

    ``subjects`` is the only subject input; the server dedupes first-wins and caps the set at 16.
    The retired singular ``AuthorizeRequest.subject`` (field 8) is never sent, and v4 has no slot for it.
    ``call_sig`` is v4 (#2076; v3 is gone): it signs ``subjects`` (in the order passed here),
    ``client_request_id``, ``session_id``, ``features`` and ``decision`` together with the ticket,
    digest, ``tool_name`` and ``agent_id``. Changing any of them after signing is therefore a rejected
    call.

    ``decision`` is ``AuthorizeRequest.decision``: the caller's decision to record with this call. Its
    presence is the argument being a :class:`~seam_sdk.CallSigDecision` rather than ``None``, never an
    empty outcome, and an invalid one raises here before anything is signed.
    """
    decision = _check_decision(decision)
    canonical = _resolve_canonical(tool_input, canonical)
    digest = tool_input_digest(canonical)
    req = pb.AuthorizeRequest(
        ticket=ticket,
        tool_name=tool_name,
        tool_input_digest=digest,
        # The signed tool_name/agent_id must be the WIRE values assembled below — the runtime
        # verifies them verbatim against the request, so any divergence is a rejected call.
        call_sig=call_sig_v4(
            agent_seed,
            ticket,
            digest,
            tool_name=tool_name,
            agent_id=agent_id,
            subjects=list(subjects),
            client_request_id=client_request_id,
            session_id=session_id,
            features=features,
            decision=decision,
        ),
        session_id=session_id,
        subjects=list(subjects),
        agent_id=agent_id,
        client_request_id=client_request_id,
    )
    if not digest_only:
        req.tool_input = canonical
    if features:
        req.features.update(features)
    if decision is not None:
        # Presence on the wire is HasField("decision"), the same presence the signature framed.
        req.decision.CopyFrom(
            pb.AuthorizeDecision(outcome=decision.outcome, data=decision.data)
        )
    return req


# ── The per-request credential (`seam-request-call-v1`, #508) ──────────────────────────────────────
# Opt-in identity for a subject-scoped call, carried in band alongside an already-obtained admission
# ticket — see plans/archive/request-credential.md. A caller that never passes ``credential=`` is unaffected;
# this module only ever produces metadata when asked.


def credential_metadata(
    agent_seed: bytes,
    ticket: bytes,
    rpc_full_name: str,
    resource_id: str,
    body=None,
) -> "list[tuple[str, bytes]]":
    """The gRPC metadata pair for one subject-scoped call's per-request credential.

    ``resource_id`` is the verb's id for a bodyless read (``GetDecision``'s ``decision_id`` and
    friends); pass ``""`` for a bodied verb, whose id lives inside ``body`` instead — gRPC leaves
    ``resource_id`` empty there and binds the WHOLE decoded request message instead (see
    :func:`~seam_sdk.crypto.request_sig_payload`). ``body`` is that exact protobuf request message;
    its ``SerializeToString()`` is what the digest covers, never a re-serialization taken after the
    fact, which would let two different wire payloads share one digest.

    Returns the gRPC ``metadata`` list a caller passes straight through to the stub call:
    ``[("x-seam-ticket-bin", ticket), ("x-seam-call-sig-bin", sig)]``.
    """
    body_digest = "" if body is None else tool_input_digest(body.SerializeToString())
    sig = request_sig(agent_seed, ticket, rpc_full_name, resource_id, body_digest)
    return [("x-seam-ticket-bin", ticket), ("x-seam-call-sig-bin", sig)]
