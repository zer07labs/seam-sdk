"""Session, decision and flow identifiers — the runtime's rules, checked client-side.

The server is authoritative for all of them. These helpers exist so a caller can mint, build and parse
ids without string-splitting by hand, and can catch a malformed id before spending an admission
challenge on it (seam-runtime ``docs/specs/session-open.md``: the presentation is verified before the
id check, so a refused id still spends the nonce).

* **Session id (Stage B, D2).** A client-minted **UUIDv7**: the canonical 36-character lowercase form,
  version nibble 7, RFC 9562 variant ``10`` (seam-types ``session_id.rs``, ``SessionUuidV7::parse``). Mint
  one with :func:`new_session_id`. Any other form — a v4, an uppercase v7, a token — is refused by
  :func:`validate_session_id`. The runtime 0.162.0 still *accepts* a v4 or a token (the v7-only rule is
  enforced from SB-F3), but the SDK refuses them now so a caller moves before the server does.

  The runtime also refuses a v7 whose embedded time is more than 5 minutes from the chain leader's clock.
  That is **not** checked here: it is measured against the leader's clock, not this machine's, so a
  client-side check would refuse good ids under clock skew and pass skewed ones anyway.
* **Decision id.** Two forms, both parsed by :func:`parse_decision_id`:

  * v1 ``dec:{tenant}:{session}`` — what the runtime still writes until SB-F3. Parsed by the P4 rule
    (a canonical lowercase UUID v4/v7, or a token of at least 22 ``[A-Za-z0-9_-]``), so the records of
    sessions opened before Stage B stay addressable.
  * v2 ``dec:{tenant}:{flow_id}:{l|s<version>}:{uuidv7}`` — the Stage B id the runtime mints from SB-F3
    (seam-types ``ids.rs``, ``DecisionIdV2::parse``). The client never builds one; it only reads them.
* **Flow id.** ``^[A-Za-z0-9_-]{1,128}$``. The whole leading-``_`` space is reserved for the runtime
  (``_default``, ``_control``); a caller-supplied flow id that starts with ``_`` is refused.

Stdlib only.
"""

from __future__ import annotations

import os
import re
import time
from dataclasses import dataclass
from typing import NamedTuple, Optional, Union

__all__ = [
    "DECISION_ID_PREFIX",
    "DEFAULT_FLOW_ID",
    "CONTROL_FLOW_ID",
    "InvalidSessionIdError",
    "InvalidDecisionIdError",
    "InvalidFlowIdError",
    "DecisionId",
    "DecisionIdV2",
    "new_session_id",
    "validate_session_id",
    "is_valid_session_id",
    "session_id_unix_ms",
    "validate_flow_id",
    "is_reserved_flow_id",
    "decision_id_for_session",
    "parse_decision_id",
]

#: The literal every decision id starts with.
DECISION_ID_PREFIX = "dec:"
#: The session-id byte cap (RFC-0004 §11.2 floor; Seam caps exactly there).
SESSION_ID_MAX_BYTES = 128
#: The P4 token form's minimum length — 16 random bytes in unpadded base64url (v1 decision ids only).
SESSION_ID_TOKEN_MIN_LEN = 22
#: The runtime's reserved flow for sessions with no flow (always Live).
DEFAULT_FLOW_ID = "_default"
#: The runtime's control-chain flow (env ``""``); never a decision's flow.
CONTROL_FLOW_ID = "_control"
#: The longest a whole v2 decision id may be (seam-types ``DECISION_ID_V2_MAX``): decision-api's 128-byte
#: ``attempt_id`` carries it verbatim (gate-response v2 §2, L0.5c Q3).
DECISION_ID_V2_MAX = 128
#: The most bytes the tenant, flow id and placement may take together (seam-types
#: ``DECISION_ID_V2_PARTS_MAX``): the rest of a v2 id is fixed at 43 bytes (``dec:``, three ``:`` and the
#: 36-byte UUIDv7), so 85 keeps every id within :data:`DECISION_ID_V2_MAX`. Refused, never truncated.
DECISION_ID_V2_PARTS_MAX = DECISION_ID_V2_MAX - 43
#: The refusal word of an over-cap v2 id (``conformance/v7/decision_ref_vectors.json`` ``decision_id_cap``).
DECISION_ID_TOO_LONG = "decision_id_too_long"

_TOKEN = re.compile(r"[A-Za-z0-9_-]+")
_ID_GRAMMAR = re.compile(r"[A-Za-z0-9_-]{1,128}")
# "Parses as a UUID": 8-4-4-4-12 hex in either case. Judged only as a UUID once it matches (P4).
_UUID_SHAPE = re.compile(
    r"[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}"
)
_CANONICAL_UUID_V4_V7 = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[47][0-9a-f]{3}-[0-9a-f]{4}-[0-9a-f]{12}"
)
_CANONICAL_UUID = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
)
_PLACEMENT_SANDBOX = re.compile(r"s([1-9][0-9]*)")
_U32_MAX = 0xFFFF_FFFF
_U48_MAX = (1 << 48) - 1


class InvalidSessionIdError(ValueError):
    """A session id the SDK refuses: not a canonical lowercase UUIDv7. ``reason`` says which rule."""

    def __init__(self, reason: str) -> None:
        # The id itself is deliberately not echoed, matching the runtime's refusal.
        super().__init__(f"invalid session id: {reason}")
        #: Which rule refused it, in words.
        self.reason = reason


class InvalidDecisionIdError(ValueError):
    """A decision id that is neither a valid v1 nor a valid v2 decision id."""

    def __init__(self, reason: str) -> None:
        super().__init__(f"invalid decision id: {reason}")
        #: Which rule refused it, in words.
        self.reason = reason


class InvalidFlowIdError(ValueError):
    """A flow id off the grammar, or in the runtime's reserved leading-``_`` space."""

    def __init__(self, reason: str) -> None:
        super().__init__(f"invalid flow id: {reason}")
        #: Which rule refused it, in words.
        self.reason = reason


class DecisionId(NamedTuple):
    """A parsed v1 decision id, ``dec:{tenant}:{session}``."""

    tenant: str
    session_id: str

    def __str__(self) -> str:
        return f"{DECISION_ID_PREFIX}{self.tenant}:{self.session_id}"


@dataclass(frozen=True)
class DecisionIdV2:
    """A parsed Stage B decision id, ``dec:{tenant}:{flow_id}:{l|s<version>}:{uuidv7}``.

    ``env`` is ``"live"`` (placement ``l``, ``version`` 0) or ``"sandbox"`` (placement ``s<version>``,
    ``version >= 1``). ``session_id`` is the session's UUIDv7. Deliberately not a tuple, so code that
    unpacks a v1 :class:`DecisionId` into two names fails loudly on a v2 id instead of misreading it.
    """

    tenant: str
    flow_id: str
    env: str
    version: int
    session_id: str

    @property
    def placement(self) -> str:
        """The placement part: ``l`` or ``s<version>``."""
        return "l" if self.env == "live" else f"s{self.version}"

    def __str__(self) -> str:
        return (
            f"{DECISION_ID_PREFIX}{self.tenant}:{self.flow_id}:{self.placement}:"
            f"{self.session_id}"
        )


def _v7_refusal(session_id: object) -> Optional[str]:
    """Why ``session_id`` is not a canonical lowercase UUIDv7, or ``None`` when it is."""
    if not isinstance(session_id, str):
        return f"must be a str, not {type(session_id).__name__}"
    if not _CANONICAL_UUID.fullmatch(session_id):
        return "must be a canonical lowercase UUID (36 characters, hyphens at 8, 13, 18, 23)"
    if session_id[14] != "7":
        return "must be a UUID version 7 (mint one with new_session_id())"
    if session_id[19] not in "89ab":
        return "must carry the RFC 9562 variant"
    return None


def _p4_refusal(session_id: object) -> Optional[str]:
    """The pre-Stage-B P4 rule, kept only for the session half of a v1 decision id."""
    if not isinstance(session_id, str):
        return f"must be a str, not {type(session_id).__name__}"
    try:
        n = len(session_id.encode("utf-8"))
    except UnicodeEncodeError:
        return "is not valid UTF-8"
    if n > SESSION_ID_MAX_BYTES:
        return f"is over the {SESSION_ID_MAX_BYTES}-byte cap"
    if _UUID_SHAPE.fullmatch(session_id):
        if _CANONICAL_UUID_V4_V7.fullmatch(session_id):
            return None
        return "a UUID-form id must be a canonical lowercase UUID of version 4 or 7"
    if not _TOKEN.fullmatch(session_id):
        return "uses characters outside [A-Za-z0-9_-]"
    if len(session_id) < SESSION_ID_TOKEN_MIN_LEN:
        return f"a token id must be at least {SESSION_ID_TOKEN_MIN_LEN} characters"
    return None


def _uuid7_from(unix_ms: int, rand: bytes) -> str:
    """The RFC 9562 UUIDv7 for ``unix_ms`` with ``rand`` (10 bytes) as its 74 random bits' source."""
    if not 0 <= unix_ms <= _U48_MAX:
        raise ValueError("the clock is outside the UUIDv7 48-bit millisecond range")
    if len(rand) != 10:
        raise ValueError("rand must be 10 bytes")
    b = bytearray(unix_ms.to_bytes(6, "big") + rand)
    b[6] = 0x70 | (b[6] & 0x0F)  # version 7 over the top nibble of rand_a
    b[8] = 0x80 | (b[8] & 0x3F)  # variant 10 over the top two bits of rand_b
    h = b.hex()
    return f"{h[0:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


def new_session_id() -> str:
    """Mint a session id: a UUIDv7 (RFC 9562) of the current Unix time in milliseconds and 74 random
    bits from the OS CSPRNG, in canonical lowercase form.

    Ids minted in the same millisecond differ only in their random bits; the runtime needs no
    monotonicity. Raises ``ValueError`` if the system clock is before 1970 or past the 48-bit range.
    """
    return _uuid7_from(time.time_ns() // 1_000_000, os.urandom(10))


def validate_session_id(session_id: str) -> str:
    """Return ``session_id`` unchanged if it is a canonical lowercase UUIDv7; else raise
    :class:`InvalidSessionIdError`. :func:`new_session_id` always passes; a v4 or a token does not."""
    reason = _v7_refusal(session_id)
    if reason is not None:
        raise InvalidSessionIdError(reason)
    return session_id


def is_valid_session_id(session_id: object) -> bool:
    """``True`` iff ``session_id`` is a canonical lowercase UUIDv7."""
    return _v7_refusal(session_id) is None


def session_id_unix_ms(session_id: str) -> int:
    """The Unix-millisecond time embedded in a UUIDv7 session id (its first 48 bits)."""
    validate_session_id(session_id)
    return int(session_id[0:8] + session_id[9:13], 16)


def is_reserved_flow_id(flow_id: str) -> bool:
    """``True`` iff ``flow_id`` is in the runtime's reserved leading-``_`` space."""
    return isinstance(flow_id, str) and flow_id.startswith("_")


def _flow_refusal(flow_id: object) -> Optional[str]:
    if not isinstance(flow_id, str) or not _ID_GRAMMAR.fullmatch(flow_id):
        return "must match ^[A-Za-z0-9_-]{1,128}$"
    return None


def validate_flow_id(flow_id: str) -> str:
    """Return ``flow_id`` unchanged if a caller may name it; else raise :class:`InvalidFlowIdError`.

    The grammar is ``^[A-Za-z0-9_-]{1,128}$`` and the whole leading-``_`` space (``_default``,
    ``_control`` and every other) is the runtime's: a caller naming one is refused, as the runtime
    refuses it (``INVALID_ARGUMENT``).
    """
    reason = _flow_refusal(flow_id)
    if reason is not None:
        raise InvalidFlowIdError(reason)
    if is_reserved_flow_id(flow_id):
        raise InvalidFlowIdError(
            "the leading-'_' flow id space is reserved for the runtime"
        )
    return flow_id


def _check_tenant(tenant: object) -> str:
    if not isinstance(tenant, str) or not _ID_GRAMMAR.fullmatch(tenant):
        raise InvalidDecisionIdError("tenant must match ^[A-Za-z0-9_-]{1,128}$")
    return tenant


def decision_id_for_session(tenant: str, session_id: str) -> str:
    """Build the v1 decision id ``dec:{tenant}:{session_id}`` the runtime writes until SB-F3.

    The session half is checked by the pre-Stage-B P4 rule, not the v7 rule, so the record of a session
    opened before Stage B stays addressable. From SB-F3 the runtime mints v2 ids itself; there is no v2
    builder here because a client never chooses one.
    """
    _check_tenant(tenant)
    reason = _p4_refusal(session_id)
    if reason is not None:
        raise InvalidDecisionIdError(f"session half: {reason}")
    return f"{DECISION_ID_PREFIX}{tenant}:{session_id}"


def _parse_v2(parts: list[str]) -> DecisionIdV2:
    _, tenant, flow_id, placement, session_id = parts
    _check_tenant(tenant)
    if placement == "l":
        env, version = "live", 0
    else:
        m = _PLACEMENT_SANDBOX.fullmatch(placement)
        # The length cap comes first: int() on a huge digit string raises a plain ValueError (3.11+).
        if m is None or len(m.group(1)) > 10 or int(m.group(1)) > _U32_MAX:
            raise InvalidDecisionIdError(
                "placement must be l or s<version> (1..=4294967295, no leading zero)"
            )
        env, version = "sandbox", int(m.group(1))
    reason = _v7_refusal(session_id)
    if reason is not None:
        raise InvalidDecisionIdError(f"session part: {reason}")
    if _flow_refusal(flow_id) is not None:
        raise InvalidDecisionIdError("flow id must match ^[A-Za-z0-9_-]{1,128}$")
    if is_reserved_flow_id(flow_id) and not (
        flow_id == DEFAULT_FLOW_ID and env == "live"
    ):
        raise InvalidDecisionIdError(
            "flow id is reserved for the runtime (only _default, only on l)"
        )
    # Last, in the runtime's order (``DecisionIdV2::new``). Every part is ASCII by now, so len() is bytes.
    if len(tenant) + len(flow_id) + len(placement) > DECISION_ID_V2_PARTS_MAX:
        raise InvalidDecisionIdError(
            f"{DECISION_ID_TOO_LONG}: tenant, flow id and placement are over "
            f"{DECISION_ID_V2_PARTS_MAX} bytes together (the id would pass {DECISION_ID_V2_MAX})"
        )
    return DecisionIdV2(tenant, flow_id, env, version, session_id)


def parse_decision_id(decision_id: str) -> Union[DecisionId, DecisionIdV2]:
    """Parse a decision id of either form, refusing anything else with :class:`InvalidDecisionIdError`.

    Five ``:``-separated parts is a v2 id (:class:`DecisionIdV2`); three is a v1 id (:class:`DecisionId`).
    Both carry ``tenant`` and ``session_id``. Anything else is refused rather than guessed at.

    A v2 id whose tenant, flow id and placement together pass :data:`DECISION_ID_V2_PARTS_MAX` bytes is
    refused with a reason starting :data:`DECISION_ID_TOO_LONG` (the runtime never mints one). A v1 id has
    no such cap.
    """
    if not isinstance(decision_id, str) or not decision_id.startswith(
        DECISION_ID_PREFIX
    ):
        raise InvalidDecisionIdError("must start with 'dec:'")
    parts = decision_id.split(":")
    if len(parts) == 5:
        return _parse_v2(parts)
    if len(parts) != 3:
        raise InvalidDecisionIdError(
            "must be dec:{tenant}:{session} or dec:{tenant}:{flow_id}:{l|s<version>}:{uuidv7}"
        )
    _, tenant, session_id = parts
    _check_tenant(tenant)
    reason = _p4_refusal(session_id)
    if reason is not None:
        raise InvalidDecisionIdError(f"session half: {reason}")
    return DecisionId(tenant, session_id)
