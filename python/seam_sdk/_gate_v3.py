"""The Gate body v3 (``seal_kind`` and ``unit_ref``), the v2/v3/v4 seal-body dispatch, and the seal-kind
cross-check (decision lifecycle L1-rt-P2 P5a/P5b; person-decision-runtime T2/T3: readers only).

Specs (seam-runtime): ``docs/specs/seam-gate-block.v3.md`` (layout, refusals, cross-checks) and
``docs/specs/person-decision.v1.md`` (seal kind 6, ``person_decided``). Vector:
``conformance/v7/gate_block_v3_vector.json``.

An independent reading, sharing no code with the runtime::

    gate_body (v3) = u8(0x03) ‖ u8(1) ‖ be64(timeout_ms) ‖ u8(on_outage) ‖ be64(requested_at_ms)
                   ‖ u8(seal_kind) ‖ u8(len) ‖ unit_ref[len] ‖ u8(tag) ‖ payload   (to the end of the body)
    gate_digest_v2 = SHA-256(be64(19) ‖ "seam-gate-digest:v2" ‖ gate_body)        (unchanged domain)

``seal_kind`` is numbered like ``seam.api.v1`` ``SealStatus``: 1 ``answer``, 3 ``explore_refused``,
4 ``explore_prepared``, 5 ``gate_disagrees``, 6 ``person_decided``. 2 (``GATE_UNAVAILABLE``) is not a kind
(an unavailable seal is always a v2 body); 0 and 7-255 are refused.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from typing import Optional, Union
from types import MappingProxyType

from ._gate_v2 import (
    GATE_BLOCK_MAX_LEN,
    GATE_BODY_V2,
    GATE_DIGEST_DOMAIN_V2,
    GateBlockRefused,
    GateBodyV2,
    decode_gate_body_v2,
)
from ._gate_answer_v4 import GateAnswerFacts
from ._gate_v4 import GATE_BODY_V4, GateBodyV4, decode_gate_body_v4
from . import crypto as _crypto
from .ids import DecisionIdV2, InvalidDecisionIdError, parse_decision_id

__all__ = [
    "GATE_BODY_V3",
    "SEAL_KINDS",
    "SEAL_STATUS_WORDS",
    "GateBodyV3",
    "GateSealBody",
    "decode_gate_body_v3",
    "decode_gate_seal_body",
    "gate_seal_digest",
    "check_seal_kind",
]

#: The version byte leading a Gate body v3 (inside the hashed body).
GATE_BODY_V3 = 0x03
#: The seal kinds a v3 body may carry, by wire byte (= ``seam.api.v1`` ``SealStatus`` number).
SEAL_KINDS = MappingProxyType(
    {
        1: "answer",
        3: "explore_refused",
        4: "explore_prepared",
        5: "gate_disagrees",
        6: "person_decided",
    }
)
#: ``seam.api.v1`` ``SealStatus`` → its word, ``GATE_UNAVAILABLE`` (2) included (``DecisionSealed.gate``).
SEAL_STATUS_WORDS = {**SEAL_KINDS, 2: "gate_unavailable"}

#: The seal kind of a v4 body (wire byte 7): a person decided while the model was out.
PERSON_DECIDED_IN_OUTAGE = "person_decided_in_outage"

_ON_OUTAGE = {1: "refuse_seal", 2: "seal_gate_unavailable", 3: "escalate"}
# A decision id is at most this many bytes (decision-api's attempt_id cap).
_DECISION_ID_MAX = 128


@dataclass(frozen=True)
class GateBodyV3:
    """One strictly decoded Gate body v3: always answered. ``seal_kind`` is a :data:`SEAL_KINDS` word;
    ``unit_ref`` the canonical decision id the seal names (``None`` for none). ``tag`` / ``payload`` are
    decision-api's opaque block, exactly as in v2."""

    timeout_ms: int
    on_outage: str
    requested_at_ms: int
    seal_kind: str
    unit_ref: Optional[str]
    tag: int
    payload: bytes

    # The v2 accessors, so a reader can hand either body to :func:`seam_sdk.sealable_answer`.
    status = "answered"


def _canonical_unit_ref(raw: bytes) -> str:
    if len(raw) > _DECISION_ID_MAX:
        raise GateBlockRefused("gate_v3_unit_ref_invalid")
    try:
        s = raw.decode("utf-8")
        parsed = parse_decision_id(s)
    except (UnicodeDecodeError, InvalidDecisionIdError):
        raise GateBlockRefused("gate_v3_unit_ref_invalid") from None
    if not isinstance(parsed, DecisionIdV2) or str(parsed) != s:
        raise GateBlockRefused("gate_v3_unit_ref_invalid")
    return s


def _shape(kind: str, unit_ref: Optional[str]) -> None:
    # The codec's three meaningless shapes (seam-gate-block.v3 §Cross-checks).
    if kind == "answer" and unit_ref is None:
        raise GateBlockRefused("gate_v3_not_canonical")
    if kind == "explore_prepared" and unit_ref is not None:
        raise GateBlockRefused("gate_v3_prepared_unit_ref")
    if kind == "person_decided" and unit_ref is not None:
        raise GateBlockRefused("gate_v3_person_decided_unit_ref")


def decode_gate_body_v3(body: bytes) -> GateBodyV3:
    """Strictly decode a Gate body v3 (version byte included), in layout order, refusing at the first
    field that fails (``seam_types::gate_v3::GateBodyV3::decode``): ``gate_v3_unknown_version``,
    ``gate_v3_status_invalid`` (any status but 1), ``gate_v3_on_outage_invalid``,
    ``gate_v3_seal_kind_invalid``, ``gate_v3_unit_ref_invalid`` (not a canonical v2 decision id, or over
    128 bytes), the three shape rules (``gate_v3_not_canonical``, ``gate_v3_prepared_unit_ref``,
    ``gate_v3_person_decided_unit_ref``), then the block (``gate_block_tag_reserved``,
    ``gate_block_payload_empty``, ``gate_block_payload_too_long``). Any overrun, an absent block
    included, is ``gate_v3_truncated``. Raises :class:`~seam_sdk.GateBlockRefused`."""
    b = bytes(body)
    i = 0

    def take(n: int) -> bytes:
        nonlocal i
        if n > len(b) - i:
            raise GateBlockRefused("gate_v3_truncated")
        out = b[i : i + n]
        i += n
        return out

    if take(1)[0] != GATE_BODY_V3:
        raise GateBlockRefused("gate_v3_unknown_version")
    if take(1)[0] != 1:
        raise GateBlockRefused("gate_v3_status_invalid")
    timeout_ms = struct.unpack(">Q", take(8))[0]
    on_outage = take(1)[0]
    if on_outage not in _ON_OUTAGE:
        raise GateBlockRefused("gate_v3_on_outage_invalid")
    requested_at_ms = struct.unpack(">Q", take(8))[0]
    kind_byte = take(1)[0]
    if kind_byte not in SEAL_KINDS:
        raise GateBlockRefused("gate_v3_seal_kind_invalid")
    kind = SEAL_KINDS[kind_byte]
    n = take(1)[0]
    unit_ref = None if n == 0 else _canonical_unit_ref(take(n))
    _shape(kind, unit_ref)
    tag = take(1)[0]
    payload = b[i:]
    if tag < 0x02:
        raise GateBlockRefused("gate_block_tag_reserved")
    if not payload:
        raise GateBlockRefused("gate_block_payload_empty")
    if len(payload) > GATE_BLOCK_MAX_LEN:
        raise GateBlockRefused("gate_block_payload_too_long")
    return GateBodyV3(
        timeout_ms=timeout_ms,
        on_outage=_ON_OUTAGE[on_outage],
        requested_at_ms=requested_at_ms,
        seal_kind=kind,
        unit_ref=unit_ref,
        tag=tag,
        payload=payload,
    )


@dataclass(frozen=True)
class GateSealBody:
    """The Gate body a v7 or v8 record seals: ``version`` 2 (``body`` a :class:`~seam_sdk.GateBodyV2`), 3
    (a :class:`GateBodyV3`) or, under v8 only, 4 (a :class:`~seam_sdk.GateBodyV4`). ``raw`` is the exact body bytes (the ``seam-gate-digest:v2`` input)."""

    version: int
    body: Union[GateBodyV2, GateBodyV3, GateBodyV4]
    raw: bytes

    @property
    def seal_kind(self) -> Optional[str]:
        """``answer`` for an answered v2 body, ``None`` for an unavailable one, the v3 kind, or
        ``person_decided_in_outage`` for a v4 body."""
        if isinstance(self.body, GateBodyV4):
            return PERSON_DECIDED_IN_OUTAGE
        if isinstance(self.body, GateBodyV3):
            return self.body.seal_kind
        return "answer" if self.body.status == "answered" else None

    @property
    def unit_ref(self) -> Optional[str]:
        return self.body.unit_ref if isinstance(self.body, GateBodyV3) else None

    @property
    def answered(self) -> bool:
        return self.body.status == "answered"

    @property
    def digest(self) -> bytes:
        """``seam-gate-digest:v2`` over :attr:`raw` (32 raw bytes)."""
        return _digest_v2(self.raw)


def _digest_v2(b: bytes) -> bytes:
    return hashlib.sha256(
        struct.pack(">Q", len(GATE_DIGEST_DOMAIN_V2)) + GATE_DIGEST_DOMAIN_V2 + b
    ).digest()


def decode_gate_seal_body(body: bytes) -> GateSealBody:
    """Decode a record's Gate seal body by its first byte: ``0x02`` a v2 body, ``0x03`` a v3 body, ``0x04`` a
    v4 body. An empty body, any other first byte, or an older body with a ``0x04`` in front is
    ``gate_seal_body_unknown_version`` (``seam_types::gate_v3::GateSealBody::decode``). Raises :class:`~seam_sdk.GateBlockRefused`."""
    b = bytes(body)
    if b[:1] == bytes([GATE_BODY_V2]):
        return GateSealBody(2, decode_gate_body_v2(b), b)
    if b[:1] == bytes([GATE_BODY_V3]):
        return GateSealBody(3, decode_gate_body_v3(b), b)
    if b[:1] == bytes([GATE_BODY_V4]) and b[1:2] not in (b"\x01", b"\x02"):
        return GateSealBody(4, decode_gate_body_v4(b), b)
    raise GateBlockRefused("gate_seal_body_unknown_version")


def gate_seal_digest(body: bytes) -> bytes:
    """``seam-gate-digest:v2`` (32 raw bytes) over a whole v2, v3 or v4 body, strictly decoded first: the
    domain string is the same for each, and the version byte is inside the hashed body."""
    return decode_gate_seal_body(body).digest


def _v2_id(text: str) -> DecisionIdV2:
    parsed = parse_decision_id(text)
    if not isinstance(parsed, DecisionIdV2):
        raise InvalidDecisionIdError("not a v2 decision id")
    return parsed


def check_seal_kind(
    kind: str,
    record_id: Optional[str],
    unit_ref: Optional[str],
    sealed_action: str,
    answer: GateAnswerFacts,
) -> None:
    """The reader's cross-check of a Gate seal against its record and answer (seam-runtime
    ``gate_answer::check_seal_kind``), in the runtime's order and with its rule names:

    * ``person_decided``: an action (``seal_empty_action``), an ``escalate`` answer
      (``seal_person_decided_not_escalate``), no ``explore`` nor its authority (``seal_person_decided_with_explore``), no
      ``unit_ref`` (``gate_v3_person_decided_unit_ref``);
    * ``answer`` over an ``escalate`` answer: ``seal_answer_on_escalate``;
    * ``explore_prepared``: an empty action (``seal_prepared_with_action``), over a revealed draw
      (``seal_prepared_not_drawn``), no ``unit_ref`` (``seal_prepared_with_unit_ref``);
    * every other kind needs an action (``seal_empty_action``); ``explore_refused`` needs ``explore``
      (``seal_refused_without_explore``) and ``gate_disagrees`` its absence (``seal_disagrees_with_explore``);
    * a ``unit_ref`` names another record (``seal_unit_ref_self``) of the same tenant
      (``seal_unit_ref_tenant``) and, on a ``decision_id`` unit, SHA-256 of its text is the answer's unit
      digest (``seal_unit_ref_mismatch``).

    ``record_id`` is the decision id the record is bound to (canonical v2 text), or ``None`` when it is not known:
    then only the two rules that compare ``unit_ref`` with it are left out. Raises
    :class:`~seam_sdk.GateBlockRefused`."""
    if (
        kind == PERSON_DECIDED_IN_OUTAGE
    ):  # sealed in an outage: there is no answer to check against
        raise GateBlockRefused("seal_person_decided_not_escalate")
    empty = sealed_action == ""
    if kind == "person_decided":
        if empty:
            raise GateBlockRefused("seal_empty_action")
        if answer.instruction != "escalate":
            raise GateBlockRefused("seal_person_decided_not_escalate")
        if answer.explore_arm is not None or answer.by_exploration:
            raise GateBlockRefused("seal_person_decided_with_explore")
        if unit_ref is not None:
            raise GateBlockRefused("gate_v3_person_decided_unit_ref")
    elif kind == "answer" and not empty and answer.instruction == "escalate":
        raise GateBlockRefused("seal_answer_on_escalate")
    elif kind == "explore_prepared":
        if not empty:
            raise GateBlockRefused("seal_prepared_with_action")
        if not answer.revealed_draw:
            raise GateBlockRefused("seal_prepared_not_drawn")
        if unit_ref is not None:
            raise GateBlockRefused("seal_prepared_with_unit_ref")
    elif empty:
        raise GateBlockRefused("seal_empty_action")
    elif kind == "explore_refused" and answer.explore_arm is None:
        raise GateBlockRefused("seal_refused_without_explore")
    elif kind == "gate_disagrees" and answer.explore_arm is not None:
        raise GateBlockRefused("seal_disagrees_with_explore")
    if unit_ref is not None:
        ref = _v2_id(unit_ref)
        if record_id is not None:
            rec = _v2_id(record_id)
            if str(ref) == str(rec):
                raise GateBlockRefused("seal_unit_ref_self")
            if ref.tenant != rec.tenant:
                raise GateBlockRefused("seal_unit_ref_tenant")
        if (
            answer.unit_source == "decision_id"
            and hashlib.sha256(str(ref).encode()).digest() != answer.unit_digest
        ):
            raise GateBlockRefused("seal_unit_ref_mismatch")


def _read_for_crypto(body: bytes) -> tuple[bytes, Optional[str]]:
    sealed = decode_gate_seal_body(body)
    return sealed.digest, sealed.seal_kind


# `crypto.py` stays loadable as a single file, so it cannot import this module: register the strict
# Gate body reader its v7 and v8 digests and projections use (see `crypto._gate_seal_reader`).
_crypto._GATE_SEAL_READER = _read_for_crypto
