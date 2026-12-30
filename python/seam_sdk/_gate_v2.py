"""The Gate body v2 (readers only).

Specs (seam-runtime): ``docs/specs/seam-gate-block.v2.md`` (the body and ``seam-gate-digest:v2``).
Vectors: ``conformance/v7/gate_block_tag02_vectors.json`` (hub group ``gate_block_tag02_vectors``) and
``conformance/v7/gate_block_v2_vector.json`` (the 0xFF framing vector).

An independent reading, sharing no code with the runtime::

    gate_body (v2) = u8(0x02) ‖ u8(status) ‖ be64(timeout_ms) ‖ u8(on_outage) ‖ be64(requested_at_ms)
      answered:    ‖ u8(tag) ‖ payload                 (to the end of the body, 1..=65536 B)
      unavailable: ‖ u8(reason) ‖ be64(given_up_at_ms) (the body ends here)
    gate_digest_v2 = SHA-256(be64(19) ‖ "seam-gate-digest:v2" ‖ gate_body)

The block is opaque here. :func:`seam_sdk.sealable_answer` applies the tag rule, and
:func:`seam_sdk.compact_answer_facts` reads the answer.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass

from .crypto import CommitmentRefused

__all__ = [
    "GATE_BODY_V2",
    "GATE_DIGEST_DOMAIN_V2",
    "GATE_BLOCK_MAX_LEN",
    "GateBlockRefused",
    "GateBodyV2",
    "decode_gate_body_v2",
    "gate_digest_v2",
]

#: The version byte leading a Gate body v2 (inside the hashed body).
GATE_BODY_V2 = 0x02
#: The Gate body v2 digest's domain tag (19 ASCII bytes).
GATE_DIGEST_DOMAIN_V2 = b"seam-gate-digest:v2"
#: The largest answered block payload (the bytes after the tag).
GATE_BLOCK_MAX_LEN = 65536

_STATUS = {1: "answered", 2: "unavailable"}
# v2 adds 3 (escalate) to v1's two values (L0.5c Q1). Gate body v1 still refuses it.
_ON_OUTAGE = {1: "refuse_seal", 2: "seal_gate_unavailable", 3: "escalate"}
# v1's reasons plus, v2 only (L0.5c Q1), 7/8/10. 4 is reserved; 9 and 11+ are unassigned.
_REASON = {
    1: "timeout",
    2: "connect",
    3: "http_5xx",
    5: "circuit_open",
    6: "token_mint",
    7: "clock_fault",
    8: "window_violation",
    10: "stale_answer",
}
_REASON_RESERVED = 4


class GateBlockRefused(CommitmentRefused):
    """A Gate body or block that is refused. ``rule`` is the spec's rule name: ``gate_v2_*`` /
    ``gate_block_*`` (decode and tag rule) or ``answer_unreadable``."""


@dataclass(frozen=True)
class GateBodyV2:
    """One strictly decoded Gate body v2.

    ``status`` is ``"answered"`` (``tag`` and ``payload`` set) or ``"unavailable"`` (``reason`` and
    ``given_up_at_ms`` set). ``on_outage`` is ``"refuse_seal"``, ``"seal_gate_unavailable"`` or
    ``"escalate"``. The payload is opaque here; :func:`sealable_answer` applies the tag rule.
    """

    status: str
    timeout_ms: int
    on_outage: str
    requested_at_ms: int
    tag: int | None = None
    payload: bytes | None = None
    reason: str | None = None
    given_up_at_ms: int | None = None


class _Reader:
    def __init__(self, b: bytes, refusal: str) -> None:
        self.b, self.i, self.refusal = b, 0, refusal

    def take(self, n: int) -> bytes:
        if n > len(self.b) - self.i:
            raise GateBlockRefused(self.refusal)
        out = self.b[self.i : self.i + n]
        self.i += n
        return out

    def u8(self) -> int:
        return self.take(1)[0]

    def be64(self) -> int:
        return struct.unpack(">Q", self.take(8))[0]


def decode_gate_body_v2(body: bytes) -> GateBodyV2:
    """Strictly decode a Gate body v2 (the ``0x05`` trailer's body, version byte included).

    Checks run in the runtime's order (``seam_types::gate::GateBodyV2::decode``): any overrun is
    ``gate_v2_truncated``; version, status and ``on_outage`` are checked as read; an answered block runs
    to the end of the body; an outage under ``refuse_seal`` is refused before its reason is read.
    Raises :class:`GateBlockRefused`.
    """
    b = bytes(body)
    r = _Reader(b, "gate_v2_truncated")
    if r.u8() != GATE_BODY_V2:
        raise GateBlockRefused("gate_v2_unknown_version")
    status = r.u8()
    if status not in _STATUS:
        raise GateBlockRefused("gate_v2_status_invalid")
    timeout_ms = r.be64()
    on_outage = r.u8()
    if on_outage not in _ON_OUTAGE:
        raise GateBlockRefused("gate_v2_on_outage_invalid")
    requested_at_ms = r.be64()
    common = {
        "status": _STATUS[status],
        "timeout_ms": timeout_ms,
        "on_outage": _ON_OUTAGE[on_outage],
        "requested_at_ms": requested_at_ms,
    }
    if status == 1:
        tag = r.u8()
        payload = b[r.i :]
        if tag < 0x02:
            raise GateBlockRefused("gate_block_tag_reserved")
        if not payload:
            raise GateBlockRefused("gate_block_payload_empty")
        if len(payload) > GATE_BLOCK_MAX_LEN:
            raise GateBlockRefused("gate_block_payload_too_long")
        return GateBodyV2(tag=tag, payload=payload, **common)
    if on_outage == 1:
        raise GateBlockRefused("gate_v2_unavailable_under_refuse_seal")
    reason = r.u8()
    if reason == _REASON_RESERVED:
        raise GateBlockRefused("gate_v2_reason_reserved")
    if reason not in _REASON:
        raise GateBlockRefused("gate_v2_reason_invalid")
    given_up_at_ms = r.be64()
    if r.i != len(b):
        raise GateBlockRefused("gate_v2_trailing_bytes")
    return GateBodyV2(reason=_REASON[reason], given_up_at_ms=given_up_at_ms, **common)


def gate_digest_v2(body: bytes) -> bytes:
    """``seam-gate-digest:v2`` (32 raw bytes) over the WHOLE body, prefix and block. The body is strictly
    decoded first, so a body the runtime could not have sealed is refused, never hashed."""
    b = bytes(body)
    decode_gate_body_v2(b)
    return hashlib.sha256(
        struct.pack(">Q", len(GATE_DIGEST_DOMAIN_V2)) + GATE_DIGEST_DOMAIN_V2 + b
    ).digest()
