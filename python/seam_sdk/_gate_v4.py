"""The Gate body v4 (``0x04``): a person decided while the model was out (seal kind 7).

Sealed under ``seam-commitment-digest:v8`` only. Vectors: ``conformance/gate-v4/vectors.json``. Big-endian::

    gate_body (v4) = u8(0x04) ‖ u8(7) ‖ u8(reason) ‖ be64(outage_since_ms) ‖ be64(given_up_at_ms)
                   ‖ be64(settings_confirmed_at_ms) ‖ be64(terms_rev) ‖ settings_digest[32]
                   ‖ case_digest[32] ‖ expired_answer_digest[32] ‖ u8(len) ‖ domain[len]

It has no answer of the model. That the model was out is what the sealing server states under its own
signature, and no reader can prove it: show it as such, and never as ``person_decided``.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass
from typing import Optional
from types import MappingProxyType

from ._gate_v2 import GateBlockRefused
from .crypto import _FrameReader

__all__ = ["GATE_BODY_V4", "OUTAGE_REASONS", "GateBodyV4", "decode_gate_body_v4"]

#: The version byte leading a Gate body v4 (inside the hashed body).
GATE_BODY_V4 = 0x04
#: Why there is no answer of the model, by wire byte.
OUTAGE_REASONS = MappingProxyType(
    {
        1: "no answer in time",
        2: "no connection",
        3: "a server error",
        5: "calls paused after failures in a row",
        11: "closed after a restore",
        12: "the model is not available",
    }
)
_KIND = 7
_NONE = bytes(32)
_DOMAIN = re.compile(rb"[A-Za-z0-9._:-]{1,128}")


@dataclass(frozen=True)
class GateBodyV4:
    """One strictly decoded Gate body v4: what the sealing server states of the outage, and the case.
    ``reason`` is a key of :data:`OUTAGE_REASONS`; ``case_digest`` is what the person signed for;
    ``expired_answer_digest`` is the last signed answer about this case that ran out, if there was one."""

    reason: int
    outage_since_ms: int
    given_up_at_ms: int
    settings_confirmed_at_ms: int
    terms_rev: int
    settings_digest: bytes
    case_digest: bytes
    expired_answer_digest: Optional[bytes]
    domain: str

    # There is no answer: :func:`seam_sdk.sealable_answer` refuses this body.
    status = "unavailable"


def decode_gate_body_v4(body: bytes) -> GateBodyV4:
    """Strictly decode a Gate body v4 (version byte included), in layout order. Raises
    :class:`~seam_sdk.GateBlockRefused`: ``gate_body_version``, ``seal_kind``, ``reason``, ``time_order``,
    ``digest_missing``, ``domain``, ``bytes_left_over`` or ``cut_off``."""
    r = _Reader(bytes(body), "cut_off")
    if r.u8() != GATE_BODY_V4:
        raise GateBlockRefused("gate_body_version")
    kind = r.u8()
    if kind != _KIND:
        # 1 and 2 are the status byte of an older body that got the new number.
        raise GateBlockRefused(
            "gate_body_version" if kind in (1, 2) else "seal_kind", str(kind)
        )
    reason = r.u8()
    if reason not in OUTAGE_REASONS:
        raise GateBlockRefused("reason", str(reason))
    since, given_up, confirmed = struct.unpack(">QQQ", r.take(24))
    if given_up < since or confirmed <= since:
        raise GateBlockRefused("time_order")
    terms_rev = struct.unpack(">Q", r.take(8))[0]
    settings, case, expired = r.take(32), r.take(32), r.take(32)
    if _NONE in (settings, case):
        raise GateBlockRefused("digest_missing")
    n = r.u8()
    if not 1 <= n <= 128:
        raise GateBlockRefused("domain")
    domain = r.take(n)
    if not _DOMAIN.fullmatch(domain):
        raise GateBlockRefused("domain")
    if r.i != len(r.b):
        raise GateBlockRefused("bytes_left_over")
    return GateBodyV4(
        reason=reason,
        outage_since_ms=since,
        given_up_at_ms=given_up,
        settings_confirmed_at_ms=confirmed,
        terms_rev=terms_rev,
        settings_digest=settings,
        case_digest=case,
        expired_answer_digest=None if expired == _NONE else expired,
        domain=domain.decode("ascii"),
    )


class _Reader(_FrameReader):
    def take(self, n: int) -> bytes:
        if n > len(self.b) - self.i:
            raise GateBlockRefused(self.truncated)
        return super().take(n)
