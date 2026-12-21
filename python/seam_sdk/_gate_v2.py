"""The Gate body v2 and its tag-0x02 block (decision lifecycle L1-R: readers only).

Specs (seam-runtime): ``docs/specs/seam-gate-block.v2.md`` (the body, ``seam-gate-digest:v2``, the tag
registry and the L0.5c Q1 prefix bytes) and ``docs/specs/decision-lifecycle-rules.v1.md`` §2 "Answer binding".
Vectors: ``conformance/v7/gate_block_tag02_vectors.json`` (hub group ``gate_block_tag02_vectors``) and
``conformance/v7/gate_block_v2_vector.json`` (the 0xFF framing vector).

An independent reading, sharing no code with the runtime::

    gate_body (v2) = u8(0x02) ‖ u8(status) ‖ be64(timeout_ms) ‖ u8(on_outage) ‖ be64(requested_at_ms)
      answered:    ‖ u8(tag) ‖ payload                 (to the end of the body, 1..=65536 B)
      unavailable: ‖ u8(reason) ‖ be64(given_up_at_ms) (the body ends here)
    gate_digest_v2 = SHA-256(be64(19) ‖ "seam-gate-digest:v2" ‖ gate_body)

Compact only: tag ``0x02`` carries decision-api's compact answer verbatim (it starts ``0xD2 0x02``);
``0x03..=0xFE`` are unassigned and ``0xFF`` is test-only, and the sealable-block rule refuses all of them.

Reader scope. :func:`compact_answer_facts` walks the compact answer only as far as ``policy_digest``,
which is all the answer-binding rule and the seal-kind cross-check (:func:`seam_sdk.check_seal_kind`)
read. It does not verify decision-api's signature or anchor, and does not check the answer for
canonical form: that is the answer verifier, not this reader.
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
    "GATE_BLOCK_TAG_DECISION_API_V2",
    "GATE_BLOCK_TAG_TEST",
    "GATE_COMPACT_PREFIX",
    "GateBlockRefused",
    "GateBodyV2",
    "GateAnswerFacts",
    "GateSealFacts",
    "INSTRUCTION_KINDS",
    "EXPLORE_ARMS",
    "decode_gate_body_v2",
    "gate_digest_v2",
    "sealable_answer",
    "compact_answer_facts",
    "check_answer_binding",
]

#: The version byte leading a Gate body v2 (inside the hashed body).
GATE_BODY_V2 = 0x02
#: The Gate body v2 digest's domain tag (19 ASCII bytes).
GATE_DIGEST_DOMAIN_V2 = b"seam-gate-digest:v2"
#: The largest answered block payload (the bytes after the tag).
GATE_BLOCK_MAX_LEN = 65536
#: Tag ``0x02``: decision-api gate-response v2, the payload is its compact answer.
GATE_BLOCK_TAG_DECISION_API_V2 = 0x02
#: Tag ``0xFF``: test and fixture blocks only; never sealable.
GATE_BLOCK_TAG_TEST = 0xFF
#: decision-api's compact answer prefix (gate-response v2 §5.2).
GATE_COMPACT_PREFIX = b"\xd2\x02"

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
    """A Gate body v2, sealable-block or answer-binding refusal. ``rule`` is the spec's rule name:
    ``gate_v2_*`` / ``gate_block_*`` (decode and tag rule) or ``answer_*`` (binding)."""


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


def sealable_answer(gate: GateBodyV2) -> bytes:
    """The runtime boundary's tag rule (L0.5c Q2): return the compact answer of an answered tag-``0x02``
    block whose payload starts ``0xD2 0x02``. Refuses ``gate_block_tag02_prefix`` (tag 2, no prefix),
    ``gate_block_tag_test`` (``0xFF``) and ``gate_block_tag_unassigned`` (``0x03..=0xFE``)."""
    if gate.status != "answered" or gate.tag is None or gate.payload is None:
        raise GateBlockRefused("gate_block_not_answered")
    if gate.tag == GATE_BLOCK_TAG_DECISION_API_V2:
        if not gate.payload.startswith(GATE_COMPACT_PREFIX):
            raise GateBlockRefused("gate_block_tag02_prefix")
        return gate.payload
    if gate.tag == GATE_BLOCK_TAG_TEST:
        raise GateBlockRefused("gate_block_tag_test")
    raise GateBlockRefused("gate_block_tag_unassigned")


#: decision-api's closed ``instruction.kind`` table (gate-response v2 §5.2): the compact byte indexes it.
INSTRUCTION_KINDS = ("delegate", "option", "escalate", "refuse")
#: The closed ``explore.arm`` table (gate-response v2 §2.4): the compact byte indexes it.
EXPLORE_ARMS = ("explore", "control")
# AUTHORITIES[1] in decision-api's compact symbol table: the `exploration` authority.
_AUTHORITY_EXPLORATION = 1


@dataclass(frozen=True)
class GateAnswerFacts:
    """The answer fields the binding rule and the seal-kind cross-check read, from a compact answer.
    ``unit_key_id`` is set only for a ``business_event_id`` unit. A compact answer carries no domain (it
    is decode context, v2 §5.2).

    ``instruction`` is the signed ``instruction.kind`` word (:data:`INSTRUCTION_KINDS`); ``explore_arm``
    is ``"explore"`` / ``"control"``, or ``None`` when the answer carries no ``explore``. ``revealed_draw``
    is decision-lifecycle-rules.v1 §2 step 2's draw: action ``automate``, authority ``exploration`` and
    arm ``explore`` (an ``advise`` with ``explore_skipped`` also has arm ``explore``, and is not one).
    ``by_exploration`` is the authority alone: the answer was decided by exploration."""

    inputs_hash: bytes
    unit_source: str
    unit_digest: bytes
    unit_key_id: str | None
    policy_digest: bytes
    prepare_id: str | None
    explore: bool
    instruction: str
    explore_arm: str | None
    by_exploration: bool
    revealed_draw: bool
    by_exploration: bool = False


@dataclass(frozen=True)
class GateSealFacts:
    """What a seal binds the answer to (the request and the runtime's own state). Digests are 32 raw
    bytes. ``exploration`` is an exploration seal (``explore_refused`` / ``explore_prepared``)."""

    case_digest: bytes
    unit_source: str
    unit_digest: bytes
    policy_digest: bytes
    domain: str
    unit_key_id: str | None = None
    prepare_id: str | None = None
    exploration: bool = False


class _Walk(_Reader):
    def varint(self) -> int:
        # Unsigned LEB128, at most 8 bytes (v2 §5.2). Canonical form is the answer verifier's check.
        v = 0
        for k in range(8):
            c = self.u8()
            v |= (c & 0x7F) << (7 * k)
            if not c & 0x80:
                return v
        raise GateBlockRefused(self.refusal)

    def text(self) -> bytes:
        n = self.varint()
        if n == 0:
            raise GateBlockRefused(self.refusal)
        return self.take(n)

    def sym(self) -> int | None:
        """A ``sym``: its table index, or ``None`` for an out-of-table string (``0xFF ‖ str``)."""
        i = self.u8()
        if i == 0xFF:
            self.text()
            return None
        return i


def _uuid_text(b: bytes) -> str:
    h = b.hex()
    return f"{h[0:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


def compact_answer_facts(payload: bytes) -> GateAnswerFacts:
    """Walk decision-api's compact answer (gate-response v2 §5.2) in layout order up to
    ``policy_digest``. Any overrun, a wrong prefix, an unknown unit source, an over-long varint, an empty
    string, a non-UTF-8 key id, an ``instruction.kind`` byte outside 0..=3 or an ``explore.arm`` byte
    outside 0..=1 is ``answer_unreadable`` (both tables are closed; seam-runtime
    ``gate_answer::compact_facts``)."""
    w = _Walk(bytes(payload), "answer_unreadable")
    if w.take(2) != GATE_COMPACT_PREFIX:
        raise GateBlockRefused("answer_unreadable")
    presence = int.from_bytes(w.take(2), "big")

    def bit(n: int) -> bool:
        return bool(presence & (1 << n))

    w.take(16)  # ask_id
    prepare_id = _uuid_text(w.take(16)) if bit(0) else None
    inputs_hash = w.take(32)
    source = w.u8()
    if source == 0:
        unit_source, unit_digest, key_id = "decision_id", w.take(32), None
    elif source == 1:
        unit_source, unit_digest = "business_event_id", w.take(32)
        try:
            key_id = w.text().decode("utf-8")
        except UnicodeDecodeError:
            raise GateBlockRefused("answer_unreadable") from None
    else:
        raise GateBlockRefused("answer_unreadable")
    automate = w.u8() == 0  # action: 0 automate
    if bit(1):
        w.text()  # outcome
    if bit(2):
        w.sym()  # route_reason
    if bit(3) and w.u8() == 2:
        w.sym()  # path: interim rule
    kind = w.u8()  # instruction.kind
    if kind >= len(INSTRUCTION_KINDS):
        raise GateBlockRefused("answer_unreadable")
    if bit(11):
        w.text()  # instruction.option
    by_exploration = w.sym() == _AUTHORITY_EXPLORATION  # authority
    w.sym()  # status
    explore_arm = None
    if bit(4):
        arm = w.u8()  # explore.arm
        if arm >= len(EXPLORE_ARMS):
            raise GateBlockRefused("answer_unreadable")
        explore_arm = EXPLORE_ARMS[arm]
        w.take(2)  # propensity_bp
        w.text()  # experiment_id
    if bit(5):
        w.text()  # score.option
        w.take(8)  # probability
        if bit(6):
            w.take(8)
        if bit(7):
            w.text()
        w.take(64)  # model_release, manifest_hash
        if bit(12):
            w.text()
        w.sym()  # identity_binding
    elif bit(13):
        w.take(32)
        w.sym()
    if bit(8):
        w.take(32)  # certificate_id
    w.varint()  # config.rev
    w.take(32)  # config.doc_sha256
    policy_digest = w.take(32)
    return GateAnswerFacts(
        inputs_hash=inputs_hash,
        unit_source=unit_source,
        unit_digest=unit_digest,
        unit_key_id=key_id,
        policy_digest=policy_digest,
        prepare_id=prepare_id,
        explore=bit(4),
        instruction=INSTRUCTION_KINDS[kind],
        explore_arm=explore_arm,
        by_exploration=by_exploration,
        revealed_draw=automate and by_exploration and explore_arm == "explore",
        by_exploration=by_exploration,
    )


def check_answer_binding(payload: bytes, seal: GateSealFacts) -> GateAnswerFacts:
    """The answer-binding rule (decision-lifecycle-rules.v1 §2) over a compact answer: ``case_digest`` =
    ``inputs_hash``; the unit (source, digest, key id) equal; ``policy_digest`` equal; ``prepare_id``
    equal (both absent or the same id); an exploration seal only over an answer carrying ``explore``.
    Returns the facts on success; raises :class:`GateBlockRefused` with an ``answer_*`` rule."""
    f = compact_answer_facts(payload)
    if f.inputs_hash != seal.case_digest:
        raise GateBlockRefused("answer_case_digest_mismatch")
    if (f.unit_source, f.unit_digest, f.unit_key_id) != (
        seal.unit_source,
        seal.unit_digest,
        seal.unit_key_id,
    ):
        raise GateBlockRefused("answer_unit_mismatch")
    if f.policy_digest != seal.policy_digest:
        raise GateBlockRefused("answer_policy_digest_mismatch")
    if f.prepare_id != seal.prepare_id:
        raise GateBlockRefused("answer_prepare_id_mismatch")
    if seal.exploration and not f.explore:
        raise GateBlockRefused("answer_explore_missing")
    return f
