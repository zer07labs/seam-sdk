"""The request half of the decision lifecycle (seam-runtime ``docs/specs/decision-lifecycle-api.v1.md``, L0.5c).

The typed case a gated decision is decided on (:class:`GateCase`), the unit it belongs to (:class:`GateUnit`),
decision-api's signed answer carried as its exact bytes (:class:`GateAnswer`), and the checks both clients run
before any RPC. Only the wire-pinned shapes are checked here: the grammars, the oneofs, the UUIDv7 and v2
decision-id forms, and the ``prepare_id`` ↔ ``decision_id`` pairing. The case schema, act-by and policy
rules are the server's.

Dark by construction: every parameter defaults to absent, and an absent parameter leaves its proto field
unset, so a call that passes none of them sends exactly the bytes it sent before. A runtime that does not
implement the lifecycle refuses each field, and the ``PrepareDecision`` verb, with ``INVALID_ARGUMENT``
``GATE_LIFECYCLE_NOT_BUILT`` (:func:`seam_sdk.is_lifecycle_not_built`).
"""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass, field
from typing import Any, Mapping, Optional, Union

from ._gen.seam.api.v1 import seam_pb2 as pb
from .ids import DecisionIdV2, InvalidDecisionIdError, _v7_refusal, parse_decision_id

#: The domain grammar: an **id**, 1-128 bytes of ``[A-Za-z0-9._:-]`` (``seam.proto`` ``GateCase.domain``).
_DOMAIN = re.compile(r"[A-Za-z0-9._:-]{1,128}")
#: A case key: 1-64 of ``[A-Za-z0-9_]`` (v2 typed-case grammar).
_CASE_KEY = re.compile(r"[A-Za-z0-9_]{1,64}")
#: The largest number magnitude a case value may carry: 2^53 − 1.
CASE_NUMBER_MAX = (1 << 53) - 1
#: ``business_event_id``: 1-256 UTF-8 bytes, used as given.
BUSINESS_EVENT_ID_MAX_BYTES = 256
#: The first two bytes of decision-api's compact v2 answer.
_COMPACT_MAGIC = b"\xd2\x04"


class InvalidGateRequestError(ValueError):
    """A decision-lifecycle argument the SDK refuses before any RPC. ``reason`` says which rule."""

    def __init__(self, reason: str) -> None:
        super().__init__(f"invalid gate request: {reason}")
        #: Which rule refused it, in words.
        self.reason = reason


def _has_lone_surrogate(s: str) -> bool:
    return any("\ud800" <= ch <= "\udfff" for ch in s)


def _check_case_value(key: str, value: Any) -> None:
    # bool first: it is an int subclass, and a boolean is its own case type.
    if isinstance(value, bool):
        return
    if isinstance(value, int):
        if abs(value) > CASE_NUMBER_MAX:
            raise InvalidGateRequestError(
                f"case value {key!r}: a number's magnitude must be at most 2^53-1"
            )
        return
    if isinstance(value, float):
        # An overflowed literal (``1e400``) parses to inf and is refused here, as is NaN.
        if not math.isfinite(value) or abs(value) > CASE_NUMBER_MAX:
            raise InvalidGateRequestError(
                f"case value {key!r}: a number must be finite with magnitude at most 2^53-1"
            )
        return
    if isinstance(value, str):
        if not value:
            raise InvalidGateRequestError(
                f"case value {key!r}: a string must be non-empty"
            )
        if _has_lone_surrogate(value):
            raise InvalidGateRequestError(
                f"case value {key!r}: a lone surrogate is not valid I-JSON"
            )
        return
    raise InvalidGateRequestError(
        f"case value {key!r}: must be a non-empty string, a number or a boolean "
        f"(got {type(value).__name__}; the case is flat and has no null)"
    )


def _check_case(case: Any) -> None:
    if not isinstance(case, dict):
        raise InvalidGateRequestError("the case must be a JSON object")
    for key, value in case.items():
        if not isinstance(key, str) or not _CASE_KEY.fullmatch(key):
            raise InvalidGateRequestError(
                "a case key must be 1-64 characters of [A-Za-z0-9_]"
            )
        _check_case_value(key, value)


def _no_duplicate_keys(pairs: list) -> dict:
    out: dict = {}
    for key, value in pairs:
        if key in out:
            raise InvalidGateRequestError(
                "the case repeats a key (I-JSON forbids duplicates)"
            )
        out[key] = value
    return out


def _refuse_constant(name: str) -> Any:
    raise InvalidGateRequestError(
        f"the case carries {name}, which is not a JSON number"
    )


def _case_bytes(
    case: Union[Mapping[str, Any], bytes, bytearray],
) -> "tuple[Union[Mapping[str, Any], bytes], bytes]":
    """``(the case as kept, the bytes sent)``. The kept case is a private copy (bytes, or a copied dict), so
    mutating the caller's object afterwards changes neither."""
    if isinstance(case, (bytes, bytearray)):
        raw = bytes(case)
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise InvalidGateRequestError("the case bytes are not UTF-8") from None
        try:
            parsed = json.loads(
                text,
                object_pairs_hook=_no_duplicate_keys,
                parse_constant=_refuse_constant,
            )
        except json.JSONDecodeError as e:
            raise InvalidGateRequestError(
                f"the case bytes are not JSON ({e.msg})"
            ) from None
        except (ValueError, RecursionError):
            # An integer past the interpreter's digit limit, or nesting past the recursion limit: neither is
            # a flat case, and neither may escape as anything but the typed refusal.
            raise InvalidGateRequestError(
                "the case bytes are not a flat JSON object"
            ) from None
        _check_case(parsed)
        # Sent as given: the digest is the server's (JCS), never the client's.
        return raw, raw
    if isinstance(case, Mapping):
        copied = dict(case)
        _check_case(copied)
        sent = json.dumps(
            copied, ensure_ascii=False, separators=(",", ":"), allow_nan=False
        ).encode("utf-8")
        return copied, sent
    raise TypeError(
        f"the case must be a Mapping or the JSON object's bytes, not {type(case).__name__}"
    )


@dataclass(frozen=True)
class GateCase:
    """The typed case decision-api decides (``seam.api.v1.GateCase``).

    ``domain`` is the decision domain ``gate_policy`` names (1-128 of ``[A-Za-z0-9._:-]``). ``case`` is the
    case: a flat Mapping (keys 1-64 of ``[A-Za-z0-9_]``; values a non-empty string, a number of magnitude at
    most 2^53 − 1, or a boolean; no ``None``), or that JSON object's UTF-8 bytes, which are checked and then
    sent exactly as given. Both are checked when the case is built, so a bad case never reaches the wire.

    The case is kept as a private copy (a dict, or bytes), so mutating the caller's object later changes
    nothing; the bytes sent are fixed when the case is built. Two cases are equal, and hash alike, when their
    domain and the bytes they send are.
    """

    domain: str
    case: Union[Mapping[str, Any], bytes] = field(compare=False)
    _case_json: bytes = field(init=False, repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.domain, str) or not _DOMAIN.fullmatch(self.domain):
            raise InvalidGateRequestError(
                "the domain must be 1-128 characters of [A-Za-z0-9._:-]"
            )
        kept, sent = _case_bytes(self.case)
        object.__setattr__(self, "case", kept)
        object.__setattr__(self, "_case_json", sent)

    @property
    def case_json(self) -> bytes:
        """The exact bytes sent as ``GateCase.case_json``."""
        return self._case_json

    def to_pb(self) -> "pb.GateCase":
        return pb.GateCase(domain=self.domain, case_json=self._case_json)


def _v2_decision_id(value: Any, what: str) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{what} must be a str, not {type(value).__name__}")
    try:
        parsed = parse_decision_id(value)
    except InvalidDecisionIdError as e:
        raise InvalidGateRequestError(f"{what}: {e.reason}") from None
    if not isinstance(parsed, DecisionIdV2):
        raise InvalidGateRequestError(
            f"{what} must be a v2 decision id dec:{{tenant}}:{{flow_id}}:{{l|s<version>}}:{{uuidv7}}"
        )
    return value


def _uuid7(value: Any, what: str) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{what} must be a str, not {type(value).__name__}")
    reason = _v7_refusal(value)
    if reason is not None:
        raise InvalidGateRequestError(f"{what}: {reason}")
    return value


@dataclass(frozen=True, kw_only=True)
class GateUnit:
    """The unit a decision belongs to (``seam.api.v1.GateUnit``): exactly one of ``business_event_id`` (the
    caller's business event, 1-256 UTF-8 bytes) or ``unit_ref`` (the v2 decision id of the unit's first
    record, for a retry or a compliance of it). Build it with :meth:`business_event` or
    :meth:`first_decision`."""

    business_event_id: Optional[str] = None
    unit_ref: Optional[str] = None

    def __post_init__(self) -> None:
        if (self.business_event_id is None) == (self.unit_ref is None):
            raise InvalidGateRequestError(
                "a unit is exactly one of business_event_id or unit_ref"
            )
        if self.business_event_id is not None:
            bid = self.business_event_id
            if not isinstance(bid, str):
                raise TypeError("business_event_id must be a str")
            try:
                n = len(bid.encode("utf-8"))
            except UnicodeEncodeError:
                raise InvalidGateRequestError(
                    "business_event_id is not valid UTF-8 (a lone surrogate)"
                ) from None
            if not 1 <= n <= BUSINESS_EVENT_ID_MAX_BYTES:
                raise InvalidGateRequestError(
                    "business_event_id must be 1-256 UTF-8 bytes"
                )
        else:
            _v2_decision_id(self.unit_ref, "unit_ref")

    @classmethod
    def business_event(cls, business_event_id: str) -> "GateUnit":
        return cls(business_event_id=business_event_id)

    @classmethod
    def first_decision(cls, unit_ref: str) -> "GateUnit":
        return cls(unit_ref=unit_ref)

    def to_pb(self) -> "pb.GateUnit":
        if self.business_event_id is not None:
            return pb.GateUnit(business_event_id=self.business_event_id)
        return pb.GateUnit(unit_ref=self.unit_ref)


@dataclass(frozen=True, kw_only=True)
class GateAnswer:
    """decision-api's signed answer as its exact bytes (``seam.api.v1.GateAnswer``): exactly one of the full
    JSON form or the compact form (starting ``0xD2 0x04``). Presented on a commit when the runtime may no
    longer hold the prepared answer; the runtime verifies it and never trusts it."""

    full_json: Optional[bytes] = None
    compact: Optional[bytes] = None

    def __post_init__(self) -> None:
        if (self.full_json is None) == (self.compact is None):
            raise InvalidGateRequestError(
                "an answer is exactly one of full_json or compact"
            )
        raw = self.full_json if self.full_json is not None else self.compact
        if not isinstance(raw, (bytes, bytearray)):
            raise TypeError("an answer form must be bytes")
        if not raw:
            raise InvalidGateRequestError("an answer form must be non-empty")
        if self.compact is not None and not bytes(self.compact).startswith(
            _COMPACT_MAGIC
        ):
            raise InvalidGateRequestError("a compact answer must start 0xD2 0x04")
        # Kept as immutable bytes, so the answer hashes and cannot change under the caller.
        name = "full_json" if self.full_json is not None else "compact"
        object.__setattr__(self, name, bytes(raw))

    @classmethod
    def from_pb(cls, answer: "pb.GateAnswer") -> "GateAnswer":
        form = answer.WhichOneof("form")
        if form == "full_json":
            return cls(full_json=bytes(answer.full_json))
        if form == "compact":
            return cls(compact=bytes(answer.compact))
        raise InvalidGateRequestError("the answer carries no form")

    def to_pb(self) -> "pb.GateAnswer":
        if self.full_json is not None:
            return pb.GateAnswer(full_json=bytes(self.full_json))
        return pb.GateAnswer(compact=bytes(self.compact))  # type: ignore[arg-type]


AnswerLike = Union[GateAnswer, "pb.GateAnswer"]


@dataclass(frozen=True)
class _GateFields:
    """The checked Gate request fields of one ``RunDecision`` / ``Commit``, applied after the request is built."""

    gate_case: Optional["pb.GateCase"]
    unit: Optional["pb.GateUnit"]
    prepare_id: Optional[str]
    prepared_answer: Optional["pb.GateAnswer"]
    decision_id: Optional[str]

    def apply(self, req: Any) -> None:
        # Each field is set only when given: an absent one stays unset, so the bytes are today's.
        if self.gate_case is not None:
            req.gate_case.CopyFrom(self.gate_case)
        if self.unit is not None:
            req.unit.CopyFrom(self.unit)
        if self.prepare_id is not None:
            req.prepare_id = self.prepare_id
        if self.prepared_answer is not None:
            req.prepared_answer.CopyFrom(self.prepared_answer)
        if self.decision_id is not None:
            req.decision_id = self.decision_id


def _case_pb(gate_case: Any) -> "pb.GateCase":
    if not isinstance(gate_case, GateCase):
        raise TypeError(f"gate_case must be a GateCase, not {type(gate_case).__name__}")
    return gate_case.to_pb()


def _unit_pb(unit: Any) -> "pb.GateUnit":
    if not isinstance(unit, GateUnit):
        raise TypeError(f"unit must be a GateUnit, not {type(unit).__name__}")
    return unit.to_pb()


def _answer_pb(answer: Any) -> "pb.GateAnswer":
    if isinstance(answer, GateAnswer):
        return answer.to_pb()
    if isinstance(answer, pb.GateAnswer):
        return GateAnswer.from_pb(
            answer
        ).to_pb()  # checked, never passed through unread
    raise TypeError(
        f"prepared_answer must be a GateAnswer or seam.api.v1.GateAnswer, not {type(answer).__name__}"
    )


def gate_fields(
    *,
    gate_case: Optional[GateCase],
    unit: Optional[GateUnit],
    prepare_id: Optional[str],
    prepared_answer: Optional[AnswerLike],
    decision_id: Optional[str],
) -> _GateFields:
    """Check the Gate fields of a ``RunDecision`` or ``Commit`` before any RPC.

    ``decision_id`` is required with ``prepare_id`` and absent without it (decision-lifecycle-rules.v1.md §2
    check 3), and ``prepared_answer`` only travels with the ``prepare_id`` it was prepared under.
    """
    if (prepare_id is None) != (decision_id is None):
        raise InvalidGateRequestError(
            "prepare_id and decision_id travel together: the commit names the decision id it was "
            "prepared under"
        )
    if prepared_answer is not None and prepare_id is None:
        raise InvalidGateRequestError(
            "prepared_answer needs the prepare_id it was prepared under"
        )
    return _GateFields(
        gate_case=None if gate_case is None else _case_pb(gate_case),
        unit=None if unit is None else _unit_pb(unit),
        prepare_id=None if prepare_id is None else _uuid7(prepare_id, "prepare_id"),
        prepared_answer=None
        if prepared_answer is None
        else _answer_pb(prepared_answer),
        decision_id=None
        if decision_id is None
        else _v2_decision_id(decision_id, "decision_id"),
    )


def prepare_request(
    session_id: str,
    gate_case: GateCase,
    *,
    unit: Optional[GateUnit],
    decision_id: Optional[str],
    ask_id: Optional[str],
    waiting_case_id: Optional[str] = None,
) -> "pb.PrepareDecisionRequest":
    """Build a checked ``PrepareDecisionRequest``. With no ``ask_id`` one is minted, so a resend inside the
    call (the one re-signed retry after a refused ticket) repeats the same ask rather than making a second.
    ``session_id`` is checked by the caller, before this."""
    from .ids import new_session_id

    req = pb.PrepareDecisionRequest(
        session_id=session_id, gate_case=_case_pb(gate_case)
    )
    if unit is not None:
        req.unit.CopyFrom(_unit_pb(unit))
    if decision_id is not None:
        req.decision_id = _v2_decision_id(decision_id, "decision_id")
    req.ask_id = new_session_id() if ask_id is None else _uuid7(ask_id, "ask_id")
    if waiting_case_id is not None:
        req.waiting_case_id = _v2_decision_id(waiting_case_id, "waiting_case_id")
    return req


def person_decisions_pb(person_decisions, prepare_id: Optional[str]) -> list:
    """``CommitRequest.person_decisions`` (person-decision.v1): each a :class:`~seam_sdk.PersonDecisionProof`
    (:func:`~seam_sdk.sign_person_decision`) or a generated ``PersonDecision``. Refused before any RPC
    (:class:`~seam_sdk.InvalidGateRequestError`): any without ``prepare_id``
    (``person_decision_without_prepare``: a person decides a case a prepared answer routed), or more than
    one (``person_decisions_too_many``). ``None`` and an empty sequence send nothing."""
    if person_decisions is None:
        return []
    if isinstance(person_decisions, (str, bytes)) or not hasattr(
        person_decisions, "__iter__"
    ):
        raise TypeError("person_decisions must be a sequence of person decisions")
    items = list(person_decisions)
    if not items:
        return []
    if prepare_id is None:
        raise InvalidGateRequestError(
            "person_decision_without_prepare: a person decision travels with prepare_id"
        )
    if len(items) > 1:
        raise InvalidGateRequestError(
            "person_decisions_too_many: at most one person decision per commit"
        )
    out = []
    for d in items:
        if isinstance(d, pb.PersonDecision):
            out.append(d)
        elif hasattr(d, "to_pb") and hasattr(d, "participant"):
            if len(d.signature) != 64:
                raise ValueError("person decision signature must be 64 bytes")
            out.append(d.to_pb(pb))
        else:
            raise TypeError(
                "person_decisions entries must be seam_sdk.PersonDecisionProof (sign_person_decision) "
                f"or PersonDecision, got {type(d).__name__}"
            )
    return out
