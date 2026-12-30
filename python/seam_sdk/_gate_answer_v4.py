"""The signed answer of decision-api, version 4 (``decision-api-gate-response.v4``): a full reader.

It reads both forms, the full JSON one and the compact one that a record holds, checks the signature under
keys that the caller trusts, and then every rule of the format. An answer is returned only when all of it
holds; otherwise :class:`GateAnswerRefused` names the first rule that failed. Vectors:
``conformance/answer-v4/vectors.json``::

    leaf    = SHA-256(JCS(answer))
    node    = SHA-256(0x01 ‖ left ‖ right)                       (the tree has the shape of RFC 6962)
    message = "decision-api-gate-response.v4" ‖ 0x0A ‖ root[32] ‖ u8(count) ‖ be64(signed_at_ms)

The compact bytes are decoded to the same answer and written as JCS again, so both forms go through the same
checks. **A model's option binds only inside the customer's signed limits**: ``binds`` is ``"model"`` then,
``"rule"`` for an option that a rule decided under a certificate, and ``None`` when no option binds.
"""

from __future__ import annotations

import hashlib
import json
import re
import struct
import unicodedata
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any, Optional

from .crypto import (
    CommitmentRefused,
    _b64url_decode_strict,
    _b64url_nopad,
    _ed25519_verify_strict,
    jcs_canonicalize,
)
from ._gate_v2 import GateBlockRefused, GateBodyV2
from .ids import DecisionIdV2, InvalidDecisionIdError, parse_decision_id

__all__ = [
    "GATE_ANSWER_V4_FORMAT",
    "GATE_COMPACT_PREFIX_V4",
    "GateAnswerRefused",
    "GateAnswerKey",
    "GateAnswerContext",
    "GateAnswerV4",
    "read_gate_answer_v4",
    "read_compact_gate_answer_v4",
    "GATE_BLOCK_TAG_DECISION_API_V4",
    "GATE_BLOCK_TAG_TEST",
    "INSTRUCTION_KINDS",
    "EXPLORE_ARMS",
    "GateAnswerFacts",
    "sealable_answer",
    "compact_answer_facts",
]

#: The answer's ``format``, and the first bytes of the signed message.
GATE_ANSWER_V4_FORMAT = "decision-api-gate-response.v4"
#: The first two bytes of the compact form.
GATE_COMPACT_PREFIX_V4 = b"\xd2\x04"
#: Gate block tag ``0x04``: the payload is decision-api's compact answer of version 4.
GATE_BLOCK_TAG_DECISION_API_V4 = 0x04
#: Tag ``0xFF``: test and fixture blocks only; never sealable.
GATE_BLOCK_TAG_TEST = 0xFF

_MAX_INT = 2**53 - 1
_MAX_WINDOW_MS = 3_600_000

_KEYS = frozenset(
    "format tenant env flow_id domain attempt_id ask_id prepare_id inputs_hash unit action outcome "
    "route_reason path instruction status explore score model_release manifest_hash model_observed "
    "identity_binding certificate_id config policy_digest prereg_digest lifecycle hold_reason "
    "answered_at_ms execute_by_ms control_gen waiting_case no_score_reason limits subject_tags".split()
)
_NESTED = {
    "unit": {"source", "digest", "unit_key_id"},
    "instruction": {"kind", "option", "authority"},
    "explore": {"arm", "propensity_bp", "experiment_id"},
    "score": {"option", "probability", "threshold", "segment"},
    "config": {"rev", "doc_sha256"},
    "limits": {"result", "version", "key_id", "share_draw", "check_draw"},
}

# The compact form's lists. Their order is part of the format, and they never grow.
_SOURCES = ("decision_id", "business_event_id")
_ACTIONS = ("automate", "advise", "route", "refused")
#: The words of ``instruction.kind``; the compact byte indexes them.
INSTRUCTION_KINDS = ("delegate", "option", "escalate", "refuse")
_PATHS = ("certified", "explore", "interim_rule:", "model_limits")
#: The words of ``explore.arm``; the compact byte indexes them.
EXPLORE_ARMS = ("explore", "control")
_NO_SCORE = ("scorer_failed", "rule", "draws_stopped", "refused", "not_asked")
_ROUTE_REASONS = (
    "rule",
    "uncertified",
    "below_threshold",
    "cannot_tell",
    "option_not_automated",
    "drift_hold",
    "outcome_hold",
    "certificate_expired",
    "certificate_model_mismatch",
    "require_calibration",
    "cost",
    "cost_field_missing",
    "capacity_deferred",
    "model_failed",
    "outside_limits",
    "waiting_case",
)
_RULES = ("own_rule", "follow_model", "escalate")
_AUTHORITIES = (
    "certificate",
    "exploration",
    "interim_rule",
    "rule",
    "control",
    "model_limits",
)
_STATUSES = (
    "answered",
    "score_unavailable",
    "explore_skipped",
    "cap_exhausted",
    "paused",
    "withdrawn",
)
_LIFECYCLES = ("setup", "settling", "certified", "held", "lapsed")
_HOLDS = ("outcome_hold", "drift_hold")
_BINDINGS = ("pinned", "alias", "unobservable")
_RESULTS = (
    "inside",
    "no_limits",
    "not_checked",
    "other_release",
    "answer_not_allowed",
    "below_bar",
    "over_amount",
    "amount_unreadable",
    "outside_share",
    "held_back",
)


class GateAnswerRefused(CommitmentRefused):
    """An answer that is not decision-api's, or that nobody may use. ``rule`` names the first check that
    failed. ``compact_tag``, ``compact_form``, ``envelope``, ``anchor``, ``key_not_in_force`` and
    ``signature`` say that it is not decision-api's answer; every other name, that it is one nobody may use."""


@dataclass(frozen=True)
class GateAnswerKey:
    """One key the caller trusts for answers of this tenant and env. ``public_key`` is 32 raw bytes. It is in
    force from ``not_before_ms`` until just before ``not_after_ms`` (``None``: no end)."""

    key_id: str
    public_key: bytes
    not_before_ms: int
    not_after_ms: Optional[int] = None


@dataclass(frozen=True)
class GateAnswerContext:
    """What the compact form leaves out, taken from the record that holds it. With a wrong value another
    answer comes out, and its signature fails."""

    tenant: str
    env: str
    flow_id: str
    domain: str
    attempt_id: str


@dataclass(frozen=True)
class GateAnswerV4:
    """An answer that passed every check. ``answer`` is the signed JSON object, ``full`` its full form.
    ``binds`` is ``"model"``, ``"rule"`` or ``None``; ``option`` is what the agent must do then."""

    answer: Mapping[str, Any]
    reference: str
    binds: Optional[str]
    option: Optional[str]
    signed_at_ms: int
    full: Mapping[str, Any]


def _need(ok: object, rule: str) -> None:
    if not ok:
        raise GateAnswerRefused(rule)


def _matches(pattern: str):
    rx = re.compile(pattern, re.ASCII)
    return lambda x: isinstance(x, str) and rx.fullmatch(x) is not None


_is_id = _matches(r"[A-Za-z0-9._:-]{1,128}")
_is_reason = _matches(r"[a-z][a-z0-9_]{0,63}")
_is_hash = _matches(r"sha256:[0-9a-f]{64}")
_is_hex64 = _matches(r"[0-9a-f]{64}")
_is_hex8 = _matches(r"[0-9a-f]{8}")
_is_uuid7 = _matches(
    r"[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"
)
_is_tag = _matches(r"hmac-sha256:[0-9a-f]{8}:[0-9a-f]{64}")
_is_draw_key = _matches(r"hmac-sha256:[0-9a-f]{16}")
_is_key_id = _matches(r"ed25519:[0-9a-f]{16}")


def _is_label(x: object) -> bool:
    return (
        isinstance(x, str)
        and 1 <= len(x) <= 128
        and not any(unicodedata.category(c) in ("Cc", "Cs") for c in x)
    )


def _is_int(x: object, low: int = 0, top: int = _MAX_INT) -> bool:
    return isinstance(x, int) and not isinstance(x, bool) and low <= x <= top


def _is_share(x: object) -> bool:
    return isinstance(x, (int, float)) and not isinstance(x, bool) and 0 <= x <= 1


def _is_path(x: object) -> bool:
    return isinstance(x, str) and (
        x in ("certified", "explore", "model_limits")
        or (x.startswith("interim_rule:") and _is_reason(x[13:]))
    )


def _one_of(*words: str):
    return lambda x: isinstance(x, str) and x in words


def _opt(form):
    return lambda x: x is None or form(x)


def _is_draw(x: Any) -> bool:
    return x is None or (
        _is_int(x["value"], 0, 9999) and _is_int(x["rate_bp"], 0, 10000)
    )


_FORMS = {
    "tenant": _is_id,
    "env": _one_of("live", "sandbox"),
    "flow_id": _is_id,
    "domain": _is_id,
    "attempt_id": _is_id,
    "ask_id": _is_uuid7,
    "prepare_id": _opt(_is_uuid7),
    "inputs_hash": _is_hash,
    "unit.source": _one_of(*_SOURCES),
    "unit.digest": _is_hex64,
    "unit.unit_key_id": _opt(_is_hex8),
    "action": _one_of(*_ACTIONS),
    "outcome": _opt(_is_label),
    "route_reason": _opt(_is_reason),
    "path": _opt(_is_path),
    "instruction.kind": _one_of(*INSTRUCTION_KINDS),
    "instruction.option": _opt(_is_label),
    "instruction.authority": _is_reason,
    "status": _is_reason,
    "explore.arm": _one_of(*EXPLORE_ARMS),
    "explore.propensity_bp": lambda x: _is_int(x, 1, 9999),
    "explore.experiment_id": _is_id,
    "score.option": _is_label,
    "score.probability": _is_share,
    "score.threshold": _opt(_is_share),
    "score.segment": _opt(_is_label),
    "model_release": _opt(_is_hash),
    "manifest_hash": _opt(_is_hash),
    "model_observed": _opt(_is_label),
    "identity_binding": _opt(_is_reason),
    "certificate_id": _opt(_is_hash),
    "config.rev": _is_int,
    "config.doc_sha256": _is_hash,
    "policy_digest": _is_hash,
    "prereg_digest": _opt(_is_hash),
    "lifecycle": _is_reason,
    "hold_reason": _opt(_is_reason),
    "answered_at_ms": _is_int,
    "execute_by_ms": _is_int,
    "control_gen": _is_int,
    "waiting_case": _opt(lambda x: isinstance(x, str)),
    "no_score_reason": _opt(_one_of(*_NO_SCORE)),
    "limits.result": _is_reason,
    "limits.version": _opt(_is_int),
    "limits.key_id": _opt(_is_draw_key),
    "limits.share_draw": _is_draw,
    "limits.check_draw": _is_draw,
    "subject_tags": lambda x: (
        isinstance(x, list) and all(isinstance(t, str) for t in x)
    ),
}


def _check_shape(a: dict) -> None:
    _need(a.get("format") == GATE_ANSWER_V4_FORMAT, "format")
    _need(set(a) == _KEYS, "answer_keys")
    objects = [
        (a[k], names)
        for k, names in _NESTED.items()
        if not (a[k] is None and k in ("explore", "score"))
    ]
    for value, names in objects:
        _need(isinstance(value, dict), "answer_value")
        _need(set(value) == names, "answer_keys")
    for draw in (a["limits"]["share_draw"], a["limits"]["check_draw"]):
        if draw is not None:
            _need(isinstance(draw, dict), "answer_value")
            _need(set(draw) == {"value", "rate_bp"}, "answer_keys")
    for name, form in _FORMS.items():
        top, _, sub = name.partition(".")
        if sub and a[top] is None:
            continue
        _need(form(a[top][sub] if sub else a[top]), "answer_value")


def _check_action(a: dict) -> None:
    ins, path, life = a["instruction"], a["path"], a["lifecycle"]
    kind, authority = ins["kind"], ins["authority"]
    interim = path is not None and path.startswith("interim_rule:")

    def there(*keys: str) -> bool:
        return all(a[k] is not None for k in keys)

    def gone(*keys: str) -> bool:
        return all(a[k] is None for k in keys)

    def by(*known: str) -> bool:
        # Where nothing binds, a word that the page does not name is accepted.
        return authority in known or authority not in _AUTHORITIES

    _need((ins["option"] is not None) == (kind == "option"), "action")
    if a["action"] == "automate":
        states = {
            "certified": ("certified",),
            "explore": ("settling",),
            "model_limits": ("setup", "settling", "certified", "lapsed"),
        }
        ok = (
            kind == "option"
            and there("outcome", "path")
            and gone("route_reason")
            and ins["option"] == a["outcome"]
            and life in states.get(path, ())
            and (
                authority == "model_limits"
                or (authority == "certificate" and path == "certified")
            )
            and (path == "certified") == there("certificate_id")
        )
    elif a["action"] == "advise":
        ok = interim and gone("outcome", "route_reason", "certificate_id")
        if kind == "option":
            ok = (
                ok
                and authority == "model_limits"
                and path == "interim_rule:follow_model"
                and life != "held"
            )
        else:
            ok = ok and kind == "delegate" and by("interim_rule")
    elif a["action"] == "route":
        ok = (
            kind == "escalate"
            and there("route_reason")
            and gone("outcome", "certificate_id")
            and (interim or path is None)
            and (by("interim_rule") if interim else by("certificate", "rule"))
        )
    else:
        ok = (
            kind == "refuse"
            and gone(
                "outcome", "route_reason", "path", "certificate_id", "score", "explore"
            )
            and by("control")
        )
    _need(ok, "action")


#: The actions a status word may stand with. A word that is not here is accepted, except on ``automate``.
_STATUS_ACTIONS = {
    "answered": ("automate", "advise", "route"),
    "score_unavailable": ("advise",),
    "explore_skipped": ("advise",),
    "cap_exhausted": ("advise",),
    "paused": ("refused",),
    "withdrawn": ("refused",),
}


def _check_limits(a: dict) -> None:
    lim, score, result = a["limits"], a["score"], a["limits"]["result"]
    version, share, check = lim["version"], lim["share_draw"], lim["check_draw"]
    _need((result == "not_checked") == (score is None), "limits")
    if result == "no_limits":
        _need(version is None, "limits")
    elif result != "not_checked":
        _need(version is not None, "limits")
    _need(version is None or version <= a["config"]["rev"], "limits")
    if result in ("inside", "held_back", "outside_share"):
        _need(share is not None, "limits")
        _need(
            (share["value"] < share["rate_bp"]) == (result != "outside_share"), "limits"
        )
    if result in ("no_limits", "not_checked"):
        _need(share is None, "limits")
    _need((check is not None) == (result == "inside"), "limits")
    _need((lim["key_id"] is not None) == (share is not None), "limits")
    if result in ("inside", "below_bar"):
        _need(score["threshold"] is not None, "limits")
        _need(
            (score["probability"] >= score["threshold"]) == (result == "inside"),
            "limits",
        )
    if a["route_reason"] == "outside_limits":
        _need(
            result not in ("inside", "no_limits", "not_checked", "held_back"), "limits"
        )


def _named_case(x: str) -> tuple[str, str, str]:
    """Tenant, flow and placement of a decision id."""
    try:
        d = parse_decision_id(x)
    except InvalidDecisionIdError:
        raise GateAnswerRefused("waiting_case") from None
    _need(isinstance(d, DecisionIdV2), "waiting_case")
    return tuple(x.split(":")[1:4])  # type: ignore[return-value]


def _check_waiting_case(a: dict) -> None:
    x = a["waiting_case"]
    if x is None:
        _need(a["route_reason"] != "waiting_case", "waiting_case")
        return
    named = _named_case(x)
    _need(named[:2] == (a["tenant"], a["flow_id"]), "waiting_case")
    _need(named == _named_case(a["attempt_id"]), "waiting_case")
    _need(a["action"] in ("route", "refused"), "waiting_case")
    if a["action"] == "route":
        _need(
            a["route_reason"] == "waiting_case"
            and a["instruction"]["authority"] == "rule"
            and all(a[k] is None for k in ("path", "score", "explore", "model_release"))
            and a["no_score_reason"] == "not_asked",
            "waiting_case",
        )


def _check_answer(a: dict, signed_at_ms: int) -> tuple[Optional[str], Optional[str]]:
    """Every rule on the answer itself, in the format's order. Returns what binds, and the option."""
    _check_shape(a)
    action, status, life, explore = (
        a["action"],
        a["status"],
        a["lifecycle"],
        a["explore"],
    )
    score, why, route_reason = a["score"], a["no_score_reason"], a["route_reason"]
    ins, answered, execute_by = (
        a["instruction"],
        a["answered_at_ms"],
        a["execute_by_ms"],
    )

    _need(answered < execute_by <= answered + _MAX_WINDOW_MS, "time_order")
    _need(answered <= signed_at_ms < execute_by, "time_order")
    _need(
        (a["unit"]["unit_key_id"] is None) == (a["unit"]["source"] == "decision_id"),
        "unit",
    )
    _check_action(a)

    _need(action in _STATUS_ACTIONS.get(status, _ACTIONS[1:]), "status")
    _need(
        status != "score_unavailable" or (ins["kind"] == "delegate" and score is None),
        "status",
    )
    _need((a["prereg_digest"] is not None) == (life == "settling"), "status")
    _need((a["hold_reason"] is not None) == (life == "held"), "status")

    arm = None if explore is None else explore["arm"]
    _need(arm is None or life == "settling", "explore")
    drawn = a["path"] == "explore" or (
        action == "advise" and status in ("explore_skipped", "cap_exhausted")
    )
    _need(drawn == (arm == "explore"), "explore")
    _need(arm != "control" or action in ("advise", "route"), "explore")

    _need((a["manifest_hash"] is not None) == (score is not None), "score")
    _need(score is not None or a["model_observed"] is None, "score")
    if score is not None:
        _need(a["model_release"] is not None, "score")
    else:
        _need(
            a["model_release"] is None or why in ("scorer_failed", "not_asked"), "score"
        )
    _need(
        (a["identity_binding"] is not None) == (a["model_release"] is not None), "score"
    )

    _need((why is None) == (score is not None), "no_score_reason")
    _need((why == "refused") == (action == "refused"), "no_score_reason")
    _need(
        status != "score_unavailable" or why in ("scorer_failed", "not_asked"),
        "no_score_reason",
    )
    _need(action != "automate" or score is not None or why == "rule", "no_score_reason")
    _need(route_reason != "rule" or why == "rule", "no_score_reason")
    if action == "route":
        _need(
            (why == "scorer_failed") == (route_reason == "model_failed"),
            "no_score_reason",
        )

    _check_limits(a)

    # A model's option binds only inside the customer's limits: all three together, or none of them.
    by_model = ins["kind"] == "option" and score is not None
    _need(by_model == (ins["authority"] == "model_limits"), "model_option")
    _need(by_model == (a["limits"]["result"] == "inside"), "model_option")
    _need(not by_model or ins["option"] == score["option"], "model_option")

    _check_waiting_case(a)
    tags = a["subject_tags"]
    _need(len(tags) <= 16 and all(map(_is_tag, tags)), "subject_tags")
    _need(all(x < y for x, y in zip(tags, tags[1:])), "subject_tags")
    return ("model" if by_model else "rule" if ins["kind"] == "option" else None), ins[
        "option"
    ]


def _root_of(leaf: bytes, index: int, count: int, path: list[bytes]) -> Optional[bytes]:
    """The root that an audit path leads to (RFC 9162, 2.1.3.2), or None when its length is wrong."""
    i, last, at = index, count - 1, leaf
    for p in path:
        if last == 0:
            return None
        if i & 1 or i == last:
            at = hashlib.sha256(b"\x01" + p + at).digest()
            while not i & 1 and i:
                i, last = i >> 1, last >> 1
        else:
            at = hashlib.sha256(b"\x01" + at + p).digest()
        i, last = i >> 1, last >> 1
    return at if last == 0 else None


def _hash_text(raw: bytes) -> str:
    return "sha256:" + raw.hex()


def _verify(
    full: Mapping[str, Any], root: bytes, sig: bytes, keys: Iterable[GateAnswerKey]
) -> GateAnswerV4:
    """Key, signature, then the answer. The anchor of ``full`` is already checked against ``root``."""
    text, s = full["answer_jcs"], full["signature"]
    try:
        a = json.loads(text)
    except (ValueError, RecursionError):
        a = None
    at = a.get("answered_at_ms") if isinstance(a, dict) else None
    key = next((k for k in keys if k.key_id == s["key_id"]), None)
    _need(key is not None and _is_int(at), "key_not_in_force")
    assert key is not None
    _need(
        key.not_before_ms <= at and (key.not_after_ms is None or at < key.not_after_ms),
        "key_not_in_force",
    )
    message = (
        GATE_ANSWER_V4_FORMAT.encode()
        + b"\n"
        + root
        + struct.pack(">BQ", s["count"], s["signed_at_ms"])
    )
    _need(_ed25519_verify_strict(key.public_key, sig, message), "signature")
    try:
        # A doubled key, a space or a number in another form does not come back as the same text.
        canonical = jcs_canonicalize(a) == text.encode()
    except (ValueError, TypeError, RecursionError, OverflowError):
        canonical = False
    _need(canonical, "answer_json")
    binds, option = _check_answer(a, s["signed_at_ms"])
    return GateAnswerV4(
        answer=a,
        reference="decision-api:" + full["anchor"]["leaf_sha256"],
        binds=binds,
        option=option,
        signed_at_ms=s["signed_at_ms"],
        full=full,
    )


def _snapshot(full: Any) -> Any:
    """``full`` as plain JSON values, read once: what is hashed is then also what is checked and returned, whatever
    the caller's object does meanwhile."""

    def plain(x: Any) -> dict:
        if isinstance(x, Mapping):
            return dict(x)
        raise TypeError

    try:
        return json.loads(json.dumps(full, default=plain))
    except (ValueError, TypeError, RecursionError):
        raise GateAnswerRefused("envelope") from None


def read_gate_answer_v4(
    full: Mapping[str, Any], keys: Iterable[GateAnswerKey]
) -> GateAnswerV4:
    """Read the full form: the parsed JSON ``{"answer_jcs", "anchor", "signature"}``. ``keys`` are the ones
    the caller trusts for this tenant and env. Raises :class:`GateAnswerRefused`."""
    full = _snapshot(full)
    ok = isinstance(full, Mapping) and set(full) == {
        "answer_jcs",
        "anchor",
        "signature",
    }
    _need(ok and isinstance(full["answer_jcs"], str), "envelope")
    anchor, s = full["anchor"], full["signature"]
    _need(
        isinstance(anchor, Mapping)
        and set(anchor) == {"leaf_index", "leaf_sha256", "path", "root_sha256"},
        "envelope",
    )
    _need(
        isinstance(s, Mapping)
        and set(s) == {"root_sha256", "count", "signed_at_ms", "key_id", "sig"},
        "envelope",
    )
    path = anchor["path"]
    _need(
        all(
            map(
                _is_hash,
                (anchor["leaf_sha256"], anchor["root_sha256"], s["root_sha256"]),
            )
        ),
        "envelope",
    )
    _need(
        isinstance(path, list) and len(path) <= 8 and all(map(_is_hash, path)),
        "envelope",
    )
    _need(
        _is_int(s["count"], 1, 255)
        and _is_int(anchor["leaf_index"], 0, s["count"] - 1),
        "envelope",
    )
    _need(_is_int(s["signed_at_ms"]) and _is_key_id(s["key_id"]), "envelope")
    try:
        sig = _b64url_decode_strict(s["sig"])
        leaf = hashlib.sha256(full["answer_jcs"].encode()).digest()
    except ValueError:
        raise GateAnswerRefused("envelope") from None
    _need(len(sig) == 64, "envelope")

    _need(_hash_text(leaf) == anchor["leaf_sha256"], "anchor")
    root = _root_of(
        leaf, anchor["leaf_index"], s["count"], [bytes.fromhex(p[7:]) for p in path]
    )
    _need(
        root is not None
        and _hash_text(root) == anchor["root_sha256"] == s["root_sha256"],
        "anchor",
    )
    assert root is not None
    return _verify(full, root, sig, keys)


class _Cursor:
    """The compact form's values. Anything that has a second spelling is ``compact_form``."""

    def __init__(self, b: bytes) -> None:
        self.b, self.i = b, 0

    def take(self, n: int) -> bytes:
        _need(n <= len(self.b) - self.i, "compact_form")
        self.i += n
        return self.b[self.i - n : self.i]

    def u(self, n: int) -> int:
        return int.from_bytes(self.take(n), "big")

    def varint(self) -> int:
        v = 0
        for k in range(8):
            c = self.u(1)
            v |= (c & 0x7F) << (7 * k)
            if c < 0x80:
                _need((k == 0 or c) and v <= _MAX_INT, "compact_form")
                return v
        raise GateAnswerRefused("compact_form")

    def text(self) -> str:
        raw = self.take(self.varint())
        _need(raw, "compact_form")
        try:
            return raw.decode()
        except UnicodeDecodeError:
            raise GateAnswerRefused("compact_form") from None

    def pick(self, words: tuple[str, ...]) -> str:
        i = self.u(1)
        _need(i < len(words), "compact_form")
        return words[i]

    def sym(self, words: tuple[str, ...]) -> str:
        i = self.u(1)
        if i != 0xFF:
            _need(i < len(words), "compact_form")
            return words[i]
        word = self.text()
        _need(word not in words, "compact_form")
        return word

    def hash(self) -> str:
        return _hash_text(self.take(32))

    def uuid(self) -> str:
        h = self.take(16).hex()
        text = f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:]}"
        _need(_is_uuid7(text), "compact_form")
        return text

    def share(self) -> float:
        raw = self.take(8)
        x = struct.unpack(">d", raw)[0]
        _need(0 <= x <= 1 and raw != b"\x80" + bytes(7), "compact_form")
        return x

    def draw(self) -> dict[str, int]:
        return {"value": self.u(2), "rate_bp": self.u(2)}


def _decode(
    c: _Cursor, context: GateAnswerContext
) -> tuple[dict[str, Any], bytes, bytes]:
    """The full form, the root and the signature."""
    bits = c.u(2)

    def has(n: int) -> bool:
        return bool(bits >> n & 1)

    scored = has(5)
    _need(not has(14), "compact_form")
    _need(scored or not (has(6) or has(7) or has(12)), "compact_form")
    _need(not (scored and has(13)), "compact_form")
    a: dict[str, Any] = {
        "format": GATE_ANSWER_V4_FORMAT,
        "tenant": context.tenant,
        "env": context.env,
        "flow_id": context.flow_id,
        "domain": context.domain,
        "attempt_id": context.attempt_id,
    }
    a["ask_id"] = c.uuid()
    a["prepare_id"] = c.uuid() if has(0) else None
    a["inputs_hash"] = c.hash()
    source, digest = c.pick(_SOURCES), c.take(32).hex()
    a["unit"] = {
        "source": source,
        "digest": digest,
        "unit_key_id": c.take(4).hex() if source == "business_event_id" else None,
    }
    a["action"] = c.pick(_ACTIONS)
    a["outcome"] = c.text() if has(1) else None
    a["route_reason"] = c.sym(_ROUTE_REASONS) if has(2) else None
    path = c.pick(_PATHS) if has(3) else None
    if path == "interim_rule:":
        path += c.sym(_RULES)
        _need(_is_path(path), "compact_form")
    a["path"] = path
    kind = c.pick(INSTRUCTION_KINDS)
    option = c.text() if has(11) else None
    a["instruction"] = {
        "kind": kind,
        "option": option,
        "authority": c.sym(_AUTHORITIES),
    }
    a["status"] = c.sym(_STATUSES)
    a["explore"] = (
        {
            "arm": c.pick(EXPLORE_ARMS),
            "propensity_bp": c.u(2),
            "experiment_id": c.text(),
        }
        if has(4)
        else None
    )
    a["score"] = (
        {
            "option": c.text(),
            "probability": c.share(),
            "threshold": c.share() if has(6) else None,
            "segment": c.text() if has(7) else None,
        }
        if scored
        else None
    )
    a["model_release"] = c.hash() if scored or has(13) else None
    a["manifest_hash"] = c.hash() if scored else None
    a["model_observed"] = c.text() if has(12) else None
    a["identity_binding"] = c.sym(_BINDINGS) if scored or has(13) else None
    a["certificate_id"] = c.hash() if has(8) else None
    a["config"] = {"rev": c.varint(), "doc_sha256": c.hash()}
    a["policy_digest"] = c.hash()
    a["prereg_digest"] = c.hash() if has(9) else None
    a["lifecycle"] = c.sym(_LIFECYCLES)
    a["hold_reason"] = c.sym(_HOLDS) if has(10) else None
    answered = a["answered_at_ms"] = c.varint()
    a["execute_by_ms"] = answered + c.varint()
    a["control_gen"] = c.varint()
    a["waiting_case"] = c.text() if has(15) else None
    a["no_score_reason"] = None if scored else c.pick(_NO_SCORE)
    result, parts = c.sym(_RESULTS), c.u(1)
    _need(parts < 16, "compact_form")
    a["limits"] = {
        "result": result,
        "version": c.varint() if parts & 1 else None,
        "key_id": "hmac-sha256:" + c.take(8).hex() if parts & 2 else None,
        "share_draw": c.draw() if parts & 4 else None,
        "check_draw": c.draw() if parts & 8 else None,
    }
    a["subject_tags"] = [
        f"hmac-sha256:{c.take(4).hex()}:{c.take(32).hex()}" for _ in range(c.u(1))
    ]
    index = c.u(1)
    steps = [c.take(32) for _ in range(c.u(1))]
    count = c.u(1)
    signed_at = answered + c.varint()
    key_id, sig = "ed25519:" + c.take(8).hex(), c.take(64)
    _need(c.i == len(c.b), "compact_form")
    _need(
        index < count and max(signed_at, a["execute_by_ms"]) <= _MAX_INT, "compact_form"
    )

    try:
        text = jcs_canonicalize(a)
    except (ValueError, TypeError):  # only a context that is not text
        raise GateAnswerRefused("compact_form") from None
    leaf = hashlib.sha256(text).digest()
    root = _root_of(leaf, index, count, steps)
    _need(len(steps) <= 8 and root is not None, "compact_form")
    assert root is not None
    full = {
        "answer_jcs": text.decode(),
        "anchor": {
            "leaf_index": index,
            "leaf_sha256": _hash_text(leaf),
            "path": [_hash_text(p) for p in steps],
            "root_sha256": _hash_text(root),
        },
        "signature": {
            "root_sha256": _hash_text(root),
            "count": count,
            "signed_at_ms": signed_at,
            "key_id": key_id,
            "sig": _b64url_nopad(sig),
        },
    }
    return full, root, sig


def read_compact_gate_answer_v4(
    compact: bytes, context: GateAnswerContext, keys: Iterable[GateAnswerKey]
) -> GateAnswerV4:
    """Read the compact form, the bytes under Gate block tag ``0x04``. ``context`` is what the record says;
    ``keys`` are the ones the caller trusts for this tenant and env. Raises :class:`GateAnswerRefused`."""
    b = bytes(compact)
    _need(b[:2] == GATE_COMPACT_PREFIX_V4, "compact_tag")
    full, root, sig = _decode(_Cursor(b[2:]), context)
    return _verify(full, root, sig, keys)


# ── the answer inside a record ───────────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class GateAnswerFacts:
    """What the seal-kind and person rules read from the answer in a record. Digests are 32 raw bytes.
    ``unit_key_id`` is set only for a ``business_event_id`` unit.

    ``instruction`` is the ``instruction.kind`` word (:data:`INSTRUCTION_KINDS`); ``explore_arm`` is
    ``"explore"`` / ``"control"``, or ``None`` when the answer carries no ``explore``. ``revealed_draw`` is a draw
    that decided: action ``automate``, path ``explore`` and arm ``explore``. ``by_exploration`` is the authority
    alone."""

    inputs_hash: bytes
    unit_source: str
    unit_digest: bytes
    unit_key_id: Optional[str]
    policy_digest: bytes
    prepare_id: Optional[str]
    explore: bool
    instruction: str
    explore_arm: Optional[str]
    revealed_draw: bool
    by_exploration: bool = False


def sealable_answer(gate: GateBodyV2) -> bytes:
    """The compact answer of an answered Gate body, by its block tag: tag ``0x04`` with a payload that starts
    ``0xD2 0x04``. Refuses ``gate_block_tag04_prefix`` (tag 4, another start), ``gate_block_tag_retired`` (2 and
    3: older answers, which nobody reads any more), ``gate_block_tag_test`` (``0xFF``) and
    ``gate_block_tag_unassigned``."""
    if gate.status != "answered" or gate.tag is None or gate.payload is None:
        raise GateBlockRefused("gate_block_not_answered")
    if gate.tag == GATE_BLOCK_TAG_DECISION_API_V4:
        if not gate.payload.startswith(GATE_COMPACT_PREFIX_V4):
            raise GateBlockRefused("gate_block_tag04_prefix")
        return gate.payload
    if gate.tag in (0x02, 0x03):
        raise GateBlockRefused("gate_block_tag_retired")
    if gate.tag == GATE_BLOCK_TAG_TEST:
        raise GateBlockRefused("gate_block_tag_test")
    raise GateBlockRefused("gate_block_tag_unassigned")


def compact_answer_facts(payload: bytes) -> GateAnswerFacts:
    """The facts of a compact answer whose form is right (``compact_tag``, ``compact_form``); any other is
    ``answer_unreadable``. **It does not say that the answer is decision-api's or may be used:** its signature and
    its other rules are :func:`read_compact_gate_answer_v4`'s, and the verdict on a record does not hang on them."""
    b = bytes(payload)
    try:
        _need(b[:2] == GATE_COMPACT_PREFIX_V4, "compact_tag")
        full, _, _ = _decode(_Cursor(b[2:]), GateAnswerContext("", "", "", "", ""))
    except GateAnswerRefused:
        raise GateBlockRefused("answer_unreadable") from None
    a = json.loads(full["answer_jcs"])
    unit, arm = a["unit"], a["explore"] and a["explore"]["arm"]

    def raw(h: str) -> bytes:
        return bytes.fromhex(h.removeprefix("sha256:"))

    return GateAnswerFacts(
        inputs_hash=raw(a["inputs_hash"]),
        unit_source=unit["source"],
        unit_digest=raw(unit["digest"]),
        unit_key_id=unit["unit_key_id"],
        policy_digest=raw(a["policy_digest"]),
        prepare_id=a["prepare_id"],
        explore=arm is not None,
        instruction=a["instruction"]["kind"],
        explore_arm=arm,
        revealed_draw=a["action"] == "automate"
        and a["path"] == "explore"
        and arm == "explore",
        by_exploration=a["instruction"]["authority"] == "exploration",
    )
