"""decision-api's deferred ask and its signed acknowledgement (``decision-api-gate-deferred.v1``: value layer only).

**Draft, not pinned, dark.** The format is decision-api's (``docs/specs/decision-api-gate-deferred.v1.md``,
reference ``server/src/gate_deferred.rs``); the hub freezes it with the runtime half in a later train, and until
then decision-api may revise it. Nothing in this SDK sends a deferred ask: these are checked values for a caller
that holds the bytes. Vectors: ``conformance/gate_deferred_v1_vectors.json`` (bundle
``decision_api_gate_deferred_v1``), a byte copy of decision-api's fixture and the oracle for this module.

An independent reading::

    ack_jcs     = JCS(ack)                                   (RFC 8785; exactly the 21 keys of spec §2)
    leaf_sha256 = SHA-256(ack_jcs)
    message     = "decision-api-gate-deferred.v1" ‖ 0x0A ‖ leaf_sha256 (32 B) ‖ be64(signed_at_ms)   (70 B)
    envelope    = {"ack_jcs": "...", "signature": {"leaf_sha256", "signed_at_ms", "key_id", "sig"}}

Ed25519 under the per-(tenant, env) ``gate_response`` key, verified strictly. The prefix and the length (an
answer's message is 71 bytes) keep an answer's signature from ever verifying as an acknowledgement.

- :func:`check_deferred_request` is spec §1's own checks on a request body.
- :func:`check_deferred_ack` is spec §2 (keys and value rules) on a parsed acknowledgement.
- :func:`verify_deferred_ack` is spec §4 steps 1-2: the envelope, the signature, then the acknowledgement.
- :func:`check_decided_link` is spec §5: whether a decided v4 answer (verified by the caller) belongs to an
  acknowledgement. It reads the answer's JSON form (the parse of a full form's ``answer_jcs``), because the link
  reads fields the compact walk (:class:`~seam_sdk.GateAnswerFacts`) does not carry: tenant, env, flow, domain,
  attempt, ``answered_at_ms``, ``control_gen`` and the draw itself.
"""

from __future__ import annotations

import hashlib
import json
import re
import struct
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from .crypto import (
    CommitmentRefused,
    _b64url_decode_strict,
    _ed25519_verify_strict,
    jcs_canonicalize,
)

__all__ = [
    "GATE_DEFERRED_FORMAT",
    "GATE_DEFERRED_MODE",
    "GATE_DEFERRED_KIND",
    "GATE_DEFERRED_MESSAGE_LEN",
    "GATE_DEFERRED_MIN_WINDOW_MS",
    "GATE_DEFERRED_MAX_WINDOW_MS",
    "GATE_DEFERRED_FALLBACKS",
    "GATE_DEFERRED_ACK_KEYS",
    "GateDeferredRefused",
    "GateDeferredRequestRefused",
    "DeferredUnit",
    "DeferredExplore",
    "DeferredAck",
    "DeferredAckSignature",
    "VerifiedDeferredAck",
    "check_deferred_request",
    "check_deferred_ack",
    "deferred_signing_message",
    "verify_deferred_ack",
    "check_decided_link",
]

#: The format name: the request's ``response_format``, the acknowledgement's ``format`` and the signing prefix.
GATE_DEFERRED_FORMAT = "decision-api-gate-deferred.v1"
#: The request's ``mode``.
GATE_DEFERRED_MODE = "deferred"
#: The acknowledgement's ``kind``.
GATE_DEFERRED_KIND = "requested"
#: The signed message's length: prefix, newline, leaf, ``signed_at_ms``.
GATE_DEFERRED_MESSAGE_LEN = len(GATE_DEFERRED_FORMAT) + 1 + 32 + 8
#: The decide window (``decide_by_ms - answered_at_ms``) bounds, ms; the upper is v2's ``MAX_EXEC_WINDOW_MS``.
GATE_DEFERRED_MIN_WINDOW_MS = 1_000
GATE_DEFERRED_MAX_WINDOW_MS = 3_600_000
#: The pre-registered fallbacks (``gate_policy.v1``'s set).
GATE_DEFERRED_FALLBACKS = ("refuse_seal", "escalate", "seal_gate_unavailable")
#: The acknowledgement's 21 keys (spec §2), table order.
GATE_DEFERRED_ACK_KEYS = (
    "format",
    "kind",
    "tenant",
    "env",
    "flow_id",
    "domain",
    "attempt_id",
    "ask_id",
    "deferred_id",
    "inputs_hash",
    "unit",
    "explore",
    "prereg_digest",
    "lifecycle",
    "model_release",
    "config",
    "policy_digest",
    "answered_at_ms",
    "decide_by_ms",
    "fallback",
    "control_gen",
)

_ANSWER_FORMAT = "decision-api-gate-response.v4"
_ENVELOPE_KEYS = ("ack_jcs", "signature")
_SIGNATURE_KEYS = ("leaf_sha256", "signed_at_ms", "key_id", "sig")
_UNIT_KEYS = ("source", "digest", "unit_key_id")
_EXPLORE_KEYS = ("arm", "propensity_bp", "experiment_id")
_CONFIG_KEYS = ("rev", "doc_sha256")
_REQUEST_KEYS = (
    "response_format",
    "mode",
    "tenant",
    "env",
    "flow_id",
    "attempt_id",
    "ask_id",
    "domain",
    "unit",
    "case",
    "expected_policy",
)
_ENVS = ("live", "sandbox")
_UNIT_SOURCES = ("decision_id", "business_event_id")
_ARMS = ("explore", "control")
_LIFECYCLES = ("setup", "settling", "certified", "held", "lapsed")
_MAX_SAFE_INTEGER = 2**53 - 1
_U64_MAX = 2**64 - 1
_MAX_PROPENSITY_BP = 9_999
_MAX_BUSINESS_EVENT_ID_BYTES = 256
_SIGNATURE_B64_LEN = 86

_ID = re.compile(r"[A-Za-z0-9._:-]{1,128}")
_CASE_KEY = re.compile(r"[A-Za-z0-9_]{1,64}")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_HASH = re.compile(r"sha256:[0-9a-f]{64}")
_KEY_ID = re.compile(r"ed25519:[0-9a-f]{16}")
_UUID_V7 = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"
)


class GateDeferredRefused(CommitmentRefused):
    """An acknowledgement or decided-link refusal. ``rule`` is spec §4's class: ``"signature"`` (the envelope,
    leaf, key or signature) or ``"binding"`` (the acknowledgement's rules, the signing time, or the link). The
    message after the class is advisory; only the class is normative."""


class GateDeferredRequestRefused(ValueError):
    """A deferred request refused before any ask (spec §1): ``status`` and ``code`` are decision-api's HTTP
    status and body code (``400 unsupported_response_format``, ``422 invalid_request``, v2's ``invalid_*``)."""

    def __init__(self, status: int, code: str, reason: str) -> None:
        super().__init__(f"{status} {code}: {reason}")
        self.status = status
        self.code = code
        self.reason = reason


@dataclass(frozen=True)
class DeferredUnit:
    """The acknowledgement's ``unit`` (v2 §2.4). ``unit_key_id`` is set only for ``business_event_id``."""

    source: str
    digest: str
    unit_key_id: str | None


@dataclass(frozen=True)
class DeferredExplore:
    """The draw made at ask time (v2 §2.4): ``arm`` is ``explore`` or ``control``."""

    arm: str
    propensity_bp: int
    experiment_id: str


@dataclass(frozen=True)
class DeferredAck:
    """A checked ``requested`` acknowledgement (spec §2). Hashes stay in their ``sha256:<hex>`` form."""

    format: str
    kind: str
    tenant: str
    env: str
    flow_id: str
    domain: str
    attempt_id: str
    ask_id: str
    deferred_id: str
    inputs_hash: str
    unit: DeferredUnit
    explore: DeferredExplore | None
    prereg_digest: str | None
    lifecycle: str
    model_release: str | None
    config_rev: int
    config_doc_sha256: str
    policy_digest: str
    answered_at_ms: int
    decide_by_ms: int
    fallback: str
    control_gen: int


@dataclass(frozen=True)
class DeferredAckSignature:
    """The envelope's ``signature`` (spec §3)."""

    leaf_sha256: str
    signed_at_ms: int
    key_id: str
    sig: str


@dataclass(frozen=True)
class VerifiedDeferredAck:
    """An acknowledgement whose signature and rules hold. ``ack_jcs`` is the exact signed line (what the runtime
    seals as the ``requested`` record, with ``signature``)."""

    ack: DeferredAck
    ack_jcs: str
    signature: DeferredAckSignature


# ── helpers ──────────────────────────────────────────────────────────────────────────────────────────


def _matches(p: re.Pattern[str], v: object) -> bool:
    return isinstance(v, str) and p.fullmatch(v) is not None


def _is_uint(v: object, top: int = _U64_MAX) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= top


def _exact_keys(
    o: Mapping[str, Any], keys: tuple[str, ...], what: str, check: str
) -> None:
    if sorted(o) != sorted(keys):
        raise GateDeferredRefused(
            check, f"{what} must have exactly the keys {sorted(keys)}, has {sorted(o)}"
        )


def _bad(reason: str) -> GateDeferredRefused:
    return GateDeferredRefused("binding", reason)


def _need(ok: bool, reason: str) -> None:
    if not ok:
        raise _bad(reason)


def _sig_bad(reason: str) -> GateDeferredRefused:
    return GateDeferredRefused("signature", reason)


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate key {k!r}")
        out[k] = v
    return out


def _no_constant(name: str) -> Any:
    raise ValueError(f"{name} is not JSON")


def _strict_parse(text: str) -> Any:
    """I-JSON: no repeated key, no NaN/Infinity. A lone surrogate escape surfaces later, at canonicalization."""
    return json.loads(
        text, object_pairs_hook=_no_duplicates, parse_constant=_no_constant
    )


# ── the request (spec §1) ────────────────────────────────────────────────────────────────────────────


def _check_typed_case(case: object) -> str | None:
    if not isinstance(case, Mapping):
        return "the case must be a JSON object"
    for k, v in case.items():
        if not _matches(_CASE_KEY, k):
            return f"case key {k!r} is not 1-64 of A-Z a-z 0-9 _"
        if isinstance(v, bool):
            continue
        if isinstance(v, str):
            if not v:
                return f"case.{k}: an empty string (omit a missing field)"
        elif isinstance(v, int):
            if abs(v) > _MAX_SAFE_INTEGER:
                return f"case.{k}: {v} has a magnitude above 2^53 - 1"
        elif isinstance(v, float):
            if not (v == v and abs(v) <= _MAX_SAFE_INTEGER):
                return f"case.{k}: {v} has a magnitude above 2^53 - 1"
        elif v is None:
            return f"case.{k}: null (omit a missing field)"
        else:
            return f"case.{k}: arrays and objects are not allowed (the case is flat)"
    return None


def check_deferred_request(request: Mapping[str, Any]) -> None:
    """Spec §1's request checks, in decision-api's order: ``response_format`` is this format (else ``400
    unsupported_response_format``), ``mode`` is ``deferred`` (else ``422 invalid_request``), then v2 §6's
    checks with v2's codes (``invalid_expected_policy``, ``invalid_attempt_id``, ``invalid_ask_id``,
    ``invalid_unit``, ``invalid_case``). A body that is not v2's 11 members with their JSON types is ``422
    invalid_request`` (decision-api's framework refuses it before the route). Raises
    :class:`GateDeferredRequestRefused`."""

    def refuse(status: int, code: str, reason: str) -> GateDeferredRequestRefused:
        return GateDeferredRequestRefused(status, code, reason)

    if not isinstance(request, Mapping) or sorted(request) != sorted(_REQUEST_KEYS):
        raise refuse(422, "invalid_request", "the body is not the request's 11 members")
    unit, policy = request["unit"], request["expected_policy"]
    shaped = (
        all(
            isinstance(request[k], str)
            for k in _REQUEST_KEYS
            if k not in ("unit", "case", "expected_policy")
        )
        and isinstance(unit, Mapping)
        and sorted(unit) == ["key", "source"]
        and all(isinstance(unit[k], str) for k in unit)
        and isinstance(policy, Mapping)
        and sorted(policy) == ["digest", "min_answer_rev"]
        and isinstance(policy["digest"], str)
        and _is_uint(policy["min_answer_rev"])
    )
    if not shaped:
        raise refuse(422, "invalid_request", "a member has the wrong JSON type")
    if request["response_format"] != GATE_DEFERRED_FORMAT:
        raise refuse(
            400,
            "unsupported_response_format",
            f"response_format is not {GATE_DEFERRED_FORMAT}",
        )
    if request["mode"] != GATE_DEFERRED_MODE:
        raise refuse(422, "invalid_request", f"mode is not {GATE_DEFERRED_MODE}")
    if policy["min_answer_rev"] > _MAX_SAFE_INTEGER or not _matches(
        _HASH, policy["digest"]
    ):
        raise refuse(
            400,
            "invalid_expected_policy",
            "expected_policy is {min_answer_rev: at most 2^53 - 1, digest: a hash}",
        )
    if not _matches(_ID, request["attempt_id"]):
        raise refuse(400, "invalid_attempt_id", "attempt_id is not an id")
    if not _matches(_UUID_V7, request["ask_id"]):
        raise refuse(400, "invalid_ask_id", "ask_id is not a lowercase UUIDv7")
    key = unit["key"]
    if unit["source"] == "decision_id":
        unit_ok = _matches(_ID, key)
    elif unit["source"] == "business_event_id":
        unit_ok = (
            0
            < len(key.encode("utf-8", "surrogatepass"))
            <= _MAX_BUSINESS_EVENT_ID_BYTES
        )
    else:
        unit_ok = False
    if not unit_ok:
        raise refuse(
            400,
            "invalid_unit",
            "unit is {source: decision_id, key: an id} or {source: business_event_id, key: 1-256 UTF-8 bytes}",
        )
    why = _check_typed_case(request["case"])
    if why is not None:
        raise refuse(400, "invalid_case", why)


# ── the acknowledgement's rules (spec §2) ────────────────────────────────────────────────────────────


def _nested(
    o: Mapping[str, Any], k: str, keys: tuple[str, ...], nullable: bool
) -> None:
    v = o[k]
    if isinstance(v, Mapping):
        _exact_keys(v, keys, k, "binding")
    elif not (v is None and nullable):
        raise _bad(f"{k} is not an object")


def _typed(ok: bool, k: str) -> None:
    if not ok:
        raise _bad(f"a value has the wrong type: {k}")


def check_deferred_ack(value: object) -> DeferredAck:
    """Spec §2: the acknowledgement's exact keys, JSON types and value rules, from its parsed JSON. Raises
    :class:`GateDeferredRefused` (class ``binding``)."""
    if not isinstance(value, Mapping):
        raise _bad("the acknowledgement is not a JSON object")
    o = value
    _exact_keys(o, GATE_DEFERRED_ACK_KEYS, "the acknowledgement", "binding")
    _nested(o, "unit", _UNIT_KEYS, False)
    _nested(o, "explore", _EXPLORE_KEYS, True)
    _nested(o, "config", _CONFIG_KEYS, False)

    str_keys = (
        "format",
        "kind",
        "tenant",
        "env",
        "flow_id",
        "domain",
        "attempt_id",
        "ask_id",
        "deferred_id",
        "inputs_hash",
        "lifecycle",
        "policy_digest",
        "fallback",
    )
    for k in str_keys:
        _typed(isinstance(o[k], str), k)
    for k in ("prereg_digest", "model_release"):
        _typed(o[k] is None or isinstance(o[k], str), k)
    for k in ("answered_at_ms", "decide_by_ms", "control_gen"):
        _typed(_is_uint(o[k]), k)
    u, e, c = o["unit"], o["explore"], o["config"]
    _typed(isinstance(u["source"], str) and isinstance(u["digest"], str), "unit")
    _typed(
        u["unit_key_id"] is None or isinstance(u["unit_key_id"], str),
        "unit.unit_key_id",
    )
    _typed(_is_uint(c["rev"]) and isinstance(c["doc_sha256"], str), "config")
    if e is not None:
        _typed(
            isinstance(e["arm"], str)
            and _is_uint(e["propensity_bp"])
            and isinstance(e["experiment_id"], str),
            "explore",
        )
    a = DeferredAck(
        format=o["format"],
        kind=o["kind"],
        tenant=o["tenant"],
        env=o["env"],
        flow_id=o["flow_id"],
        domain=o["domain"],
        attempt_id=o["attempt_id"],
        ask_id=o["ask_id"],
        deferred_id=o["deferred_id"],
        inputs_hash=o["inputs_hash"],
        unit=DeferredUnit(u["source"], u["digest"], u["unit_key_id"]),
        explore=None
        if e is None
        else DeferredExplore(e["arm"], e["propensity_bp"], e["experiment_id"]),
        prereg_digest=o["prereg_digest"],
        lifecycle=o["lifecycle"],
        model_release=o["model_release"],
        config_rev=c["rev"],
        config_doc_sha256=c["doc_sha256"],
        policy_digest=o["policy_digest"],
        answered_at_ms=o["answered_at_ms"],
        decide_by_ms=o["decide_by_ms"],
        fallback=o["fallback"],
        control_gen=o["control_gen"],
    )
    _check_values(a)
    return a


def _check_values(a: DeferredAck) -> None:
    _need(a.format == GATE_DEFERRED_FORMAT, f"format is not {GATE_DEFERRED_FORMAT}")
    _need(a.kind == GATE_DEFERRED_KIND, "kind is not requested")
    _need(_matches(_ID, a.tenant), "tenant is not 1-128 of A-Z a-z 0-9 . _ : -")
    _need(a.env in _ENVS, "env is not live or sandbox")
    for k, s in (
        ("flow_id", a.flow_id),
        ("domain", a.domain),
        ("attempt_id", a.attempt_id),
    ):
        _need(_matches(_ID, s), f"{k} is not an id")
    _need(_matches(_UUID_V7, a.ask_id), "ask_id is not a lowercase UUIDv7")
    _need(_matches(_UUID_V7, a.deferred_id), "deferred_id is not a lowercase UUIDv7")
    for k, h in (
        ("inputs_hash", a.inputs_hash),
        ("config.doc_sha256", a.config_doc_sha256),
        ("policy_digest", a.policy_digest),
        ("model_release", a.model_release),
        ("prereg_digest", a.prereg_digest),
    ):
        _need(h is None or _matches(_HASH, h), f"{k} is not a hash")
    _need(
        a.unit.source in _UNIT_SOURCES,
        "unit.source is not decision_id or business_event_id",
    )
    _need(_matches(_HEX64, a.unit.digest), "unit.digest is not 64 lowercase hex digits")
    if a.unit.unit_key_id is None:
        key_ok = a.unit.source == "decision_id"
    else:
        key_ok = a.unit.source == "business_event_id" and _matches(
            _ID, a.unit.unit_key_id
        )
    _need(
        key_ok,
        "unit.unit_key_id is null for decision_id and a key id for business_event_id",
    )
    _need(a.lifecycle in _LIFECYCLES, "lifecycle is not a known lifecycle state")
    _need(
        (a.prereg_digest is not None) == (a.lifecycle == "settling"),
        "prereg_digest is present exactly when lifecycle is settling",
    )
    if a.explore is not None:
        _need(a.explore.arm in _ARMS, "explore.arm is not explore or control")
        _need(
            1 <= a.explore.propensity_bp <= _MAX_PROPENSITY_BP,
            "explore.propensity_bp is not in 1..=9999",
        )
        _need(
            _matches(_ID, a.explore.experiment_id), "explore.experiment_id is not an id"
        )
        _need(a.lifecycle == "settling", "explore is present outside settling")
    _need(
        a.fallback in GATE_DEFERRED_FALLBACKS,
        "fallback is not refuse_seal, escalate or seal_gate_unavailable",
    )
    for k, n in (
        ("config.rev", a.config_rev),
        ("answered_at_ms", a.answered_at_ms),
        ("decide_by_ms", a.decide_by_ms),
        ("control_gen", a.control_gen),
    ):
        _need(n <= _MAX_SAFE_INTEGER, f"{k} is above 2^53 - 1")
    window = a.decide_by_ms - a.answered_at_ms
    _need(
        GATE_DEFERRED_MIN_WINDOW_MS <= window <= GATE_DEFERRED_MAX_WINDOW_MS,
        "decide_by_ms - answered_at_ms is not in 1000..=3600000",
    )


# ── signing and verifying (spec §3, §4) ──────────────────────────────────────────────────────────────


def deferred_signing_message(leaf_sha256: bytes, signed_at_ms: int) -> bytes:
    """The 70-byte signed message: ``FORMAT ‖ 0x0A ‖ leaf (32 B) ‖ be64(signed_at_ms)``."""
    leaf = bytes(leaf_sha256)
    if len(leaf) != 32:
        raise ValueError("the leaf is 32 bytes")
    return (
        GATE_DEFERRED_FORMAT.encode("ascii")
        + b"\n"
        + leaf
        + struct.pack(">Q", signed_at_ms)
    )


def _key_id(public_key: bytes) -> str:
    return "ed25519:" + hashlib.sha256(public_key).hexdigest()[:16]


def verify_deferred_ack(
    envelope: object, keys: Mapping[str, bytes]
) -> VerifiedDeferredAck:
    """Spec §4 steps 1-2 over a parsed envelope (or its JSON text). ``keys`` maps ``key_id`` to a 32-byte
    Ed25519 public key in force for the acknowledgement's (tenant, env) at its ``answered_at_ms``; picking
    them is the caller's, as for v2. Step 1 (exact envelope keys, the leaf, the key, a strict signature
    over the 70-byte message) refuses class ``signature``; step 2 (``ack_jcs`` is I-JSON and the JCS of its own
    parse, spec §2's rules, ``signed_at_ms`` in ``[answered_at_ms, decide_by_ms)``) refuses class ``binding``.
    Step 3 (against the request and policy) is the runtime's. Raises :class:`GateDeferredRefused`."""
    if isinstance(envelope, (str, bytes, bytearray)):
        try:
            envelope = _strict_parse(
                envelope.decode("utf-8") if not isinstance(envelope, str) else envelope
            )
        except (ValueError, UnicodeDecodeError):
            raise _sig_bad("the envelope is not JSON") from None
    if not isinstance(envelope, Mapping):
        raise _sig_bad("the envelope is not a JSON object")
    _exact_keys(envelope, _ENVELOPE_KEYS, "the envelope", "signature")
    s = envelope["signature"]
    if not isinstance(s, Mapping):
        raise _sig_bad("signature is not an object")
    _exact_keys(s, _SIGNATURE_KEYS, "signature", "signature")
    ack_jcs = envelope["ack_jcs"]
    if not (
        isinstance(ack_jcs, str)
        and isinstance(s["leaf_sha256"], str)
        and _is_uint(s["signed_at_ms"])
        and isinstance(s["key_id"], str)
        and isinstance(s["sig"], str)
    ):
        raise _sig_bad("an envelope value has the wrong type")
    try:
        line = ack_jcs.encode("utf-8")
    except UnicodeEncodeError:
        raise _sig_bad("ack_jcs is not valid UTF-8 text") from None
    leaf = hashlib.sha256(line).digest()
    if s["leaf_sha256"] != "sha256:" + leaf.hex():
        raise _sig_bad("signature.leaf_sha256 is not SHA-256 of ack_jcs")
    signed_at_ms: int = s["signed_at_ms"]
    if signed_at_ms > _MAX_SAFE_INTEGER:
        raise _sig_bad("signature.signed_at_ms is above 2^53 - 1")
    key_id: str = s["key_id"]
    if not _matches(_KEY_ID, key_id):
        raise _sig_bad("signature.key_id is not ed25519:<16 lowercase hex>")
    pk = keys.get(key_id)
    if pk is None:
        raise _sig_bad(f"key {key_id} is not in force")
    pk = bytes(pk)
    if len(pk) != 32 or _key_id(pk) != key_id:
        raise _sig_bad("the trusted key does not hash to its key id")
    try:
        if len(s["sig"]) != _SIGNATURE_B64_LEN:
            raise ValueError
        raw = _b64url_decode_strict(s["sig"])
    except ValueError:
        raise _sig_bad(
            "signature.sig is not 86 characters of canonical base64url without padding"
        ) from None
    if not _ed25519_verify_strict(
        pk, raw, deferred_signing_message(leaf, signed_at_ms)
    ):
        raise _sig_bad("the signature does not verify (RFC 8032, strict)")
    try:
        parsed = _strict_parse(ack_jcs)
        canonical = jcs_canonicalize(parsed)
    except (ValueError, TypeError, UnicodeEncodeError):
        raise _bad(
            "ack_jcs is not I-JSON (malformed, or a lone surrogate escape)"
        ) from None
    if canonical != line:
        raise _bad("ack_jcs is not the JCS of its own parse")
    ack = check_deferred_ack(parsed)
    _need(
        ack.answered_at_ms <= signed_at_ms < ack.decide_by_ms,
        "signature.signed_at_ms is not in [answered_at_ms, decide_by_ms)",
    )
    return VerifiedDeferredAck(
        ack=ack,
        ack_jcs=ack_jcs,
        signature=DeferredAckSignature(
            s["leaf_sha256"], signed_at_ms, key_id, s["sig"]
        ),
    )


# ── the decided answer (spec §5) ─────────────────────────────────────────────────────────────────────

_MISSING = object()


def check_decided_link(ack: DeferredAck, answer: Mapping[str, Any]) -> None:
    """Spec §5: whether a decided v4 answer belongs to ``ack``. ``answer`` is the answer's JSON object (the
    parse of a full form's ``answer_jcs``), already verified by the caller
    (:func:`~seam_sdk.read_gate_answer_v4`). It links when its ``format`` is v4's and ``prepare_id`` is null; its tenant, env, flow, domain, attempt, ask, ``inputs_hash`` and
    ``unit`` are the acknowledgement's; its ``explore`` is the acknowledgement's or null; ``answered_at_ms`` is in
    ``[ack.answered_at_ms, ack.decide_by_ms)``; and ``control_gen`` is at least the acknowledgement's. Raises
    :class:`GateDeferredRefused` (class ``binding``)."""
    if not isinstance(answer, Mapping):
        raise _bad("the decided answer is not a JSON object")

    def get(k: str) -> Any:
        return answer.get(k, _MISSING)

    _need(
        get("format") == _ANSWER_FORMAT, f"the decided answer is not {_ANSWER_FORMAT}"
    )
    _need(get("prepare_id") is None, "the decided answer carries a prepare_id")
    for k in (
        "tenant",
        "env",
        "flow_id",
        "domain",
        "attempt_id",
        "ask_id",
        "inputs_hash",
    ):
        _need(
            get(k) == getattr(ack, k),
            f"the decided answer's {k} is not the acknowledgement's",
        )
    unit = {
        "source": ack.unit.source,
        "digest": ack.unit.digest,
        "unit_key_id": ack.unit.unit_key_id,
    }
    _need(
        _same_json(get("unit"), unit),
        "the decided answer's unit is not the acknowledgement's",
    )
    explore = get("explore")
    ack_explore = (
        None
        if ack.explore is None
        else {
            "arm": ack.explore.arm,
            "propensity_bp": ack.explore.propensity_bp,
            "experiment_id": ack.explore.experiment_id,
        }
    )
    _need(
        explore is None or _same_json(explore, ack_explore),
        "the decided answer's explore is neither the acknowledgement's nor null",
    )
    answered = get("answered_at_ms")
    _need(
        _is_uint(answered) and ack.answered_at_ms <= answered < ack.decide_by_ms,
        "the decided answer was not made in [answered_at_ms, decide_by_ms) of the acknowledgement",
    )
    control_gen = get("control_gen")
    _need(
        _is_uint(control_gen) and control_gen >= ack.control_gen,
        "the decided answer's control_gen is older than the acknowledgement's",
    )


def _same_json(x: object, y: object) -> bool:
    """JSON equality with no ``True == 1`` aliasing: compared as canonical bytes."""
    if x is _MISSING:
        return False
    try:
        return jcs_canonicalize(x) == jcs_canonicalize(y)
    except (ValueError, TypeError, UnicodeEncodeError):
        return False
