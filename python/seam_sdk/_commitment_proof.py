"""Verify a sealed decision from seamd's REST proof JSON, v7 and v8 records and a person's decision included.

The SDK's port of ``seam-verify commitment <proof> --issuer <AID> [--decision <ID>]`` (seam-runtime
``crates/seam-verify/src/commitment.rs``), reading the commitment-shaped proof seamd serves (``CommitmentOut``:
bytes as JSON integer arrays, ``gate_v2`` = the exact Gate body v2/v3, ``env`` = the chain's env):

1. the published ``explanation_digest`` is the entries' own;
2. the TCT envelope and its seal-key certificate under the pinned issuer;
3. statement selection (v5 / v6 / v7 / v8) and the digest recomputed under that version only (v7: the Gate body
   v2/v3 and the chain env, ``seam-commitment-digest.v7.md`` §2a; v8: the same with an optional Gate body, plus the items and
   requester objects, whose shown bodies must match the signed hashes);
4. the decision binding: ``decision_id`` is bound only when the TCT's ``jti`` names it at one millisecond of
   its ``iat`` second (a bare proof carries no seal time; v7 §3);
5. the voter records, a ``person_decision`` entry re-checked under its own framing;
6. the seal-kind cross-check, when the answer block reads (without a bound decision, less the two rules that need its id);
7. person-decision.v1's reader rule (:func:`seam_sdk.check_person_route`), which reports ``route``.
"""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass
from typing import Any, NamedTuple, Optional

from . import crypto as _crypto
from ._gate_v3 import check_seal_kind, decode_gate_seal_body
from ._gate_v4 import GateBodyV4
from ._items import (
    DecidedAmount,
    check_content_fields,
    decode_items,
    read_content_objects,
)
from ._person_decision import PersonRouteRefused, _facts_of, check_person_route
from .crypto import (
    COMMITMENT_EXT_KEY,
    PERSON_DECISION_KIND,
    PERSON_SEAL_KINDS,
    CommitmentRefused,
    _commitment_explanation_digest,
    _commitment_voters_failure,
    _COMMITMENT_VERSIONS,
    _select_statement_version,
    _selection_block,
    _check_json,
    _strict_json,
    _tct_commitment_digest,
    _tct_envelope,
    tct_jti,
    verify_selection,
)
from .ids import DecisionIdV2, InvalidDecisionIdError, parse_decision_id

__all__ = [
    "CommitmentProofRefused",
    "CommitmentProofReport",
    "verify_commitment_proof",
]

_I64_MAX = 2**63 - 1
_U64_MAX = 2**64 - 1
_U32_MAX = 2**32 - 1
_DECIMAL = re.compile(r"0|[1-9][0-9]{0,19}")


class CommitmentProofRefused(CommitmentRefused):
    """A proof that does not verify. ``rule`` names the first check it fails: a TCT / digest rule
    (``tct_*``, ``seal_key_cert_unverified``, ``statement_*``, ``commitment_digest_mismatch``, a v7
    projection rule such as ``v7_gate_v2_missing``, a v8 content rule such as ``items_hash_mismatch`` or
    ``unknown_item``), ``record_v7_decision_binding``, a voter failure
    (``BadSignature``, ``Malformed``, ``Missing``, ``WrongIssuer``, ``MixedSession``, ``WrongDecision``,
    ``UnexpectedRecord``), a ``check_seal_kind`` rule, or a person-decision.v1 reader rule."""


@dataclass(frozen=True)
class CommitmentProofReport:
    """A verified proof. ``decision_id`` is the decision the record is bound to (``None`` when the
    caller gave none). ``route`` is ``"person_decided"`` for a valid seal kind 6,
    ``"person_decided_in_outage"`` for a valid seal kind 7 and ``None`` otherwise; with a route,
    ``participant`` / ``person_action`` are the person's (``None`` otherwise). ``seal_kind`` is the
    Gate seal kind of a v7 or v8 record (``None`` when ungated or unavailable).

    ``content_state`` says whether everything the decision was made on is in the proof: ``"complete"`` or
    ``"not_shown"``. ``requester_not_shown`` is ``True`` when a requester is signed but its body was left
    out. A v5, v6 or v7 record has neither field and is complete.

    ``decided_amount`` is the amount the caller stated, from the items shown. ``outage`` is what the server
    states of an outage of the model (seal kind 7): its own statement, which nothing here proves.
    ``contexts`` are the names of the documents sent with the decision (:func:`seam_sdk.stamp_state`), or
    ``None`` for a decision without a selection, whose contexts only the seal event covers.

    ``gate_answer`` is ``"not_read"`` when the record holds an answer of decision-api that this reader cannot
    read, such as one of version 1, 2 or 3. **The seal kind was then not checked against the answer.** It is
    ``"read"`` for an answer whose form is right, and ``None`` for a record without an answer. The answer's own
    signature is not checked here (:func:`seam_sdk.read_compact_gate_answer_v4`).

    ``stated_by`` has one member per explanation entry, in order: ``"caller"`` for an evaluation or a proposal
    without a voter record, which the caller stated, and ``None`` for every other entry."""

    verified: bool
    decision_id: Optional[str]
    route: Optional[str]
    digest_version: str
    seal_kind: Optional[str]
    voters_verified: int
    content_state: str
    requester_not_shown: bool
    participant: Optional[str] = None
    person_action: Optional[str] = None
    decided_amount: Optional[DecidedAmount] = None
    outage: Optional[GateBodyV4] = None
    contexts: Optional[tuple[str, ...]] = None
    gate_answer: Optional[str] = None
    stated_by: tuple[Optional[str], ...] = ()

    @property
    def answer(self) -> bool:
        """The yes or no: verified, and nothing missing. Any state other than ``"complete"`` is a no,
        one added later included. A requester that is not shown does not make it a no."""
        return self.verified and self.content_state == "complete"


def _bytes(v: Any, name: str) -> Optional[bytes]:
    """A byte member as seam-verify reads it: a JSON array of byte integers, or standard base64 (padded,
    canonical). Never hex: only the Gate body is hex, in :func:`_gate_bytes`."""
    if v is None:
        return None
    if isinstance(v, (bytes, bytearray, memoryview)):
        return bytes(v)
    if isinstance(v, list):
        if not all(
            isinstance(x, int) and not isinstance(x, bool) and 0 <= x <= 255 for x in v
        ):
            raise _malformed(f"{name} is not a byte array")
        return bytes(v)
    if isinstance(v, str):
        try:
            raw = base64.b64decode(v.encode("ascii"), validate=True)
        except ValueError:
            raise _malformed(f"{name} is not base64") from None
        if base64.b64encode(raw).decode("ascii") != v:
            raise _malformed(f"{name} is not canonical base64")
        return raw
    raise _malformed(f"{name} is not bytes")


def _gate_bytes(v: Any, name: str) -> Optional[bytes]:
    """A Gate body: bytes, a byte array, lowercase hex, or ``{"body": <byte member>}``."""
    if isinstance(v, str):
        if len(v) % 2 or any(c not in "0123456789abcdef" for c in v):
            raise _malformed(f"{name} is not lowercase hex")
        return bytes.fromhex(v)
    if isinstance(v, dict):
        return _bytes(v.get("body"), f"{name}.body") or b""
    return _bytes(v, name)


def _word(v: Any, prefix: str) -> Any:
    # The digest word, or the proto enum name (`EXPLANATION_KIND_VOTE`, `VOTER_VERIFICATION_POP`).
    if isinstance(v, str) and v.startswith(prefix):
        return v[len(prefix) :].lower()
    return v


def _malformed(why: str) -> CommitmentProofRefused:
    return CommitmentProofRefused("proof_malformed", why)


def _text(obj: dict, key: str, *, required: bool = False) -> str:
    """A string member; absent / ``null`` is ``""`` (as seam-verify reads it) unless ``required``."""
    v = obj.get(key)
    if v is None and not required:
        return ""
    if not isinstance(v, str):
        raise _malformed(f"{key} is not a string")
    return v


def _opt_text(obj: dict, key: str) -> Optional[str]:
    v = obj.get(key)
    if v is not None and not isinstance(v, str):
        raise _malformed(f"{key} is not a string")
    return v


def _u64(obj: dict, key: str) -> int:
    """An unsigned 64-bit member: a JSON integer, or its canonical decimal text (protobuf JSON writes a
    64-bit integer so); never a bool or a float. Absent is 0."""
    v = obj.get(key)
    if v is None:
        return 0
    if isinstance(v, str) and _DECIMAL.fullmatch(v):
        v = int(v)
    if isinstance(v, bool) or not isinstance(v, int) or not 0 <= v <= _U64_MAX:
        raise _malformed(f"{key} is not an unsigned 64-bit integer")
    return v


def _record(vv: Any) -> Optional[dict]:
    if vv is None:
        return None
    if not isinstance(vv, dict):
        raise _malformed("voter_verification is not an object")
    out = dict(vv)
    method = vv.get("method")
    if not isinstance(method, str):
        raise _malformed("voter_verification method is not a string")
    out["method"] = _word(method, "VOTER_VERIFICATION_")
    for k in ("principal", "tenant", "namespace", "session_id", "issuer", "audience"):
        out[k] = _text(vv, k)
    for k in ("issued_at_ms", "expires_at_ms", "opened_at_millis", "accepted_at_ms"):
        out[k] = _u64(vv, k)
    for k in ("content_digest", "signature", "signer_certificate"):
        out[k] = _bytes(vv.get(k), k) or b""
    return out


def _entry(e: Any) -> dict:
    if not isinstance(e, dict):
        raise _malformed("an explanation entry is not an object")
    kind = e.get("kind")
    if not isinstance(kind, str):
        raise _malformed("explanation kind is not a string")
    conf = e.get("confidence")
    if conf is not None and (
        isinstance(conf, bool) or not isinstance(conf, (int, float))
    ):
        raise _malformed("confidence is not a number")
    return {
        "kind": _word(kind, "EXPLANATION_KIND_"),
        "participant": _text(e, "participant"),
        "proposal_id": _text(e, "proposal_id"),
        "value": _text(e, "value"),
        "reason": _text(e, "reason"),
        "confidence": conf,
        "rationale_ref": _opt_text(e, "rationale_ref"),
        "voter_verification": _record(e.get("voter_verification")),
    }


def _u32(obj: dict, key: str) -> int:
    n = _u64(obj, key)
    if n > _U32_MAX:
        raise _malformed(f"{key} is not an unsigned 32-bit integer")
    return n


def _list(obj: dict, key: str, of: type) -> list:
    """An array member whose items are all ``of``; absent is empty."""
    v = obj.get(key)
    if v is None:
        return []
    if not isinstance(v, list) or not all(isinstance(x, of) for x in v):
        raise _malformed(f"{key} is not an array of its type")
    return v


def _selection(v: Any) -> Optional[dict]:
    """The selection block of a proof: the ``SelectionRecord`` object. The canonical body as hex is the
    evidence bundle's form, not a proof's. Unknown members are ignored, as seam-verify does."""
    if v is None:
        return None
    if not isinstance(v, dict):
        raise _malformed("selection is not an object")
    rules = _bytes(v.get("rules_digest"), "rules_digest") or b""
    if len(rules) != 32:
        raise _malformed("rules_digest is not 32 bytes")
    return {
        "rule": _text(v, "rule"),
        "rule_version": _u32(v, "rule_version"),
        "default_weight": _u32(v, "default_weight"),
        "weights": [
            {"participant": _text(w, "participant"), "weight": _u32(w, "weight")}
            for w in _list(v, "weights", dict)
        ],
        "tie": _text(v, "tie"),
        "abstention": _text(v, "abstention"),
        "min_ballots": _u32(v, "min_ballots"),
        "policy_version": _text(v, "policy_version"),
        "rules_digest": rules,
        "participants": _list(v, "participants", str),
        "on_behalf_of": _list(v, "on_behalf_of", str),
        "context": [
            {"ctx_ref": _text(x, "ctx_ref"), "content_hash": _text(x, "content_hash")}
            for x in _list(v, "context", dict)
        ],
        "winner_proposal_id": _text(v, "winner_proposal_id"),
        "statement_digest": _bytes(v.get("statement_digest"), "statement_digest"),
    }


def _commitment_of(c: dict) -> dict:
    """seamd's proof JSON as the dict the digest, voter and route checks read. Every member is type-checked
    (``proof_malformed``). The entries are mandatory: an absent or ``null`` ``explanation`` is the EMPTY
    explanation, as seam-verify reads it, so the published ``explanation_digest`` must then be the empty
    one. That digest is mandatory (``explanation_digest_missing``) and never trusted alone (stripping the entries would hide a ``person_decision`` entry)."""
    if not isinstance(c, dict):
        raise _malformed("the commitment is not an object")
    entries = c.get("explanation")
    if entries is None:
        entries = []
    if not isinstance(entries, list):
        raise _malformed("explanation is not an array")
    env = c.get("env")
    if env is not None and not isinstance(env, str):
        raise _malformed("env is not a string")
    published = _bytes(c.get("explanation_digest"), "explanation_digest")
    if not published:
        raise CommitmentProofRefused("explanation_digest_missing")
    return {
        "id": _text(c, "id", required=True),
        "action": _text(c, "action", required=True),
        "authority": _text(c, "authority", required=True),
        "auth_method": _text(c, "auth_method", required=True),
        "trust_basis": _text(c, "trust_basis", required=True),
        "supersedes": _opt_text(c, "supersedes"),
        "committer": _text(c, "committer"),
        "explanation_digest": published,
        "explanation": [_entry(e) for e in entries],
        "governing_doc_sha256": _bytes(
            c.get("governing_doc_sha256"), "governing_doc_sha256"
        ),
        "selection": _selection(c.get("selection")),
        "gate_body": _gate_bytes(c.get("gate"), "gate"),
        "gate_v2": _gate_bytes(c.get("gate_v2"), "gate_v2"),
        "env": env,
        **read_content_objects(c, "rest"),
    }


def _seal_time_of(decision_id: str, iat: int, jti: Any) -> Optional[int]:
    """The bare-proof binding (v7 §3): the one ``seal_ms`` in the ``iat`` second for which the ``jti`` is
    ``tct_jti(decision_id, seal_ms)``, or ``None``: the token names another decision."""
    base = iat * 1000
    for k in range(1000):
        ms = base + k
        if 0 <= ms <= _I64_MAX and tct_jti(decision_id, ms) == jti:
            return ms
    return None


def _check_env_is_the_placements(env: str, decision_id: str) -> None:
    """The env is the chain's, never the proof's word for it: the decision id of a v7 or v8 record is a
    v2 id, and its placement names the env."""
    try:
        parsed = parse_decision_id(decision_id)
    except InvalidDecisionIdError:
        parsed = None
    if not isinstance(parsed, DecisionIdV2) or parsed.env != env:
        raise CommitmentProofRefused("env_not_the_placements")


def _check_content(
    version: str,
    c: dict,
    issuer_aid: str,
    bound: Optional[str],
    *,
    decision: Optional[tuple[str, str]] = None,
    namespace: Optional[str] = None,
) -> tuple[Any, Optional[str]]:
    """What is checked on a commitment once its signed digest matches: the voter records, the seal kind
    against its Gate block, the person-decision reader rule and the selection, and that its env is the one
    its decision id places it in. Returns the decoded Gate body (``None`` under v5/v6 and for a v8 record
    without one) and the route. ``bound`` is a decision id the signed token names; ``decision`` is the
    ``(tenant, session_id)`` a caller asked for, which must be ``bound``'s own."""
    try:
        parsed = None if bound is None else parse_decision_id(bound)
    except InvalidDecisionIdError:
        parsed = None
    session = (
        (parsed.tenant, parsed.session_id) if isinstance(parsed, DecisionIdV2) else None
    )
    if decision is not None:
        if session is not None and session != tuple(decision):
            raise CommitmentProofRefused("WrongDecision")
        session = tuple(decision)
    if bound is not None and _COMMITMENT_VERSIONS[version].gate_sealed:
        _check_env_is_the_placements(c["env"], bound)

    entries = c["explanation"]
    # A person_decision record's session is the reader rule's to check (content_mismatch), below.
    failure = _commitment_voters_failure(
        entries, issuer_aid, session, True, bind_person_to_decision=False
    )
    if failure is not None:
        raise CommitmentProofRefused(failure)

    gate = None
    if _COMMITMENT_VERSIONS[version].gate_sealed and c.get("gate_v2") is not None:
        gate = decode_gate_seal_body(c["gate_v2"])
        kind = gate.seal_kind
        # Kinds 6 and 7 are checked inside the reader rule; the others here, when the block reads.
        if kind is not None and kind not in PERSON_SEAL_KINDS:
            facts = _facts_of(gate)
            if facts is not None:
                try:
                    check_seal_kind(kind, bound, gate.unit_ref, c["action"], facts)
                except CommitmentRefused as e:
                    raise CommitmentProofRefused(e.rule) from None
    try:
        route = check_person_route(gate, c, bound, namespace=namespace)
    except PersonRouteRefused as e:
        raise CommitmentProofRefused(e.rule) from None
    # v8 also refuses a person's answer under an exploration authority that carries no `explore` part.
    if route is not None and _COMMITMENT_VERSIONS[version].content_fields:
        facts = _facts_of(gate)
        if facts is not None and facts.by_exploration:
            raise CommitmentProofRefused("seal_person_decided_with_explore")

    blk = _selection_block(c) if c.get("selection") is not None else None
    if blk is not None:
        res = verify_selection(blk, entries, c["action"])
        if not res.ok:
            raise CommitmentProofRefused(res.result)
    elif (
        c.get("selection_digest") is not None
        and _COMMITMENT_VERSIONS[version].gate_sealed
    ):
        # The runtime computes field 9 from the block, so a digest given alone hides the block.
        raise CommitmentProofRefused("selection_without_its_block")
    return gate, route


def _verify_v7_statement(
    version: str,
    digest: str,
    commitment: dict,
    issuer_aid: str,
    decision: Optional[tuple[str, str]],
    decision_id: Optional[str],
    iat: int,
    jti: Any,
) -> bool:
    """:func:`verify_tct`'s v7 and v8 half, by this reader's own checks. Refuses by raising or
    ``False``: a v8 record with something missing verifies, but is not a yes."""
    # Entries left out are the empty explanation, so a person_decision entry cannot be stripped.
    c = {**commitment, "explanation": commitment.get("explanation") or []}
    if digest != _tct_commitment_digest(version, c, person_reader=True):
        return False
    state, _ = check_content_fields(c)
    if decision_id is not None and _seal_time_of(decision_id, iat, jti) is None:
        return False
    _check_content(version, c, issuer_aid, decision_id, decision=decision)
    return state == "complete"


_crypto._verify_v7_statement = _verify_v7_statement


def verify_commitment_proof(
    issuer_aid: str,
    proof: dict | str | bytes,
    *,
    decision_id: Optional[str] = None,
    namespace: Optional[str] = None,
    now_s: Optional[int] = None,
) -> CommitmentProofReport:
    """Verify seamd's REST commitment proof (``{"commitment": {...}, "issuer_aid": ...}`` or the bare
    commitment object) against the PINNED ``issuer_aid``, offline. Returns a
    :class:`CommitmentProofReport`; raises :class:`CommitmentProofRefused` naming the first rule broken.

    Pass the response's own JSON text (``str`` or ``bytes``) where you have it: it is then parsed strictly,
    and a doubled member name is refused, which a parser that keeps the last one hides.

    ``decision_id`` is the decision the caller expects this record to be (e.g. the id it committed
    under). It is bound only when the verified TCT's ``jti`` names it at one millisecond of its ``iat``
    second, else ``record_v7_decision_binding``; it then scopes the voter records to its session and
    rebuilds a person's decision. Without it a ``person_decided`` seal is refused
    (``seal_person_decided_unchecked``): a reader never reads kind 6 without rebuilding the person's
    ``content``. ``namespace`` (SDK addition) additionally binds a person decision's record namespace.
    With it, the ``env`` of a v7 or v8 record must be the one the id's placement names (``env_not_the_placements``).

    A returned report means the proof verifies, not that it is whole: read ``report.answer`` for the yes or
    no. A v8 record (``seam-commitment-digest:v8``) carries ``items`` and ``requester`` in the REST form, a
    hash each and a body that may be left out; a body that is there must match its hash. Under an older
    digest nothing signs the two, so they are refused (``public_field_needs_v8``).

    ``now_s`` is the clock for the TCT's ``iat`` and ``exp`` (default: now), each with the runtime's 30 s.

    Every malformed input (a member of the wrong JSON type, an out-of-range integer, an unreadable Gate
    body) is refused, as ``proof_malformed`` when no more specific rule names it: never a raw exception."""
    try:
        return _verify_commitment_proof(
            issuer_aid, proof, decision_id=decision_id, namespace=namespace, now_s=now_s
        )
    except CommitmentProofRefused:
        raise
    except CommitmentRefused as e:
        raise CommitmentProofRefused(e.rule) from None
    except Exception as e:  # a malformed proof refuses; it never escapes as a raw error
        raise CommitmentProofRefused("proof_malformed", type(e).__name__) from None


def _verify_commitment_proof(
    issuer_aid: str,
    proof: Any,
    *,
    decision_id: Optional[str],
    namespace: Optional[str],
    now_s: Optional[int],
) -> CommitmentProofReport:
    if isinstance(proof, (str, bytes)):
        try:
            proof = _strict_json(proof)
        except ValueError as e:
            raise _malformed(str(e)) from None
    elif isinstance(proof, dict):
        try:
            _check_json(proof, 0)  # what the text form is held to: depth and strings
        except ValueError as e:
            raise _malformed(str(e)) from None
    if not isinstance(proof, dict):
        raise _malformed("the proof is not an object")
    if "record_export" in proof:
        raise CommitmentProofRefused(
            "record_export",
            "a single-record export, which this reader does not read",
        )
    if now_s is not None and (isinstance(now_s, bool) or not isinstance(now_s, int)):
        raise _malformed("now_s is not an integer")
    root = (
        proof.get("commitment") if isinstance(proof.get("commitment"), dict) else None
    )
    if root is not None:
        named = proof.get("issuer_aid")
        if named is not None and named != issuer_aid:
            raise CommitmentProofRefused(
                "issuer_mismatch", "the proof names another issuer than the one pinned"
            )
    else:
        root = proof
    c, tct = _read_proof(root)
    try:
        payload = _tct_envelope(issuer_aid, tct, now_s)
    except CommitmentRefused as e:
        raise CommitmentProofRefused(e.rule) from None
    except Exception:
        raise CommitmentProofRefused("tct_unverified") from None
    signed = _check_statement(payload["ext"][COMMITMENT_EXT_KEY], c)

    bound: Optional[str] = None
    if decision_id is not None:
        if (
            not isinstance(decision_id, str)
            or _seal_time_of(decision_id, payload["iat"], payload.get("jti")) is None
        ):
            raise CommitmentProofRefused(
                "record_v7_decision_binding",
                "the record's signed token does not name this decision",
            )
        bound = decision_id
    return _report(signed, c, issuer_aid, bound, namespace)


def _read_proof(root: dict) -> tuple[dict, str]:
    """The proof's commitment and its token text, before any signature is checked."""
    c = _commitment_of(root)
    try:
        tct = (_bytes(root.get("signed_artifact"), "signed_artifact") or b"").decode()
    except UnicodeDecodeError:
        raise CommitmentProofRefused("tct_not_compact_jws") from None
    if not tct:
        raise CommitmentProofRefused("signed_artifact_missing")
    try:
        _commitment_explanation_digest(c)
    except ValueError:
        raise CommitmentProofRefused("explanation_digest_mismatch") from None
    return c, tct


class _Signed(NamedTuple):
    """A commitment whose digest is the one its token signs."""

    version: str
    digest: str
    content_state: str
    requester_not_shown: bool


def _check_statement(stmt: Any, c: dict) -> _Signed:
    """The version the statement names, and ``c`` read and digested under that version only."""
    try:
        version = _select_statement_version(stmt)
        expected = _tct_commitment_digest(version, c, person_reader=True)
        # Before the digest is compared, so a wrong body is named for what it is.
        state, requester_not_shown = check_content_fields(c)
    except CommitmentRefused as e:
        raise CommitmentProofRefused(e.rule) from None
    except (ValueError, KeyError, TypeError):
        raise CommitmentProofRefused("commitment_unreadable") from None
    if stmt["commitment_digest"] != expected:
        raise CommitmentProofRefused("commitment_digest_mismatch")
    return _Signed(version, expected, state, requester_not_shown)


def _report(
    signed: _Signed,
    c: dict,
    issuer_aid: str,
    bound: Optional[str],
    namespace: Optional[str],
) -> CommitmentProofReport:
    version = signed.version
    gate, route = _check_content(version, c, issuer_aid, bound, namespace=namespace)

    shown, selection = (c.get("items") or {}).get("raw"), c.get("selection")
    entries = c["explanation"]
    voters = sum(1 for e in entries if e.get("voter_verification") is not None)
    person = None
    if route is not None:
        person = next(e for e in entries if e["kind"] == PERSON_DECISION_KIND)
    gate_answer = None
    if gate is not None and gate.answered:
        gate_answer = "not_read" if _facts_of(gate) is None else "read"
    return CommitmentProofReport(
        verified=True,
        decision_id=bound,
        route=route,
        digest_version=version,
        seal_kind=None if gate is None else gate.seal_kind,
        voters_verified=voters,
        content_state=signed.content_state,
        requester_not_shown=signed.requester_not_shown,
        participant=None if person is None else person["participant"],
        person_action=None if person is None else person["value"],
        decided_amount=None if shown is None else decode_items(shown).decided_amount,
        outage=gate.body if route == "person_decided_in_outage" else None,
        contexts=None
        if selection is None
        else tuple(x["ctx_ref"] for x in selection["context"]),
        gate_answer=gate_answer,
        stated_by=tuple(
            "caller"
            if e["kind"] in ("evaluation", "proposal")
            and e.get("voter_verification") is None
            else None
            for e in entries
        ),
    )
