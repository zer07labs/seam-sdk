"""Verify a sealed decision from seamd's REST proof JSON, v7 records and a person's decision included.

The SDK's port of ``seam-verify commitment <proof> --issuer <AID> [--decision <ID>]`` (seam-runtime
``crates/seam-verify/src/commitment.rs``), reading the commitment-shaped proof seamd serves (``CommitmentOut``:
bytes as JSON integer arrays, ``gate_v2`` = the exact Gate body v2/v3, ``env`` = the chain's env):

1. the published ``explanation_digest`` is the entries' own;
2. the TCT envelope and its seal-key certificate under the pinned issuer;
3. statement selection (v5 / v6 / v7) and the digest recomputed under that version only (v7: the Gate body
   v2/v3 and the chain env, ``seam-commitment-digest.v7.md`` §2a);
4. the decision binding: ``decision_id`` is bound only when the TCT's ``jti`` names it at one millisecond of
   its ``iat`` second (a bare proof carries no seal time; v7 §3);
5. the voter records, a ``person_decision`` entry re-checked under its own framing;
6. the seal-kind cross-check, when the decision is bound and the answer block reads;
7. person-decision.v1's reader rule (:func:`seam_sdk.check_person_route`), which reports ``route``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

from . import crypto as _crypto
from ._gate_v3 import check_seal_kind, decode_gate_seal_body
from ._person_decision import PersonRouteRefused, _facts_of, check_person_route
from .crypto import (
    COMMITMENT_EXT_KEY,
    PERSON_DECISION_KIND,
    CommitmentRefused,
    _commitment_explanation_digest,
    _commitment_voters_failure,
    _select_statement_version,
    _selection_block,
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


class CommitmentProofRefused(CommitmentRefused):
    """A proof that does not verify. ``rule`` names the first check it fails: a TCT / digest rule
    (``tct_*``, ``seal_key_cert_unverified``, ``statement_*``, ``commitment_digest_mismatch``, a v7
    projection rule such as ``v7_gate_v2_missing``), ``record_v7_decision_binding``, a voter failure
    (``BadSignature``, ``Malformed``, ``Missing``, ``WrongIssuer``, ``MixedSession``, ``WrongDecision``,
    ``UnexpectedRecord``), a ``check_seal_kind`` rule, or a person-decision.v1 reader rule."""


@dataclass(frozen=True)
class CommitmentProofReport:
    """A verified proof. ``decision_id`` is the decision the record is bound to (``None`` when the
    caller gave none). ``route`` is ``"person_decided"`` for a valid seal kind 6 and ``None`` otherwise;
    then ``participant`` / ``person_action`` are the person's (``None`` otherwise). ``seal_kind`` is the
    Gate seal kind of a v7 record (``None`` when ungated or unavailable)."""

    verified: bool
    decision_id: Optional[str]
    route: Optional[str]
    digest_version: str
    seal_kind: Optional[str]
    voters_verified: int
    participant: Optional[str] = None
    person_action: Optional[str] = None


def _bytes(v: Any, name: str, *, hex_ok: bool = True) -> Optional[bytes]:
    if v is None:
        return None
    if isinstance(v, (bytes, bytearray, memoryview)):
        return bytes(v)
    if isinstance(v, list):
        if not all(
            isinstance(x, int) and not isinstance(x, bool) and 0 <= x <= 255 for x in v
        ):
            raise CommitmentProofRefused(
                "proof_malformed", f"{name} is not a byte array"
            )
        return bytes(v)
    if isinstance(v, str) and hex_ok:
        try:
            return bytes.fromhex(v)
        except ValueError:
            raise CommitmentProofRefused(
                "proof_malformed", f"{name} is not hex"
            ) from None
    raise CommitmentProofRefused("proof_malformed", f"{name} is not bytes")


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
    """An unsigned 64-bit member: a JSON integer (never a bool, float or string); absent is 0."""
    v = obj.get(key)
    if v is None:
        return 0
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


def _commitment_of(c: dict) -> dict:
    """seamd's proof JSON as the dict the digest, voter and route checks read. Every member is type-checked
    (``proof_malformed``). The entries are mandatory: an absent or ``null`` ``explanation`` is the EMPTY
    explanation, as seam-verify reads it, so the published ``explanation_digest`` must then be the empty
    one; it is never trusted alone (stripping the entries would hide a ``person_decision`` entry)."""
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
    selection = c.get("selection")
    if selection is not None and not isinstance(selection, (str, list, dict)):
        raise _malformed("selection is not a selection body")
    return {
        "id": _text(c, "id", required=True),
        "action": _text(c, "action", required=True),
        "authority": _text(c, "authority", required=True),
        "auth_method": _text(c, "auth_method", required=True),
        "trust_basis": _text(c, "trust_basis", required=True),
        "supersedes": _opt_text(c, "supersedes"),
        "committer": _text(c, "committer"),
        "explanation_digest": _bytes(c.get("explanation_digest"), "explanation_digest")
        or None,
        "explanation": [_entry(e) for e in entries],
        "governing_doc_sha256": _bytes(
            c.get("governing_doc_sha256"), "governing_doc_sha256"
        ),
        "selection": selection,
        "gate_body": _bytes(c.get("gate"), "gate"),
        "gate_v2": _bytes(c.get("gate_v2"), "gate_v2"),
        "env": env,
    }


def _names_decision(decision_id: str, iat: int, jti: Any) -> bool:
    """The bare-proof binding (v7 §3): the ``jti`` is ``tct_jti(decision_id, seal_ms)`` for one
    ``seal_ms`` in the ``iat`` second."""
    base = iat * 1000
    for k in range(1000):
        ms = base + k
        if 0 <= ms <= _I64_MAX and tct_jti(decision_id, ms) == jti:
            return True
    return False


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
    against its Gate block, the person-decision reader rule and the selection. Returns the decoded v7 Gate
    body (``None`` under v5/v6) and the route. ``bound`` is a decision id the signed token names;
    ``decision`` is the ``(tenant, session_id)`` a caller asked for, which must be ``bound``'s own."""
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

    entries = c["explanation"]
    # A person_decision record's session is the reader rule's to check (content_mismatch), below.
    failure = _commitment_voters_failure(
        entries, issuer_aid, session, True, bind_person_to_decision=False
    )
    if failure is not None:
        raise CommitmentProofRefused(failure)

    gate = None
    if version == "v7":
        gate = decode_gate_seal_body(c["gate_v2"])
        kind = gate.seal_kind
        # Kind 6 is cross-checked inside the reader rule; the others here, when the block reads.
        if bound is not None and kind not in (None, "person_decided"):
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

    blk = _selection_block(c) if c.get("selection") is not None else None
    if blk is not None:
        res = verify_selection(blk, entries, c["action"])
        if not res.ok:
            raise CommitmentProofRefused(res.result)
    return gate, route


def _verify_v7_statement(
    digest: str,
    commitment: dict,
    issuer_aid: str,
    decision: Optional[tuple[str, str]],
    decision_id: Optional[str],
    iat: int,
    jti: Any,
) -> bool:
    """:func:`verify_tct`'s v7 half, by this reader's own checks. Refuses by raising or ``False``."""
    # Entries left out are the empty explanation, so a person_decision entry cannot be stripped.
    c = {**commitment, "explanation": commitment.get("explanation") or []}
    if digest != _tct_commitment_digest("v7", c, person_reader=True):
        return False
    if decision_id is not None and not _names_decision(decision_id, iat, jti):
        return False
    _check_content("v7", c, issuer_aid, decision_id, decision=decision)
    return True


_crypto._verify_v7_statement = _verify_v7_statement


def verify_commitment_proof(
    issuer_aid: str,
    proof: dict,
    *,
    decision_id: Optional[str] = None,
    namespace: Optional[str] = None,
    now_s: Optional[int] = None,
) -> CommitmentProofReport:
    """Verify seamd's REST commitment proof (``{"commitment": {...}, "issuer_aid": ...}`` or the bare
    commitment object) against the PINNED ``issuer_aid``, offline. Returns a
    :class:`CommitmentProofReport`; raises :class:`CommitmentProofRefused` naming the first rule broken.

    ``decision_id`` is the decision the caller expects this record to be (e.g. the id it committed
    under). It is bound only when the verified TCT's ``jti`` names it at one millisecond of its ``iat``
    second, else ``record_v7_decision_binding``; it then scopes the voter records to its session and
    rebuilds a person's decision. Without it a ``person_decided`` seal is refused
    (``seal_person_decided_unchecked``): a reader never reads kind 6 without rebuilding the person's
    ``content``. ``namespace`` (SDK addition) additionally binds a person decision's record namespace.
    ``now_s`` is the clock for the TCT's ``exp`` (default: now).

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
    if not isinstance(proof, dict):
        raise _malformed("the proof is not an object")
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
    c = _commitment_of(root)
    sa = root.get("signed_artifact")
    tct = (
        sa
        if isinstance(sa, str)
        else (_bytes(sa, "signed_artifact", hex_ok=False) or b"")
    )
    if isinstance(tct, bytes):
        try:
            tct = tct.decode("utf-8")
        except UnicodeDecodeError:
            raise CommitmentProofRefused("tct_not_compact_jws") from None
    if not tct:
        raise CommitmentProofRefused("signed_artifact_missing")
    try:
        _commitment_explanation_digest(c)
    except ValueError:
        raise CommitmentProofRefused("explanation_digest_mismatch") from None
    try:
        payload = _tct_envelope(issuer_aid, tct, now_s)
    except CommitmentRefused as e:
        raise CommitmentProofRefused(e.rule) from None
    except Exception:
        raise CommitmentProofRefused("tct_unverified") from None
    stmt = payload["ext"][COMMITMENT_EXT_KEY]
    try:
        version = _select_statement_version(stmt)
        expected = _tct_commitment_digest(version, c, person_reader=True)
    except CommitmentRefused as e:
        raise CommitmentProofRefused(e.rule) from None
    except (ValueError, KeyError, TypeError):
        raise CommitmentProofRefused("commitment_unreadable") from None
    if stmt["commitment_digest"] != expected:
        raise CommitmentProofRefused("commitment_digest_mismatch")

    bound: Optional[str] = None
    if decision_id is not None:
        if not isinstance(decision_id, str) or not _names_decision(
            decision_id, payload["iat"], payload.get("jti")
        ):
            raise CommitmentProofRefused(
                "record_v7_decision_binding",
                "the record's signed token does not name this decision",
            )
        bound = decision_id
    gate, route = _check_content(version, c, issuer_aid, bound, namespace=namespace)

    entries = c["explanation"]
    voters = sum(1 for e in entries if e.get("voter_verification") is not None)
    person = None
    if route == "person_decided":
        person = next(e for e in entries if e["kind"] == PERSON_DECISION_KIND)
    return CommitmentProofReport(
        verified=True,
        decision_id=bound,
        route=route,
        digest_version=version,
        seal_kind=None if gate is None else gate.seal_kind,
        voters_verified=voters,
        participant=None if person is None else person["participant"],
        person_action=None if person is None else person["value"],
    )
