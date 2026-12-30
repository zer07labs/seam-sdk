"""``seam-person-decision-v1``: a person's signed decision on a routed case, and the reader rule for a
record sealed ``person_decided`` (Gate seal kind 6; person-decision-runtime T2/T3).

Spec (seam-runtime, frozen): ``docs/specs/person-decision.v1.md``. Vectors:
``conformance/person_decision_v1_vector.json`` (the byte constructions, both signature algorithms and the
offline window) and ``conformance/v7/person_decision_records.json`` (runtime-minted records).

An independent reading, sharing no code with the runtime::

    F(x)    = u32_LE(len(x)) ‖ x
    content = SHA-256( F("seam-person-decision-v1") ‖ F(tenant) ‖ F(namespace) ‖ F(decision_id)
                     ‖ case_digest[32] ‖ F(action) )
    signed  = F("seam-person-decision-v1") ‖ F(issuer) ‖ F(audience) ‖ F(voter_aid) ‖ F(participant)
            ‖ content[32] ‖ be64(issued_at_ms) ‖ be64(expires_at_ms) ‖ F(reason)

The signature is exactly 64 bytes, by the algorithm the voter AID pins: Ed25519 (strict) for
``aid:pubkey:[ed25519:]<b64url 32 B>``, or P-256 ES256 (one SHA-256 of ``signed``, raw ``R ‖ S``, low-S only)
for ``aid:pubkey:p256:<b64url 33-byte compressed point>``.
"""

from __future__ import annotations

import time
from typing import Any, NamedTuple, Optional, Union

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ._gate_answer_v4 import GateAnswerFacts, compact_answer_facts, sealable_answer
from ._gate_v3 import GateSealBody, check_seal_kind, decode_gate_seal_body
from ._gate_v4 import GateBodyV4
from .crypto import (
    _P256_N,
    _P256_PREFIX,
    PERSON_DECISION_DEFAULT_LIFETIME_MS,
    PERSON_DECISION_DOMAIN,
    PERSON_DECISION_MAX_LIFETIME_MS_DEFAULT,
    PERSON_SEAL_KINDS,
    CommitmentRefused,
    VoterPop,
    _b64url_nopad,
    _pd_u64,
    _vv_bytes,
    person_decision_content,
    person_decision_offline_window_holds,
    person_decision_signature_ok,
    person_decision_signed,
)
from .ids import DecisionIdV2, InvalidDecisionIdError, parse_decision_id

__all__ = [
    "PERSON_DECISION_DOMAIN",
    "PERSON_DECISION_MAX_LIFETIME_MS_DEFAULT",
    "PERSON_DECISION_DEFAULT_LIFETIME_MS",
    "PersonDecisionProof",
    "PersonRouteRefused",
    "person_decision_content",
    "person_decision_signed",
    "person_decision_signature_ok",
    "person_decision_offline_window_holds",
    "sign_person_decision",
    "check_person_route",
]

# ── the sign helper ──────────────────────────────────────────────────────────────────────────────────


class PersonDecisionProof(NamedTuple):
    """A signed person decision, ready for ``submit_commit(person_decisions=[...])``.

    ``to_pb()`` is the generated ``PersonDecision{participant, proof: VoterProof{pop: VoterPop{...}},
    reason}``; ``to_rest()`` its HTTP JSON form (``signature`` unpadded base64url). ``content_digest`` is
    the ``content`` signed (the runtime rebuilds it from its own state and refuses a mismatch)."""

    participant: str
    reason: str
    voter_aid: str
    issued_at_ms: int
    expires_at_ms: int
    signature: bytes
    content_digest: bytes

    @property
    def pop(self) -> VoterPop:
        """The ``VoterProof.pop`` part, as a :class:`~seam_sdk.VoterPop`."""
        return VoterPop(
            self.voter_aid, self.issued_at_ms, self.expires_at_ms, self.signature
        )

    def to_pb(self, pb_module: Any = None):
        """The generated ``seam.api.v1.PersonDecision`` (``pb_module`` defaults to the bundled stubs)."""
        if pb_module is None:
            from ._gen.seam.api.v1 import seam_pb2 as pb_module
        return pb_module.PersonDecision(
            participant=self.participant,
            proof=self.pop.to_pb(pb_module),
            reason=self.reason,
        )

    def to_rest(self) -> dict:
        """The HTTP ``person_decisions`` entry: ``{participant, proof: {pop: {...}}, reason}``."""
        return {
            "participant": self.participant,
            "proof": self.pop.to_rest(),
            "reason": self.reason,
        }


def _p256_aid(pk: ec.EllipticCurvePublicKey) -> str:
    return _P256_PREFIX + _b64url_nopad(
        pk.public_bytes(Encoding.X962, PublicFormat.CompressedPoint)
    )


def sign_person_decision(
    key: Union[bytes, Ed25519PrivateKey, ec.EllipticCurvePrivateKey],
    *,
    tenant: str,
    namespace: str,
    decision_id: str,
    case_digest: Union[str, bytes],
    action: str,
    issuer: str,
    participant: str,
    reason: str = "",
    issued_at_ms: Optional[int] = None,
    expires_at_ms: Optional[int] = None,
    audience: str = "seam-runtime",
) -> PersonDecisionProof:
    """Sign a ``seam-person-decision-v1`` decision with the person's OWN enrolled ``voter`` key.

    ``key`` is the 32-byte Ed25519 seed (or an ``Ed25519PrivateKey``), or a P-256
    ``EllipticCurvePrivateKey`` (ES256, low-S); the voter AID is derived from it. ``tenant`` /
    ``namespace`` are the session's; ``decision_id`` the canonical v2 decision id the Commit seals under
    (``dec:{tenant}:{flow}:{l|s<v>}:{uuidv7}``); ``case_digest`` the routed answer's ``inputs_hash``;
    ``action`` the action committed; ``issuer`` the runtime's issuer AID (``GET /v1/trust/issuer-aid``);
    ``participant`` the deciding participant whose active ``voter`` enrolment is this key.

    ``issued_at_ms`` defaults to now and ``expires_at_ms`` to five minutes later. A window the runtime's
    default admission would refuse is refused here (``ValueError``): ``issued > expires``, or a lifetime
    over 15 minutes (:data:`PERSON_DECISION_MAX_LIFETIME_MS_DEFAULT`)."""
    parsed = parse_decision_id(decision_id)
    if not isinstance(parsed, DecisionIdV2) or str(parsed) != decision_id:
        raise InvalidDecisionIdError(
            "a person decision names a canonical v2 decision id (dec:{tenant}:{flow}:{l|s<v>}:{uuidv7})"
        )
    issued = int(time.time() * 1000) if issued_at_ms is None else issued_at_ms
    expires = (
        issued + PERSON_DECISION_DEFAULT_LIFETIME_MS
        if expires_at_ms is None
        else expires_at_ms
    )
    _pd_u64("issued_at_ms", issued)
    _pd_u64("expires_at_ms", expires)
    if (
        not issued <= expires
        or expires - issued > PERSON_DECISION_MAX_LIFETIME_MS_DEFAULT
    ):
        raise ValueError(
            "person decision window must satisfy issued_at_ms <= expires_at_ms <= issued_at_ms + 15 min"
        )
    if isinstance(key, (bytes, bytearray)):
        key = Ed25519PrivateKey.from_private_bytes(bytes(key))
    if isinstance(key, Ed25519PrivateKey):
        voter_aid = "aid:pubkey:ed25519:" + _b64url_nopad(
            key.public_key().public_bytes_raw()
        )
    elif isinstance(key, ec.EllipticCurvePrivateKey):
        if not isinstance(key.curve, ec.SECP256R1):
            raise ValueError("a person decision's EC key must be P-256")
        voter_aid = _p256_aid(key.public_key())
    else:
        raise TypeError(
            "key must be an Ed25519 seed (32 bytes), an Ed25519PrivateKey or a P-256 EllipticCurvePrivateKey"
        )
    content = person_decision_content(
        tenant, namespace, decision_id, case_digest, action
    )
    signed = person_decision_signed(
        issuer, audience, voter_aid, participant, content, issued, expires, reason
    )
    if isinstance(key, Ed25519PrivateKey):
        sig = key.sign(signed)
    else:
        r, s = decode_dss_signature(key.sign(signed, ec.ECDSA(hashes.SHA256())))
        if s > _P256_N // 2:
            s = _P256_N - s  # low-S: the runtime refuses the high-S twin
        sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return PersonDecisionProof(
        participant=participant,
        reason=reason,
        voter_aid=voter_aid,
        issued_at_ms=issued,
        expires_at_ms=expires,
        signature=sig,
        content_digest=content,
    )


# ── the reader rule ──────────────────────────────────────────────────────────────────────────────────


class PersonRouteRefused(CommitmentRefused):
    """A record that breaks person-decision.v1's reader rule. ``rule`` is the spec's rule name:
    ``seal_person_decided_unchecked``, a ``check_seal_kind`` rule, ``route_without_person``,
    ``person_decisions_too_many``, ``person_decision_without_route``, ``person_decision_malformed`` or
    ``person_decision_content_mismatch``."""


def _facts_of(gate: GateSealBody) -> Optional[GateAnswerFacts]:
    try:
        return compact_answer_facts(sealable_answer(gate.body))
    except Exception:
        return None


def _gate_of(gate_body) -> Optional[GateSealBody]:
    if gate_body is None or isinstance(gate_body, GateSealBody):
        return gate_body
    return decode_gate_seal_body(bytes(gate_body))


def check_person_route(
    gate_body: Union[bytes, GateSealBody, None],
    commitment: dict,
    decision_id: Optional[str],
    *,
    namespace: Optional[str] = None,
) -> Optional[str]:
    """person-decision.v1's reader rule over a record (seam-runtime ``person_reader::check_person_route``,
    same rules, same order). Returns ``"person_decided"`` for a valid kind 6, ``None`` for any other
    record; raises :class:`PersonRouteRefused` naming the first rule broken.

    A record sealed in an outage of the model (seal kind 7, a Gate body v4) has the same rule, over the body's
    own ``case_digest``, and returns ``"person_decided_in_outage"``. The person's choice is proven; that the
    model was out is the server's statement.

    ``gate_body`` is the record's Gate seal body (v2/v3 bytes or a decoded :class:`~seam_sdk.GateSealBody`;
    ``None`` for an ungated record). ``commitment`` is the sealed commitment (``action`` and the
    ``explanation`` entries, kind words). ``decision_id`` is the decision id the record is BOUND to (a
    verified TCT's ``jti`` names it), never ``Commitment.id``; ``None`` when there is none, and then every
    kind 6 is ``seal_person_decided_unchecked``.

    SDK addition: with ``namespace`` (the caller's expected namespace), the entry's record must name it,
    else ``person_decision_content_mismatch``: a record header carries no namespace, so only the caller can
    bind it.

    This is the rule only: the entry's signature and offline window are the voter check's
    (:func:`seam_sdk.verify_commitment_voters` with ``person_reader=True``); run both, as
    :func:`seam_sdk.verify_commitment_proof` does."""
    gate = _gate_of(gate_body)
    action = commitment["action"]
    entries = [
        e
        for e in (commitment.get("explanation") or [])
        if e["kind"] == "person_decision"
    ]
    kind = None if gate is None else gate.seal_kind
    if kind not in PERSON_SEAL_KINDS:
        if entries:
            raise PersonRouteRefused("person_decision_without_route")
        # An answered `answer` seal over a route. A block this reader cannot read is left to the
        # readers that already bind it (the TCT binds its bytes).
        if kind == "answer":
            f = _facts_of(gate)
            if f is not None and f.instruction == "escalate":
                raise PersonRouteRefused("seal_answer_on_escalate")
        return None
    try:
        bound = None if decision_id is None else parse_decision_id(decision_id)
    except InvalidDecisionIdError:
        bound = None
    if not isinstance(bound, DecisionIdV2):
        raise PersonRouteRefused("seal_person_decided_unchecked")
    if isinstance(gate.body, GateBodyV4):
        case_digest = gate.body.case_digest
        if action == "":
            raise PersonRouteRefused("seal_empty_action")
    else:
        facts = _facts_of(gate)
        if facts is None:
            raise PersonRouteRefused("seal_person_decided_unchecked")
        case_digest = facts.inputs_hash
        try:
            check_seal_kind(kind, str(bound), gate.unit_ref, action, facts)
        except CommitmentRefused as e:
            raise PersonRouteRefused(e.rule) from None
    if not entries:
        raise PersonRouteRefused("route_without_person")
    if len(entries) > 1:
        raise PersonRouteRefused("person_decisions_too_many")
    e = entries[0]
    r = e.get("voter_verification")
    if r is None:
        raise PersonRouteRefused("person_decision_malformed")
    if (
        e["value"] != action
        or e.get("proposal_id")
        or e.get("confidence") is not None
        or e.get("rationale_ref") is not None
    ):
        raise PersonRouteRefused("person_decision_malformed")
    decision_text = str(bound)
    try:
        content = person_decision_content(
            r["tenant"], r["namespace"], decision_text, case_digest, action
        )
    except (
        UnicodeEncodeError
    ):  # a lone surrogate names no string the person could have signed
        raise PersonRouteRefused("person_decision_content_mismatch") from None
    # The session fields are outside the person's signature: the record's session must be the bound
    # decision's, whatever voter check the caller runs.
    if (
        r["tenant"] != bound.tenant
        or r["session_id"] != bound.session_id
        or _vv_bytes(r, "content_digest") != content
        or (namespace is not None and r["namespace"] != namespace)
    ):
        raise PersonRouteRefused("person_decision_content_mismatch")
    return kind
