"""Client-side crypto for the Seam SDK — pure stock primitives (Ed25519 + SHA-256), no AITP binding.

The admission proof-of-possession is Ed25519 over SHA-256 of a documented, domain-separated canonical
byte layout (RFC-AITP-0002 §3); the seed never leaves the client. Conformance vectors in
``conformance/vectors.json`` (generated from the Rust reference) pin the exact bytes.
"""

from __future__ import annotations

import base64
import hashlib
import struct
import uuid

import json
import math
import time
from typing import Any, Callable, Optional
from typing import NamedTuple as _NamedTuple

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

_PROOF_DOMAIN = b"aitp-pinned-key-v1\x00"


def _b64url_nopad(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def _b64url_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def aid_from_pubkey(pubkey: bytes) -> str:
    """The agent's ``aid:pubkey:ed25519:`` identity for a 32-byte Ed25519 public key."""
    return "aid:pubkey:ed25519:" + _b64url_nopad(pubkey)


def derived_uuid(tag: str, data: bytes) -> uuid.UUID:
    """The runtime's derived-UUID rule (seam-runtime ``docs/specs/authorize.v1.md``, P9).

    ``h = SHA-256(tag || 0x00 || data)``; the id is ``h[0..16]`` with the RFC 9562 version-4 and
    variant bits forced (``h[6] = (h[6] & 0x0f) | 0x40``, ``h[8] = (h[8] & 0x3f) | 0x80``). ``str()``
    of the result is the lowercase hyphenated form the wire carries. One primitive serves every
    derived id — the PoP ``message_id`` and the commitment TCT ``jti`` — so a new one is a call, not
    a second transcription. Pinned by ``conformance/vectors.json``'s ``derived_uuid`` block.
    """
    h = bytearray(hashlib.sha256(tag.encode("ascii") + b"\x00" + data).digest()[:16])
    h[6] = (h[6] & 0x0F) | 0x40
    h[8] = (h[8] & 0x3F) | 0x80
    return uuid.UUID(bytes=bytes(h))


#: Domain tag of the commitment TCT ``jti`` derivation (AITP registry ``seam-tct-jti-v1``).
TCT_JTI_TAG = "seam-tct-jti-v1"


def tct_jti(decision_id: str, sealed_at_ms: int) -> str:
    """The TCT ``jti`` the seal path mints (seam-runtime ``deterministic_jti``): ``derived_uuid(
    "seam-tct-jti-v1", be32(len decision_id) || decision_id || be64(sealed_at_ms))``, lowercase hyphenated.

    ``decision_id`` is the sealed record's id (``DecisionRecord.decision_id``, UTF-8), never
    ``Commitment.id``; ``sealed_at_ms`` its ``sealed_at`` in ms as a two's-complement ``i64``. Raises
    ``ValueError`` for an id longer than ``2**32 - 1`` bytes or a time outside ``i64``. Pinned by
    ``conformance/tct_sealed_at_vector.json`` (``jti_kat``).
    """
    raw = decision_id.encode("utf-8")
    if len(raw) > 0xFFFFFFFF:
        raise ValueError("the decision id is too long to derive a TCT jti")
    if not -(2**63) <= sealed_at_ms <= _I64_MAX:
        raise ValueError("sealed_at_ms is outside i64")
    data = struct.pack(">I", len(raw)) + raw + struct.pack(">q", sealed_at_ms)
    return str(derived_uuid(TCT_JTI_TAG, data))


#: Domain tag of the PoP ``message_id`` derivation (P9).
POP_MESSAGE_ID_TAG = "seam-pop-mid-v1"


def pop_message_id(pop_nonce: str) -> uuid.UUID:
    """The admission ``message_id``: ``derived_uuid("seam-pop-mid-v1", pop_nonce_ascii)``.

    The input is the nonce's base64url ASCII text exactly as sent, not its decoded bytes.
    """
    return derived_uuid(POP_MESSAGE_ID_TAG, pop_nonce.encode("ascii"))


def build_presentation(
    agent_seed: bytes, receiver_aid: str, pop_nonce: str, now_ms: int
) -> dict:
    """Build the pinned-key admission presentation the Seam server verifies.

    ``proof = base64url(Ed25519_sign( SHA256( domain || sender_aid \\0 || receiver_aid \\0 ||
    message_id \\0 || timestamp_ascii_decimal \\0 || b64url_decode(pop_nonce) ) ))``.
    """
    sk = Ed25519PrivateKey.from_private_bytes(agent_seed)
    pub = sk.public_key().public_bytes_raw()
    sender_aid = aid_from_pubkey(pub)

    # message_id: derived from the nonce (no RNG) under the P9 rule — see `pop_message_id`.
    mid = pop_message_id(pop_nonce)
    timestamp = now_ms // 1000

    proof_input = (
        _PROOF_DOMAIN
        + sender_aid.encode()
        + b"\x00"
        + receiver_aid.encode()
        + b"\x00"
        + str(mid).encode()
        + b"\x00"
        + str(timestamp).encode("ascii")
        + b"\x00"
        + _b64url_decode(pop_nonce)
    )
    proof = _b64url_nopad(sk.sign(hashlib.sha256(proof_input).digest()))

    return {
        "sender_aid": sender_aid,
        "descriptor": {
            "type": "pinned_key",
            "subject": sender_aid,
            "proof": proof,
            "public_key": _b64url_nopad(pub),
        },
        "message_id": str(mid),
        "timestamp": timestamp,
        "pop_nonce": pop_nonce,
    }


def _aid_to_pubkey(aid: str) -> bytes:
    """Recover the 32-byte Ed25519 public key embedded in an `aid:pubkey:[ed25519:]<43-b64url>`."""
    for prefix in ("aid:pubkey:ed25519:", "aid:pubkey:"):
        if aid.startswith(prefix):
            return _b64url_decode(aid[len(prefix) :])
    raise ValueError(f"unsupported AID form: {aid!r}")


#: The ``kind`` words the explanation digest frames — lowercase ASCII, exactly; never the proto enum name.
#: ``proposal`` (option selection) never carries a voter record; ``person_decision`` always does.
EXPLANATION_KINDS = ("vote", "evaluation", "objection", "ballot", "proposal")
EXPLANATION_KINDS += ("person_decision",)  # person-decision.v1 (ExplanationKind 6)


def _be64_frame(field: bytes) -> bytes:
    return len(field).to_bytes(8, "big") + field


#: The ``method`` words ``seam-explanation-digest:v2`` frames in a voter verification record (#1687).
#: ``cp_signed`` is declared, not yet served; ``UNSPECIFIED`` is never sealed and is refused.
VOTER_VERIFICATION_METHODS = ("pop", "cp_signed")
#: The entry kinds that MUST carry a voter verification record, and the one that must not (#1687).
VOTER_VERIFIED_KINDS = ("vote", "ballot", "objection")

# The VV block's fields in normative order: (name, encoding). "t" = F(UTF-8), "b" = F(raw bytes),
# "u" = be64 unsigned.
_VV_FIELDS = (
    ("method", "t"),
    ("principal", "t"),
    ("content_digest", "b"),
    ("issued_at_ms", "u"),
    ("expires_at_ms", "u"),
    ("signature", "b"),
    ("signer_certificate", "b"),
    ("tenant", "t"),
    ("namespace", "t"),
    ("session_id", "t"),
    ("opened_at_millis", "u"),
    ("issuer", "t"),
    ("audience", "t"),
    ("accepted_at_ms", "u"),
)


def _vv_bytes(vv, name: str) -> bytes:
    """A bytes field of a voter verification record: ``name`` as bytes, or ``name + "_hex"`` as hex (the
    vector form). Missing means empty."""
    if vv.get(name) is not None:
        return bytes(vv[name])
    h = vv.get(name + "_hex")
    return bytes.fromhex(h) if h else b""


def voter_verification_frame(vv) -> bytes:
    """The ``VV`` block of ``seam-explanation-digest:v2`` for one entry: ``0x00`` when ``vv`` is ``None``,
    else ``0x01`` followed by all fourteen record fields, always framed. Raises ``ValueError`` on an
    unknown ``method`` or a ``content_digest`` that is not 32 bytes, rather than hash a record no
    runtime sealed."""
    if vv is None:
        return b"\x00"
    if vv.get("method") not in VOTER_VERIFICATION_METHODS:
        raise ValueError(f"unknown voter verification method {vv.get('method')!r}")
    out = [b"\x01"]
    for name, enc in _VV_FIELDS:
        if enc == "t":
            out.append(_be64_frame((vv.get(name) or "").encode()))
        elif enc == "b":
            b = _vv_bytes(vv, name)
            if name == "content_digest" and len(b) != 32:
                raise ValueError(
                    f"voter verification content_digest must be 32 bytes, got {len(b)}"
                )
            out.append(_be64_frame(b))
        else:
            out.append(_uint_slot(name, int(vv.get(name) or 0), 64).to_bytes(8, "big"))
    return b"".join(out)


def _canonical_confidence(conf) -> float:
    import math

    if isinstance(conf, bool) or not isinstance(conf, (int, float)):
        raise ValueError(f"confidence must be a number, got {conf!r}")
    conf = float(conf)
    if (
        not math.isfinite(conf)
        or not 0.0 <= conf <= 1.0
        or math.copysign(1.0, conf) < 0
    ):
        raise ValueError(f"non-canonical confidence {conf!r}")
    return conf


def explanation_digest(entries) -> bytes:
    """``seam-explanation-digest:v2`` over a sealed explanation (32 raw bytes).

    ``entries`` is the list of explanation entries in the order the runtime sealed them, each a mapping
    with ``kind`` (one of :data:`EXPLANATION_KINDS`), ``participant``, ``proposal_id``, ``value``,
    ``reason``, optional ``confidence`` / ``rationale_ref`` (``None`` or missing = absent), and optional
    ``voter_verification`` (a record mapping, see :func:`voter_verification_frame`; ``None`` = absent).
    An absent confidence and a stated ``0.0`` are different bytes. Raises ``ValueError`` on an unknown
    kind, a non-canonical confidence (NaN, ±inf, outside ``[0.0, 1.0]``, or ``-0.0``) or a malformed
    voter record rather than hashing it. Normative: seam-runtime
    ``docs/specs/seam-commitment-digest.v4.md`` (#1687)."""
    entries = list(entries)
    out = [_be64_frame(b"seam-explanation-digest:v2"), len(entries).to_bytes(8, "big")]
    for e in entries:
        kind = e["kind"]
        if kind not in EXPLANATION_KINDS:
            raise ValueError(f"unknown explanation kind {kind!r}")
        out += [
            _be64_frame(kind.encode()),
            _be64_frame(e["participant"].encode()),
            _be64_frame(e["proposal_id"].encode()),
            _be64_frame(e["value"].encode()),
            _be64_frame(e["reason"].encode()),
        ]
        conf = e.get("confidence")
        out.append(
            b"\x00"
            if conf is None
            else b"\x01" + struct.pack(">d", _canonical_confidence(conf))
        )
        ref = e.get("rationale_ref")
        out.append(b"\x00" if ref is None else b"\x01" + _be64_frame(ref.encode()))
        out.append(voter_verification_frame(e.get("voter_verification")))
    return hashlib.sha256(b"".join(out)).digest()


def _commitment_explanation_digest(commitment: dict) -> bytes:
    """The explanation digest a commitment binds as field 8, checked when the entries are present.

    With ``explanation`` (the entries): recomputed from them, and if ``explanation_digest`` is ALSO
    given the two must agree (spec §Verification step 1) — otherwise ``ValueError``. With only
    ``explanation_digest`` (32 bytes, or 64 hex chars): used as published, which verifies *who* and
    *what* but not *why*. With neither: the empty explanation, the runtime's value when nothing was
    deliberated."""
    published = commitment.get("explanation_digest")
    if isinstance(published, str):
        published = bytes.fromhex(published)
    elif published is not None:
        published = bytes(published)
    entries = commitment.get("explanation")
    if entries is None:
        return published if published is not None else explanation_digest([])
    computed = explanation_digest(entries)
    if published is not None and published != computed:
        raise ValueError("explanation_digest does not match the explanation entries")
    return computed


def _digest_slot(commitment: dict, name: str) -> bytes:
    """Commitment digest v5 fields 9/10/11: ``0x00`` when ``name`` is absent (missing or ``None``), else
    ``0x01 || F(digest)`` over exactly 32 raw bytes (bytes, or 64 hex chars). Any other length is refused,
    never hashed."""
    v = commitment.get(name)
    if v is None:
        return b"\x00"
    b = bytes.fromhex(v) if isinstance(v, str) else bytes(v)
    if len(b) != 32:
        raise ValueError(f"{name} must be 32 bytes, got {len(b)}")
    return b"\x01" + _be64_frame(b)


def _selection_block(commitment: dict) -> dict | None:
    """The commitment's selection block, strictly decoded, or ``None`` when it carries none ("not a
    selection decision"). ``selection`` is the canonical body (bytes) or a block mapping /
    ``SelectionRecord``; anything that does not strictly decode raises, never reads as absent."""
    v = commitment.get("selection")
    if v is None:
        return None
    body = (
        bytes(v) if isinstance(v, (bytes, bytearray, memoryview)) else selection_body(v)
    )
    blk = decode_selection_body(body)
    if not isinstance(v, (bytes, bytearray, memoryview)):
        blk["statement_digest"] = selection_block_of(v)["statement_digest"]
    return blk


def _selection_slot(commitment: dict) -> bytes:
    """v5 field 9. With a ``selection`` block it is framed from this verifier's own recomputation over the
    block (spec: never from anywhere else); a ``selection_digest`` given beside it must agree. Without one,
    the plain ``selection_digest`` slot."""
    blk = _selection_block(commitment)
    if blk is None:
        return _digest_slot(commitment, "selection_digest")
    d = selection_block_digest(blk)
    given = commitment.get("selection_digest")
    if given is not None:
        g = bytes.fromhex(given) if isinstance(given, str) else bytes(given)
        if g != d:
            raise ValueError("selection_digest does not match the selection block")
    return b"\x01" + _be64_frame(d)


def _seam_commitment_digest(commitment: dict) -> str:
    """``seam-commitment-digest:v5`` (hex): SHA-256 over the length-prefixed domain tag and fields.

    Spec: seam-runtime ``docs/specs/seam-commitment-digest.v5.md`` (v4 plus field 11; v4 holds the
    framing it does not restate). Every field is ``F(x) = be64(len) ||
    x`` (no separator), so the digest is injective over ``(domain, id, action, authority, supersedes,
    auth_method, trust_basis, committer, explanation_digest, selection_digest, certificate_digest,
    governing_doc_sha256)``.
    The length prefixes are load-bearing: with a NUL separator instead, ``("a\\0b", "c")`` and
    ``("a", "b\\0c")`` would collide, and these fields are arbitrary text that may itself contain NUL.
    Never "simplify" them away. ``supersedes`` carries a presence byte: ``0x00`` when absent (key missing
    or ``None``), ``0x01 || F(value)`` when present. Field 8 is the 32 raw bytes of the v2 explanation
    digest (see :func:`_commitment_explanation_digest`). Fields 9 and 10 are the optional
    ``selection_digest`` and ``certificate_digest`` (32 bytes each, :func:`_digest_slot`). Field 9 is
    framed from the ``selection`` block when the commitment carries one (runtime 0.90.0,
    :func:`_selection_slot`), and is ``0x00`` on every record that did not run under selection. Field 11 is ``governing_doc_sha256`` (#1711), the SHA-256 of
    the tenant governing document the decision was opened under: the same slot, present on every
    governed record and absent on an ungoverned one. v1-v4 are deleted, not dual-verified: a v4 TCT
    does not verify here, and there is no fallback.
    """
    supersedes = commitment.get("supersedes")
    out = [
        _be64_frame(b"seam-commitment-digest:v5"),
        _be64_frame(commitment["id"].encode()),
        _be64_frame(commitment["action"].encode()),
        _be64_frame(commitment["authority"].encode()),
        b"\x00" if supersedes is None else b"\x01" + _be64_frame(supersedes.encode()),
        _be64_frame(commitment["auth_method"].encode()),
        _be64_frame(commitment["trust_basis"].encode()),
        _be64_frame((commitment.get("committer") or "").encode()),
        _be64_frame(_commitment_explanation_digest(commitment)),
        _selection_slot(commitment),
        _digest_slot(commitment, "certificate_digest"),
        _digest_slot(commitment, "governing_doc_sha256"),
    ]
    return hashlib.sha256(b"".join(out)).hexdigest()


#: The ``ext`` key a Seam commitment self-attestation carries its statement under (RFC-AITP-0005).
COMMITMENT_EXT_KEY = "com.zer07labs.seam"
#: The one TCT version a commitment self-attestation carries.
TCT_VER = "aitp/0.3"
#: The clock skew the runtime's token verifier allows on both ends: ``exp`` this far past, ``iat`` this
#: far ahead.
TCT_CLOCK_SKEW_S = 30
#: The only grant a commitment self-attestation TCT may carry.
ATTESTATION_GRANT = "aitp.attestation"


def _no_duplicate_keys(pairs: list) -> dict:
    """``json.loads`` hook: refuse a duplicate object key rather than keep the last one silently."""
    out: dict = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key {k!r}")
        out[k] = v
    return out


#: The deepest JSON nesting a signed document may have, serde_json's own limit (the runtime's parser).
_MAX_JSON_DEPTH = 127


def _json_int(t: str) -> int | float:
    # As serde_json: `-0`, and an integer past 64 bits, is a float, so no integer member takes it.
    if t == "-0" or len(t) > 20:
        return _json_float(t)
    n = int(t)
    return n if -(2**63) <= n < 2**64 else _json_float(t)


def _json_float(t: str) -> float:
    v = float(t)
    if v in (float("inf"), float("-inf")):
        raise ValueError(f"{t} is out of range")
    return v


def _json_constant(t: str) -> None:
    raise ValueError(f"{t} is not JSON")


def _check_json(v: object, depth: int) -> None:
    if isinstance(v, str):
        v.encode("utf-8")  # a lone surrogate escape is not a string
    elif isinstance(v, float):
        if not math.isfinite(v):
            raise ValueError("JSON has no NaN and no infinity")
    elif isinstance(v, (dict, list)):
        if depth == _MAX_JSON_DEPTH:
            raise ValueError(f"JSON nested deeper than {_MAX_JSON_DEPTH} levels")
        if isinstance(v, dict):
            for k in v:
                k.encode("utf-8")
        for x in v.values() if isinstance(v, dict) else v:
            _check_json(x, depth + 1)


def _strict_json(raw: str | bytes) -> Any:
    """Parse JSON as the runtime's parser does, and stricter where that one picks silently: UTF-8 only, no
    doubled member name, no ``NaN``, no number past a double, no lone surrogate, at most
    :data:`_MAX_JSON_DEPTH` levels. Raises :class:`ValueError`."""
    text = raw if isinstance(raw, str) else bytes(raw).decode("utf-8")
    try:
        v = json.loads(
            text,
            object_pairs_hook=_no_duplicate_keys,
            parse_int=_json_int,
            parse_float=_json_float,
            parse_constant=_json_constant,
        )
    except RecursionError:
        raise ValueError("JSON nested too deeply") from None
    _check_json(v, 0)
    return v


#: The ``ext`` member carrying the seal-key certificate (seam-runtime #2031, deep-cleanup S-4), beside
#: the commitment statement under :data:`COMMITMENT_EXT_KEY`.
SEAL_KEY_CERT_EXT_KEY = "com.zer07labs.seam.seal-key-cert"
#: The seal-key certificate's domain tag (``seam_types::chain::SEAL_KEY_CERT_DOMAIN``).
SEAL_KEY_CERT_DOMAIN = b"seam.seal-key-cert.v1"
#: The widest certificate window a verifier accepts, ``not_after - not_before``: one hour plus 30 s skew.
SEAL_KEY_MAX_WINDOW_MS = 3_600_000 + 30_000
#: The longest issuer AID a certificate may carry (the tagged Ed25519 form).
_SEAL_KEY_ISSUER_AID_MAX = 62
_I64_MAX = 2**63 - 1

# The 14 32-byte encodings that decode to an Ed25519 point of small order (the 8 torsion points, their
# non-canonical ``y + p`` aliases and sign-bit variants). ed25519-dalek's ``verify_strict``, which the
# runtime uses for the certificate, refuses a small-order public key or ``R``; OpenSSL's verify already
# refuses a non-canonical ``S`` and compares ``R`` byte-exactly, so this set is the whole difference.
_SMALL_ORDER_ENCODINGS = frozenset(
    bytes.fromhex(h)
    for h in (
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000080",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    )
)

_B64URL_ALPHABET = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
)


def _b64url_decode_strict(s: object) -> bytes:
    """Strict unpadded base64url: alphabet only, no ``=``, a valid length, canonical trailing bits."""
    if not isinstance(s, str) or len(s) % 4 == 1 or not set(s) <= _B64URL_ALPHABET:
        raise ValueError("not strict base64url")
    out = _b64url_decode(s)
    if _b64url_nopad(out) != s:
        raise ValueError("non-canonical base64url")
    return out


def _ed25519_verify_strict(pub: bytes, sig: bytes, msg: bytes) -> bool:
    """Ed25519 verify with ed25519-dalek ``verify_strict`` semantics (see :data:`_SMALL_ORDER_ENCODINGS`)."""
    if len(pub) != 32 or len(sig) != 64:
        return False
    if pub in _SMALL_ORDER_ENCODINGS or sig[:32] in _SMALL_ORDER_ENCODINGS:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, msg)
    except Exception:
        return False
    return True


class SealKeyCert(_NamedTuple):
    """A parsed seal-key certificate (seam-runtime ``seal_key::SealKeyCert``)."""

    seal_pk: bytes
    not_before_ms: int
    not_after_ms: int
    issuer_aid: str


def parse_seal_key_cert(cert: bytes) -> SealKeyCert | None:
    """Parse ``framed("seam.seal-key-cert.v1") ‖ framed(seal_pk[32]) ‖ le64(not_before_ms) ‖
    le64(not_after_ms) ‖ framed(issuer_aid)`` (``framed(x) = u32le(len) ‖ x``). ``None`` on a wrong tag, a
    key that is not 32 bytes, truncation, trailing bytes, an issuer AID longer than 62 bytes or not UTF-8,
    an inverted window, a ``not_after`` beyond ``i64::MAX`` ms, or a window wider than
    :data:`SEAL_KEY_MAX_WINDOW_MS`."""
    pos = 0

    def take(n: int) -> bytes:
        nonlocal pos
        if pos + n > len(cert):
            raise ValueError("truncated")
        b = cert[pos : pos + n]
        pos += n
        return b

    def framed() -> bytes:
        return take(struct.unpack("<I", take(4))[0])

    try:
        if framed() != SEAL_KEY_CERT_DOMAIN:
            return None
        seal_pk = framed()
        if len(seal_pk) != 32:
            return None
        nb = struct.unpack("<Q", take(8))[0]
        na = struct.unpack("<Q", take(8))[0]
        aid = framed()
    except (ValueError, struct.error):
        return None
    if pos != len(cert) or len(aid) > _SEAL_KEY_ISSUER_AID_MAX:
        return None
    if not (nb <= na <= _I64_MAX and na - nb <= SEAL_KEY_MAX_WINDOW_MS):
        return None
    try:
        issuer = aid.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return SealKeyCert(seal_pk, nb, na, issuer)


def verify_seal_key_cert(
    pinned_issuer_aid: str, cert: bytes, sig: bytes
) -> SealKeyCert | None:
    """Verify a seal-key certificate under the **pinned** issuer AID: it must parse, name exactly that AID,
    and carry the issuer's strict Ed25519 signature over ``sha256(cert)``. ``None`` on any failure."""
    fields = parse_seal_key_cert(cert)
    if fields is None or fields.issuer_aid != pinned_issuer_aid:
        return None
    try:
        pub = _aid_to_pubkey(pinned_issuer_aid)
    except Exception:
        return None
    if not _ed25519_verify_strict(pub, sig, hashlib.sha256(cert).digest()):
        return None
    return fields


def _jwk_thumbprint(pub: bytes) -> str:
    """RFC 7638 thumbprint of an Ed25519 key (the AITP ``cnf.jkt``)."""
    jwk = '{"crv":"Ed25519","kty":"OKP","x":"' + _b64url_nopad(pub) + '"}'
    return _b64url_nopad(hashlib.sha256(jwk.encode()).digest())


def _seal_key_cert_member(member: object) -> tuple[bytes, bytes]:
    """The ``{cert, sig}`` member, decoded; exactly those two string members, strict base64url."""
    if not isinstance(member, dict) or set(member) != {"cert", "sig"}:
        raise ValueError("seal-key cert member is not exactly {cert, sig}")
    return _b64url_decode_strict(member["cert"]), _b64url_decode_strict(member["sig"])


# `(statement_digest, commitment, issuer_aid, decision, decision_id, iat, jti) -> bool`, set by
# `_commitment_proof`, which builds on this module; loaded on its own, this file refuses every v7 and v8 record.
_verify_v7_statement = None


def verify_tct(
    issuer_aid: str,
    tct_jws: str,
    commitment: dict,
    now_s: int | None = None,
    *,
    decision: tuple[str, str] | None = None,
    sealed_at_ms: int | None = None,
    decision_id: str | None = None,
    _asked_decision_id: str | None = None,
) -> bool:
    """Independently verify a sealed commitment's rooted TCT — zero server trust, stock crypto only.

    The TCT is an RFC-AITP-0005 self-attestation **by a seal key the pinned issuer certifies**
    (seam-runtime #2031, deep-cleanup S-4, runtime 0.123.0; spec ``seam-commitment-digest.v6.md``
    §Seal key). ``ext`` is exactly ``{"com.zer07labs.seam": <statement>,
    "com.zer07labs.seam.seal-key-cert": {"cert", "sig"}}``. The certificate must parse
    (:func:`parse_seal_key_cert`), name exactly ``issuer_aid`` and carry the issuer's strict Ed25519
    signature over ``sha256(cert)`` (:func:`verify_seal_key_cert`). The EdDSA JWS is then verified under
    the certified **seal** key, with ``iss==sub==aud`` its untagged ``aid:pubkey:`` AID, ``cnf.jkt`` its
    thumbprint, and an integer ``iat`` with ``not_before_ms <= iat*1000 <= not_after_ms`` (no grace).
    There is no backward compatibility: a TCT the issuer signed directly (every TCT before runtime
    0.123.0) verifies ``False``. Also checked: `typ`/`alg`, ``ver`` ``"aitp/0.3"``, that `grants` is exactly `["aitp.attestation"]`, and
    that ``iat`` and ``exp`` are JSON integers with ``iat <= now_s + 30`` and ``exp >= now_s - 30``, the
    runtime's own clock allowance. Each JWS segment must be canonical unpadded base64url and the token's
    signature passes the strict Ed25519 check. The statement's exact member set picks v5, v6, v7 or v8
    (:func:`select_commitment_version`) and the digest is recomputed under that version only, over this exact commitment (a v6 one carries
    its raw ``trailers``; :func:`commitment_digest_v6`). A duplicate JSON key anywhere in the header or
    payload, a statement carried in `grants` (the retired v2 shape), or an extra grant verifies
    ``False``. ``commitment`` carries ``committer`` and the ``explanation`` entries and/or the published
    ``explanation_digest``; entries that disagree with the published digest, an unknown kind, or a
    non-canonical confidence verify ``False``.

    When the ``explanation`` entries are given, the sealed voter records are checked too (runtime
    0.87.0, #1687, :func:`verify_commitment_voters`): every vote, ballot and objection must carry a
    ``seam-voter-pop-v1`` record addressed to ``issuer_aid`` that re-verifies offline, all from one
    session, and, with ``decision=(tenant, session_id)``, from that decision's session. With only the
    published ``explanation_digest`` there are no entries to check, so this proves *who* and *what*.

    When ``commitment`` carries a ``selection`` block (runtime 0.90.0, option selection), field 9 is
    framed from it and the winner is recomputed offline (:func:`seam_sdk.selection.verify_selection`):
    the committed action must be the winning option and every vote's signed content must link to it. A
    block with no ``explanation`` entries verifies ``False``. No block is "not a selection decision".

    **Evidence grade needs ``sealed_at_ms``.** ``iat`` is self-asserted, so without it this proves a
    certified seal key signed the statement claiming an ``iat`` inside its window, not when: a leaked
    seal key can backdate a token anywhere in that window. With ``sealed_at_ms`` — the ``sealed_at`` of
    the record's **chained** ``DECISION_SEALED`` link (record-digest bound; e.g. a streamed event that
    :func:`seam_sdk.admin.verify_streamed_record_digest` accepted, for this decision), never a value
    from the token and never the served ``DecisionRecordView.sealed_at`` — the token additionally must
    have ``iat == sealed_at_ms // 1000``, and a ``sealed_at_ms`` outside ``[0, 2**63 - 1]`` verifies
    ``False``.

    **Evidence grade also needs ``decision_id``** (seam-runtime 0.127.0 P4, ``seam-commitment-digest.v6.md``
    §Seal key step 7): the ``decision_id`` of that same chained link, never ``Commitment.id``. The token's
    ``jti`` must then equal :func:`tct_jti` ``(decision_id, sealed_at_ms)`` exactly, which refuses a genuine
    seal replayed onto another record, or with its seal time shifted inside its second (same ``iat``). The
    two travel together: ``sealed_at_ms`` without ``decision_id``, or ``decision_id`` without
    ``sealed_at_ms``, verifies ``False`` rather than silently checking half the rule. Same rule as
    seam-verify ``verify_tct_sealed_at`` and the runtime's ``check_commitment_sealed_for``; pinned by
    ``conformance/tct_sealed_at_vector.json``.

    **A v7 record** is read by the rules of :func:`seam_sdk.verify_commitment_proof`: the seal kind must
    agree with its Gate block, and a decision a person made must carry that person's signed entry. The
    second rule is about one decision, so a person-decided record verifies ``False`` without
    ``decision_id``. ``explanation`` is mandatory: missing entries are the empty explanation, never a
    published ``explanation_digest`` taken on trust. ``gate_v2`` is the exact ``GateRecord.body``.

    **A v8 record** is read by the same rules, with ``items`` (``{"digest", "critical_types", "raw"?}``)
    and ``requester`` (``{"digest", "raw"?}``) as bytes or hex. ``True`` means the signature verifies AND
    nothing is missing: a record whose items are not shown, or that names a message part this call cannot
    see, verifies ``False``. :func:`seam_sdk.verify_commitment_proof` tells the two apart.
    """
    # Any malformed/forged input must fail closed (return False), never raise.
    try:
        # Read more than once below: an iterator would be empty the second time, and nothing would be checked.
        if commitment.get("explanation") is not None:
            commitment = {**commitment, "explanation": list(commitment["explanation"])}
        payload = _tct_envelope(issuer_aid, tct_jws, now_s)
        iat = payload["iat"]
        # Evidence grade (S-4 + P4): iat is the chained seal second and jti names the chained record.
        # The two inputs travel together; one without the other is a caller error, refused closed.
        # `bool` subclasses `int`: refuse it.
        if (sealed_at_ms is None) != (decision_id is None):
            return False
        if sealed_at_ms is not None and (
            isinstance(sealed_at_ms, bool)
            or not isinstance(sealed_at_ms, int)
            or not 0 <= sealed_at_ms <= _I64_MAX
            or iat != sealed_at_ms // 1000
            or not isinstance(decision_id, str)
            or payload.get("jti") != tct_jti(decision_id, sealed_at_ms)
        ):
            return False
        stmt = payload["ext"][COMMITMENT_EXT_KEY]
        # Statement selection picks the version, then the digest is recomputed under that version only;
        # never two of them, no fallback.
        version = _select_statement_version(stmt)
        if _COMMITMENT_VERSIONS[version].gate_sealed:
            if _verify_v7_statement is None:
                return False
            # `_asked_decision_id` is `verify_decision`'s: the record asked for, without a seal time.
            return _verify_v7_statement(
                version,
                stmt["commitment_digest"],
                commitment,
                issuer_aid,
                decision,
                decision_id if decision_id is not None else _asked_decision_id,
                iat,
                payload.get("jti"),
            )
        expected = _tct_commitment_digest(version, commitment)
        # Exact string compare: the runtime emits lowercase hex, and an uppercase spelling is a
        # different statement, not a normalization opportunity.
        entries = commitment.get("explanation")
        if entries is not None and not verify_commitment_voters(
            entries, issuer_aid, decision
        ):
            return False
        if stmt["commitment_digest"] != expected:
            return False
        # Option selection (runtime 0.90.0, selection-rule.v1 §5 steps 4, 6-9). No block means "not a
        # selection decision" and nothing more. A block without the entries cannot be checked, so it
        # fails closed rather than passing as if the winner had been recomputed.
        blk = _selection_block(commitment)
        if blk is not None:
            if entries is None:
                return False
            return verify_selection(blk, entries, commitment["action"]).ok
        return True
    except Exception:
        return False


# ── RFC 8785 (JCS) canonicalization + the Authorize call binding ─────────────────────────────────────
# `tool_input_digest` is what `call_sig` signs and what the advisory audit row records — a one-way door
# pinned by the runtime's cross-language vector (`conformance/authorize_jcs_digest_vector.json`). There
# is deliberately NO bless mode: a mismatch is a CONTRACT BREAK, not a prompt to regenerate.

_JCS_ESCAPES = {
    0x08: "\\b",
    0x09: "\\t",
    0x0A: "\\n",
    0x0C: "\\f",
    0x0D: "\\r",
    0x22: '\\"',
    0x5C: "\\\\",
}

# ECMAScript represents every JSON number as an IEEE double, and integers exactly only within ±2^53.
# Inside that range a plain decimal rendering is always what JCS emits, so it is used directly.
# Outside it, see `_jcs_int`: the question is not magnitude but whether JCS renders the integer AS
# ITSELF, and anything that would be silently skewed is rejected rather than digested.
_MAX_SAFE_INT = 2**53


def _jcs_string(s: str) -> str:
    """JSON-escape per RFC 8785 §3.2.2.2: only what JSON requires; non-ASCII stays literal UTF-8."""
    out = ['"']
    for ch in s:
        cp = ord(ch)
        esc = _JCS_ESCAPES.get(cp)
        if esc is not None:
            out.append(esc)
        elif cp < 0x20:
            out.append(f"\\u{cp:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _jcs_number(v: float) -> str:
    """ECMAScript ``Number::toString`` (ECMA-262 §6.1.6.1.20) — the JCS number rendering.

    Python's ``repr`` already yields the shortest round-trip digits for a double; this reformats them
    into the ES6 surface form (integral doubles lose their ``.0``, exponents normalize to ``e±d`` with
    no zero-padding, decimal notation for 10^-6 ≤ |v| < 10^21).
    """
    import math

    if math.isnan(v) or math.isinf(v):
        raise ValueError("NaN and Infinity cannot be canonicalized (RFC 8785)")
    if v == 0:
        return "0"  # covers -0.0: ES6 renders negative zero as "0"
    sign = "-" if v < 0 else ""
    from decimal import Decimal

    _, digit_tuple, dexp = Decimal(repr(abs(v))).as_tuple()
    raw = "".join(map(str, digit_tuple))
    digits = raw.rstrip("0") or "0"
    dexp += len(raw) - len(digits)
    n = len(digits) + dexp  # value = 0.<digits> × 10^n
    k = len(digits)
    if k <= n <= 21:
        body = digits + "0" * (n - k)
    elif 0 < n <= 21:
        body = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        body = "0." + "0" * (-n) + digits
    else:
        mant = digits[0] + ("." + digits[1:] if k > 1 else "")
        e = n - 1
        body = f"{mant}e{'+' if e >= 0 else '-'}{abs(e)}"
    return sign + body


def _jcs_int(v: int) -> str:
    """Render an integer the way JCS renders it, or refuse it — never silently a different number.

    JCS numbers are IEEE doubles, so the only integers that can appear in canonical output are the
    ones ES6 ``Number::toString`` prints as themselves. That is the predicate here, stated literally:
    render the double and require it to equal the integer's own decimal form.

    **Why not "is it exactly representable as a double".** That is the obvious test and it is wrong.
    ``2**60`` is exactly representable, but ES6 prints the *shortest round-tripping* digits, so it
    renders as ``1152921504606847000`` — a different number. Accepting it would sign a digest over a
    value the caller never supplied. The two renderings part company from about ``2**55``, not at
    ``10**21`` as a decimal-vs-exponential intuition suggests; roughly 43% of exactly-representable
    integers just above 2^53 diverge. Above ``10**21`` ES6 switches to exponential notation, which a
    plain decimal form can never match, so that boundary needs no separate rule — it falls out.

    **What this buys.** Every byte string this arm can emit is one the float arm could already have
    emitted, so widening what is accepted introduces no new wire shape for any conformant
    implementation to disagree with. And `json.loads(jcs_canonicalize(x))` now re-canonicalizes to
    the same bytes: an integral double in [2^53, 10^21) prints as a bare integer literal that JSON
    parses back as a Python `int`, which the old ``> 2^53`` rule then refused outright (seam-sdk#60).

    ``int.__repr__`` rather than ``str``: ``int`` defines no ``__str__``, so a subclass that overrides
    it — an ``IntEnum`` on Python 3.10, this package's floor, renders as ``Color.RED`` — would emit
    invalid JSON into a signed digest. The unbound ``int.__str__`` is *not* the fix; it falls through
    to ``object.__str__`` and re-enters the subclass's ``__repr__``, which is strictly worse.
    """
    text = int.__repr__(v)  # unspoofable; every check below reads from this
    n = int(text)  # a plain int, free of any subclass's opinions about arithmetic
    if -_MAX_SAFE_INT <= n <= _MAX_SAFE_INT:
        return text
    try:
        rendered = _jcs_number(float(n))
    except OverflowError:
        raise ValueError(
            f"integer {text} is too large to represent as an IEEE double, so JCS cannot render it"
        ) from None
    if rendered != text:
        raise ValueError(
            f"integer {text} is not JCS-renderable as itself: canonicalizing it would emit "
            f"{rendered}, a different value. JSON numbers are IEEE doubles; this integer is not one "
            f"a double prints back unchanged, so digesting it would sign a value nobody supplied."
        )
    return rendered


def _jcs_write(v, out: list) -> None:
    if v is None:
        out.append("null")
    elif v is True:
        out.append("true")
    elif v is False:
        out.append("false")
    elif isinstance(v, str):
        out.append(_jcs_string(v))
    elif isinstance(v, int):
        out.append(_jcs_int(v))
    elif isinstance(v, float):
        out.append(_jcs_number(v))
    elif isinstance(v, (list, tuple)):
        out.append("[")
        for i, item in enumerate(v):
            if i:
                out.append(",")
            _jcs_write(item, out)
        out.append("]")
    elif isinstance(v, dict):
        out.append("{")
        for key in v:
            if not isinstance(key, str):
                raise TypeError(
                    f"JSON object keys must be strings, got {type(key).__name__}"
                )
        # RFC 8785 §3.2.3: keys sort by UTF-16 code units — UTF-16BE byte order IS code-unit order.
        for i, key in enumerate(sorted(v, key=lambda k: k.encode("utf-16-be"))):
            if i:
                out.append(",")
            out.append(_jcs_string(key))
            out.append(":")
            _jcs_write(v[key], out)
        out.append("}")
    else:
        raise TypeError(f"{type(v).__name__} is not JSON-serializable")


def jcs_canonicalize(obj) -> bytes:
    """RFC 8785 (JCS) canonical JSON bytes for ``obj`` — sorted keys (UTF-16 code-unit order),
    ES6 number rendering, minimal string escaping, UTF-8 encoded, no whitespace."""
    out: list = []
    _jcs_write(obj, out)
    return "".join(out).encode("utf-8")


def tool_input_digest(canonical: bytes) -> str:
    """``"sha256:<hex>"`` over already-canonical JCS bytes (from :func:`jcs_canonicalize`)."""
    return "sha256:" + hashlib.sha256(canonical).hexdigest()


# ── The per-request credential (`seam-request-call-v1`, #508) ──────────────────────────────────────
# A DIFFERENT domain tag from `seam-authorize-call-v4` (below), deliberately, so a captured `Authorize`
# call_sig is never spendable as a request credential and vice versa. See
# `plans/archive/request-credential.md` for the full contract; pinned by
# `conformance/request_sig_payload_vector.json`, generated from the runtime's Rust reference.
REQUEST_SIG_CONTEXT = b"seam-request-call-v1"


def request_sig_payload(
    ticket: bytes, rpc_full_name: str, resource_id: str, body_digest: str
) -> bytes:
    """The exact bytes :func:`request_sig` signs — ``frame(context) || frame(ticket) ||
    frame(rpc_full_name) || frame(resource_id) || frame(body_digest)``, where
    ``frame(x) = u32le(len(x)) || x``. Lengths are BYTE counts, not character counts.

    ``rpc_full_name`` is the gRPC full method path on BOTH transports (e.g.
    ``"/seam.api.v1.SeamCoordination/GetDecision"``), never the HTTP route pattern — that is what
    makes one credential valid over either plane for a bodyless verb. For a bodyless read,
    ``resource_id`` is the verb's id argument and ``body_digest`` is the empty string. For a bodied
    verb over gRPC, ``resource_id`` is the empty string (the id lives inside the message) and
    ``body_digest`` covers the whole DECODED request message, without the 5-byte gRPC
    length-prefixed-message header — see :func:`tool_input_digest` for the ``"sha256:<hex>"``
    formatting, computed over ``request.SerializeToString()``.

    This function pins the FRAMING only, not the digest computation — see
    ``conformance/request_sig_payload_vector.json``'s ``body_input_hex`` cases, which separately pin
    that a digest taken after parse-and-re-encode diverges from one taken over the exact wire bytes.
    """
    parts = (
        REQUEST_SIG_CONTEXT,
        ticket,
        rpc_full_name.encode("utf-8"),
        resource_id.encode("utf-8"),
        body_digest.encode("utf-8"),
    )
    return b"".join(struct.pack("<I", len(p)) + p for p in parts)


def request_sig(
    agent_seed: bytes,
    ticket: bytes,
    rpc_full_name: str,
    resource_id: str,
    body_digest: str,
) -> bytes:
    """Ed25519 by the agent key over :func:`request_sig_payload` — the per-request credential a
    caller sends as ``x-seam-ticket-bin`` + ``x-seam-call-sig-bin`` (gRPC) or ``x-seam-ticket`` +
    ``x-seam-call-sig`` (base64, HTTP) alongside a request, to prove identity in band on a
    deployment that strips ``x-seam-subject`` at its edge (``SEAM_SUBJECT_HEADERS=deny``, #710).

    Binding ``rpc_full_name`` stops a captured signature for one verb being re-pointed at a more
    privileged one over the same ticket and resource id (e.g. ``GetDecision`` → the decrypted
    ``GetCommitmentProof``). Binding ``resource_id``/``body_digest`` stops it being re-pointed at a
    different resource or request body. Binding the ticket bytes stops replay against a later one.
    """
    return Ed25519PrivateKey.from_private_bytes(agent_seed).sign(
        request_sig_payload(ticket, rpc_full_name, resource_id, body_digest)
    )


# ── A14 authenticity framing (seam-event.v1) ─────────────────────────────────────────────────────────
# frame(x) = u32le(len(x)) || x ; opt(x) = 0x00 if None else 0x01 || frame(x). Both transcribed from
# `seam-event.v1.md`; they let a client verify a chain-head attestation or recompute a v4 record digest
# in-language, from the published spec alone (the same framing the independent `verify/` tool uses).


def _frame(b: bytes) -> bytes:
    return struct.pack("<I", len(b)) + b


#: The four v4 sub-digests (tags 11/12/13/15) are fixed-width by the spec. A wrong-length value is refused rather than
#: framed, because framing one would produce a garbage digest that a caller reports as a *rewrite* —
#: mislabelling "this field is malformed" as "someone altered the record".
_SUB_DIGEST_LEN = 32


class RecordDigestStripError(ValueError):
    """A v4 record is missing a field the formula requires (wire tag 11, 12, 14, 15, 16 or 17), or
    carries a malformed sub-digest.

    **This is deliberately not a digest mismatch, and must never be reported as one.** The spec
    (`seam-event.v1.md`, "Strip semantics for tags 11-17") makes those six fields mandatory on every
    payload and requires a consumer to *refuse* — never to substitute an empty value; there is no
    older formula to fall back to. Absent-when-required is a
    strip attack, and an operator has to be able to tell "someone removed a field" from "someone
    rewrote one", because the two have different responses.

    Raising is what makes that distinction structural rather than advisory: a mismatch is a `False`
    from a comparison, a strip is an exception, and no caller can conflate them by accident.

    Subclasses ``ValueError`` so existing ``except ValueError`` handlers around the digest helpers
    keep working — the same additive discipline `SeamRpcError` follows for `grpc.RpcError`.

    ``field`` and ``wire_tag`` carry the same information as the message, structurally: a caller
    routing a refusal (to an alert, a metric label, a retry decision) should never have to parse
    English to learn *which* field was stripped. The TypeScript twin exposes the same two.
    """

    def __init__(self, message: str, field: str, wire_tag: int) -> None:
        super().__init__(message)
        #: The spec's field name, e.g. ``context_digest``.
        self.field = field
        #: The ``DecisionSealed`` wire tag the field occupies — 11 through 17.
        self.wire_tag = wire_tag


def _as_bytes(value: object) -> bytes | None:
    """The bytes a caller actually holds, or ``None`` if this is not a byte sequence.

    ``memoryview`` needs care: ``len(mv)`` is the ELEMENT count, not the byte count. A
    ``memoryview(array("I", [0] * 32))`` has ``len() == 32`` and ``nbytes == 128``, so a length check
    over ``len()`` would frame it as 32 bytes and then append 128 — a length prefix that lies about
    its own content, which is precisely the property framing exists to provide. Converting through
    ``bytes()`` here settles it: what gets measured is what gets hashed.
    """
    # NOTE there is no `isinstance(value, bytes)` fast path, and its absence is the point.
    # `bytes(value)` HONORS `__bytes__`, so a `bytes` subclass whose real buffer is 32 zeros but whose
    # `__bytes__` returns 32 `0xff`s would be hashed as the bytes it CLAIMS rather than the bytes it
    # HOLDS — the same "ask the object what it would like to be hashed as" mistake `_rd_enc` avoids
    # for text. `memoryview(...).tobytes()` reads the C buffer, which no Python method can override.
    try:
        view = memoryview(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        # TypeError: not a buffer at all — a str, an int, a list.
        # ValueError: a RELEASED memoryview or a closed mmap. Both are "no readable bytes here", and
        # both must come back as this function's named refusal rather than as whatever exception the
        # buffer protocol happened to raise.
        return None
    try:
        if view.itemsize != 1 or not view.c_contiguous:
            return None
        return view.tobytes()
    except (BufferError, ValueError):  # released, or otherwise unreadable
        return None
    finally:
        view.release()


def _sub_digest(name: str, tag: int, value: object, optional: bool) -> bytes | None:
    """One of the four v4 sub-digests (wire tags 11/12/13/15), validated as the spec requires: tags 11,
    12 and 15 are mandatory, tag 13 is genuinely optional, and all four must be exactly 32 bytes when
    present. ``optional`` selects which of those two contracts applies.

    Every refusal is a :class:`RecordDigestStripError`, whatever the proximate cause — absent, wrong
    type, wrong length. From the caller's side those are one condition: *this field is not a usable
    32-byte digest, so no v4 digest exists.* Splitting them into different exception types would push
    the work of re-joining them onto every caller, for no gain.

    The type check matters more in the TypeScript twin than here — there a 32-character string
    coerces to 32 zero bytes and produces a well-formed digest that ALIASES a legitimate all-zeros
    one. Python would raise inside ``_frame`` instead, but as a bare ``TypeError`` naming neither the
    field nor the tag: a caller mistake reported as an internal one. Both are worth refusing by name.
    """
    if value is None or (not optional and _as_bytes(value) == b""):
        # A mandatory slot read off the wire arrives as b"" when absent (`len == 0` IS absence on
        # tags 11/12/15), so the empty value is the same strip as None, reported as such.
        if optional:
            return None
        raise RecordDigestStripError(
            f"a v4 record carries no {name} (wire tag {tag}), which the v4 formula requires. "
            f"This is a STRIP, not a digest mismatch: refuse the record and do not substitute an "
            f"empty digest.",
            name,
            tag,
        )
    raw = _as_bytes(value)
    if raw is None:
        raise RecordDigestStripError(
            f"{name} (wire tag {tag}) is a {type(value).__name__}, not bytes — malformed.",
            name,
            tag,
        )
    if len(raw) != _SUB_DIGEST_LEN:
        raise RecordDigestStripError(
            f"{name} (wire tag {tag}) is {len(raw)} bytes, not {_SUB_DIGEST_LEN} — malformed, so no "
            f"v4 digest can be computed from it. Reported as a refusal rather than hashed, because "
            f"hashing it would surface a malformed field as though the record had been rewritten.",
            name,
            tag,
        )
    return raw


def _rd_enc(s: str) -> bytes:
    """UTF-8 bytes of ``s``, read through the UNBOUND ``str.encode``.

    The Python analogue of the TypeScript twin's shadowed-``length`` hole: a ``str`` subclass may
    override ``.encode()`` and return whatever bytes it likes, so ``value.encode()`` asks the value
    what it would like to be hashed as. ``str.encode(value)`` asks the string. Same discipline as
    :func:`_as_bytes` — measure what you hash — applied to text.

    The record-digest optionals use :func:`_rd_opt_text` below for the same reason.
    """
    return str.encode(s)


def _rd_opt_text(x: str | None) -> bytes:
    """``opt`` over text, encoded the same honest way. ``opt(x) = 0x00`` when absent, ``0x01 || frame(x)`` when present."""
    return b"\x00" if x is None else b"\x01" + _frame(_rd_enc(x))


def _rd_text(name: str, value: object, optional: bool) -> str | None:
    """A string slot of the v4 preimage, type-checked before it is encoded. Python's ``.encode()``
    already refuses a non-string (``AttributeError``) and a lone surrogate (``UnicodeEncodeError``);
    naming the slot turns both into a diagnosis instead of a traceback, and keeps the refusal set
    identical to the TypeScript twin's, where neither refusal comes for free."""
    if optional and value is None:
        return None
    if not isinstance(value, str):
        raise TypeError(
            f"{name} must be a str{' (or None when absent)' if optional else ''}, not "
            f"{type(value).__name__}"
        )
    return value


def _mandatory_text(name: str, tag: int, value: object) -> str:
    """A mandatory v4 string slot (tags 14/16/17). Empty or ``None`` is a strip, never data: the spec
    reads ``len == 0`` on these tags as absence, and absence is refused."""
    if value is None or value == "":
        raise RecordDigestStripError(
            f"a v4 record carries no {name} (wire tag {tag}), which the v4 formula requires. "
            f"This is a STRIP, not a digest mismatch: refuse the record.",
            name,
            tag,
        )
    return _rd_text(name, value, False)  # type: ignore[return-value]


def _uint_slot(name: str, value: int, bits: int) -> int:
    """A fixed-width unsigned integer slot, range-checked before ``struct.pack`` refuses it less
    legibly. Python raises here either way; the TypeScript twin did NOT — ``DataView`` applies
    ToBigUint64/ToUint32 and wraps silently, so ``2**64 + 5`` wrote the same bytes as ``5``. Checking
    in both keeps the two implementations agreeing on which inputs have a digest at all.

    The ``bool`` exclusion is why it is shared: ``bool`` subclasses ``int``, so ``0 <= True < 1 << 64``
    is simply true and a range comparison alone digests ``sealed_at=True`` as ``1``. Once TypeScript's
    ``uintSlot`` began refusing ``true``, any framing that skipped this check disagreed across
    languages about a signed value. One shared rule, not a copy per framing."""
    _require_int(name, value)
    if not 0 <= value < (1 << bits):
        raise ValueError(f"{name} is {value}, outside [0, 2^{bits})")
    return value


def _require_int(name: str, value: object) -> None:
    """The TYPE half of :func:`_uint_slot`, split out so it has one definition and two callers.

    ``verify_chain_head_attestation`` needs to apply this to every slot *before* range-checking any
    of them: it answers a range failure with ``False`` and a type failure by raising, so checking
    slot-by-slot lets a tampered value in an early slot short-circuit past a caller bug in a later
    one. Inlining a second copy here is what this phase spent two verification rounds learning not
    to do — the bug was never a missing check, it was a rule living in more than one place."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an int, not {type(value).__name__}")


def _opt_bytes(b: bytes | None) -> bytes:
    """``opt`` over raw bytes. Same presence byte as :func:`_rd_opt_text`, which takes a `str`."""
    return b"\x00" if b is None else b"\x01" + _frame(b)


#: Domain tag of the v4 participants sub-digest (wire tag 15).
PARTICIPANTS_DIGEST_DOMAIN_V4 = b"seam.audit.participants.v4"
#: The only record-digest ``schema_version`` this SDK recomputes (P7).
RECORD_DIGEST_SCHEMA_VERSION = 4


class UnsupportedRecordDigestVersion(ValueError):
    """A record's ``schema_version`` is not 4, so this SDK cannot verify it — **cannot-verify**, never a
    pass and never a mismatch.

    ``seam-event.v1.md`` §"Record digest" makes v4 the only formula and requires a verifier to *refuse*
    every other ``schema_version`` as unknown: it must never skip one and never default to a formula it
    was not asked for. v1-v3 were retired by the runtime's protocol pass (P7); a record sealed under
    them is not verifiable by this SDK, by design. ``schema_version`` carries the value refused.
    Subclasses ``ValueError`` so an existing ``except ValueError`` keeps catching it.
    """

    def __init__(self, schema_version: object) -> None:
        super().__init__(
            f"record digest schema_version {schema_version!r} cannot be verified: this SDK "
            f"recomputes v{RECORD_DIGEST_SCHEMA_VERSION} only (v1-v3 were retired by P7)"
        )
        #: The ``schema_version`` that was refused.
        self.schema_version = schema_version


def participants_digest_v4(participants: list[str]) -> bytes:
    """``participants_digest`` (wire tag 15) — ``seam.audit.participants.v4``.

    ``SHA256(frame(domain) || le32(count) || frame(id) for each id in STORED order)``: no sorting, no
    de-duplication, and the count is a bare ``le32``. The empty roster is a real 32-byte digest, never
    an absent slot. Spec: ``seam-event.v1.md`` §"participants_digest".
    """
    if isinstance(participants, (str, bytes)):
        raise TypeError("participants must be a list of str, not a single string")
    ids = [_rd_text(f"participants[{i}]", x, False) for i, x in enumerate(participants)]
    pre = _frame(PARTICIPANTS_DIGEST_DOMAIN_V4) + struct.pack("<I", len(ids))
    for x in ids:
        pre += _frame(_rd_enc(x))
    return hashlib.sha256(pre).digest()


def record_digest_v4(
    decision_id: str,
    tenant: str,
    namespace: str,
    ciphertext_digest: bytes,
    sealed_at: int,
    outcome: str,
    mode: str | None,
    policy_version: str | None,
    supersedes: str | None,
    context_digest: bytes,
    participation_digest: bytes,
    policy_rules_digest: bytes | None,
    classification: str,
    participants_digest: bytes,
    trust_basis_commitment: str,
    auth_method: str,
    schema_version: int = 4,
) -> bytes:
    """Recompute a ``DECISION_SEALED`` record digest (``seam.audit.record-digest.v4``) — the only formula.

    Transcribed from ``seam-event.v1.md`` §"Record digest (v4)"::

        SHA256( frame(domain) ‖ frame(decision_id) ‖ frame(tenant) ‖ frame(namespace)
              ‖ frame(ciphertext_digest) ‖ frame(le64(sealed_at)) ‖ frame(outcome)
              ‖ opt(mode) ‖ opt(policy_version) ‖ opt(supersedes)
              ‖ frame(context_digest) ‖ frame(participation_digest) ‖ opt(policy_rules_digest)
              ‖ frame(classification) ‖ frame(participants_digest)
              ‖ frame(trust_basis_commitment) ‖ frame(auth_method) ‖ frame(le32(schema_version)) )

    The sub-digests (tags 11/12/13/15) are **opaque 32-byte wire inputs**; this is a wire-input
    recompute. The argument order is the one seam-runtime's ``sdk-digest-parity`` gate calls with, so
    do not reorder it.

    * **Digest slots are offset by one from the proto tags**, and new slots sit before
      ``schema_version``, which is always last.
    * **``None`` is not ``b""``.** ``policy_rules_digest`` is genuinely optional (``opt``); absence is
      spelled ``None`` here, and a wire consumer maps ``len == 0`` to ``None`` first (``seam-event.v1``
      §"Presence on the wire"). ``mode``/``policy_version``/``supersedes`` are ``opt`` text, where
      ``""`` is data.
    * **Tags 11, 12, 14, 15, 16 and 17 are mandatory.** An absent (``None`` or empty) one raises
      :class:`RecordDigestStripError` — a refusal, categorically distinct from the digest mismatch
      this function's return value is compared for.

    Raises :class:`UnsupportedRecordDigestVersion` for any ``schema_version`` other than 4.
    """
    # The version gate comes first: a record of another version has no v4 digest at all, so nothing
    # below (including a strip check) is meaningful for it.
    if (
        isinstance(schema_version, bool)
        or not isinstance(schema_version, int)
        or schema_version != RECORD_DIGEST_SCHEMA_VERSION
    ):
        raise UnsupportedRecordDigestVersion(schema_version)
    # Every slot is validated before a single byte is hashed: this function refuses any input it
    # cannot faithfully represent, rather than coercing it, so Python and TypeScript agree on which
    # inputs have a digest at all.
    context_digest = _sub_digest("context_digest", 11, context_digest, False)
    participation_digest = _sub_digest(
        "participation_digest", 12, participation_digest, False
    )
    policy_rules_digest = _sub_digest(
        "policy_rules_digest", 13, policy_rules_digest, True
    )
    participants_digest = _sub_digest(
        "participants_digest", 15, participants_digest, False
    )
    classification = _mandatory_text("classification", 14, classification)
    trust_basis_commitment = _mandatory_text(
        "trust_basis_commitment", 16, trust_basis_commitment
    )
    auth_method = _mandatory_text("auth_method", 17, auth_method)
    ciphertext_bytes = _as_bytes(ciphertext_digest)
    if ciphertext_bytes is None:
        raise TypeError(
            f"ciphertext_digest (wire tag 10) must be bytes, not "
            f"{type(ciphertext_digest).__name__}"
        )
    decision_id = _rd_text("decision_id", decision_id, False)
    tenant = _rd_text("tenant", tenant, False)
    namespace = _rd_text("namespace", namespace, False)
    outcome = _rd_text("outcome", outcome, False)
    mode = _rd_text("mode", mode, True)
    policy_version = _rd_text("policy_version", policy_version, True)
    supersedes = _rd_text("supersedes", supersedes, True)
    sealed_at = _uint_slot("sealed_at", sealed_at, 64)

    pre = (
        _frame(b"seam.audit.record-digest.v4")
        + _frame(_rd_enc(decision_id))
        + _frame(_rd_enc(tenant))
        + _frame(_rd_enc(namespace))
        + _frame(ciphertext_bytes)
        + _frame(struct.pack("<Q", sealed_at))
        + _frame(_rd_enc(outcome))
        + _rd_opt_text(mode)
        + _rd_opt_text(policy_version)
        + _rd_opt_text(supersedes)
        + _frame(context_digest)
        + _frame(participation_digest)
        + _opt_bytes(policy_rules_digest)
        + _frame(_rd_enc(classification))
        + _frame(participants_digest)
        + _frame(_rd_enc(trust_basis_commitment))
        + _frame(_rd_enc(auth_method))
        + _frame(struct.pack("<I", schema_version))
    )
    return hashlib.sha256(pre).digest()


CHAIN_HEAD_ATTESTATION_DOMAIN_V1 = b"seam.audit.chain-head-attestation.v1"
#: seam-runtime #835: the v1 frames under a new domain tag, then ``frame(tenant)``. Pinned by
#: ``conformance/chain_head_attestation_v2_vector.json``.
CHAIN_HEAD_ATTESTATION_DOMAIN_V2 = b"seam.audit.chain-head-attestation.v2"


def _chain_head_attestation_digest(
    attested_len: int,
    attested_head: bytes,
    attested_at: int,
    digest_schema: int,
    issuer_aid: str,
    tenant: str | None = None,
) -> bytes:
    """The 32-byte digest a ``CHAIN_HEAD_ATTESTATION`` signs over. ``tenant=None`` is the **v1** framing
    (``seam.audit.chain-head-attestation.v1``); a ``str`` is **v2** (``…v2``, then ``frame(tenant)``)."""
    pre = (
        _frame(
            CHAIN_HEAD_ATTESTATION_DOMAIN_V1
            if tenant is None
            else CHAIN_HEAD_ATTESTATION_DOMAIN_V2
        )
        + _frame(struct.pack("<Q", attested_len))
        + _frame(attested_head)
        + _frame(struct.pack("<Q", attested_at))
        + _frame(struct.pack("<I", digest_schema))
        + _frame(issuer_aid.encode())
    )
    if tenant is not None:
        pre += _frame(tenant.encode())
    return hashlib.sha256(pre).digest()


def verify_chain_head_attestation(
    issuer_aid: str,
    attested_len: int,
    attested_head: bytes,
    attested_at: int,
    digest_schema: int,
    signature: bytes,
    *,
    tenant: str,
) -> bool:
    """Verify a chain-head attestation's Ed25519 signature against the PINNED issuer AID (A14). Returns
    ``True`` iff the signature checks out over the recomputed digest; ``False`` on any tamper. The key comes
    from ``issuer_aid`` (which the caller pinned out of band), never from the attestation itself.

    ``tenant`` is the attestation's own payload ``tenant`` and selects exactly one signed framing,
    mirroring seam-runtime #835 step 4 (strict, no fallback): an empty tenant verifies under **v1 only**
    (the system partition; a v2 signature over ``""`` is refused), and a non-empty tenant under **v2
    only**, so the tenant is always inside the signature and relabelling it breaks verification. A v1
    attestation carrying a non-empty tenant — what the runtime minted before #835 step 3 — returns
    ``False``; there is no grace period and no toggle.

    ``tenant`` is **required** (keyword-only, no default): pass the attestation's own ``tenant``, or call
    :func:`verify_chain_head_attestation_message`, which takes every field — the tenant included — from
    the ``ChainHeadAttestation`` message itself. ``tenant=""`` is still a valid, explicit answer: it names
    the system partition and selects v1. There is deliberately no default, because a defaulted ``""``
    let a caller who dropped the argument verify the v1 signature alone and never look at the tenant the
    attestation carries on the wire, so a v1 attestation relabelled to a tenant came back ``True``.
    Omitting it raises ``TypeError``.
    """
    # An out-of-range integer is tampered input, not a caller bug, and this function's whole contract
    # is that tampered input returns ``False``. ``struct.pack`` raises ``struct.error`` on it, and the
    # recompute below sits OUTSIDE the try, so that error escaped a function documented to return
    # ``False`` on any tamper — a caller who wrote ``if not verify(...)`` got an exception instead of a
    # rejection, which is the difference between refusing an attestation and crashing on one.
    #
    # Checked here rather than by moving the recompute inside the try: that block ends in a blanket
    # ``except Exception: return False``, which would also swallow the ``TypeError`` a genuinely wrong
    # TYPE raises — turning a caller bug into a silent "unverified", the one outcome worse than the
    # crash. Comparison is the right instrument for exactly that reason: ``0 <= "5"`` still raises.
    #
    # (TypeScript's twin had the harsher version of this — ``DataView`` wrapped silently instead of
    # raising, so ``2**64 + 5`` and ``5`` reached one digest. Python's ``struct`` never aliased; only
    # the error's escape route was wrong. Same phase, different defect, and worth not conflating.)
    # Type first, then range, and the two are answered differently on purpose. A wrong TYPE is a
    # caller bug and raises; an out-of-RANGE integer is tampered input and returns ``False``.
    #
    # ``bool`` is excluded because it subclasses ``int``: ``0 <= True < 1 << 64`` is true, so a
    # comparison alone would digest ``attested_len=True`` as ``1`` — which TypeScript's ``uintSlot``
    # refuses outright, making it a cross-language divergence of exactly the kind this phase exists
    # to close. ``float`` is excluded for the same reason one slot along: ``5.0`` passed the range
    # comparison and then hit ``struct.pack``, which raised ``struct.error`` — a third answer, in a
    # function that should only ever give two.
    #
    # TYPES for every slot first, THEN ranges — not slot-by-slot. Interleaving them lets a tampered
    # value in an early slot short-circuit past a caller bug in a later one: with
    # ``attested_len=2**64`` and ``attested_at="7"`` this returned ``False``, reporting "did not
    # verify" about a call that never had a chance to. Tampered input would be masking exactly the
    # caller error this guard exists to surface, and only when both are present at once — the
    # combination nobody writes a test for.
    slots = (
        ("attested_len", attested_len, 64),
        ("attested_at", attested_at, 64),
        ("digest_schema", digest_schema, 32),
    )
    for name, value, _bits in slots:
        _require_int(name, value)
    # The two non-integer arguments belong in the same pass, for the same reason. Without them
    # ``attested_len=2**64`` with a str ``attested_head`` still returned ``False`` — the range check
    # answered first and the ``TypeError`` that ``_frame`` would have raised never happened. "Types
    # first" has to mean every type, or it is just a different interleaving.
    #
    # Through `_as_bytes`, NOT a bare isinstance. The first cut of this check wrote
    # `isinstance(attested_head, (bytes, bytearray, memoryview))`, which narrowed the argument from
    # any buffer-protocol object to those three: `array.array("B", ...)` verified `True` before and
    # raised after. `_as_bytes` is this module's one definition of "is this a byte sequence", it is
    # what `record_digest_v4` uses, and it also settles the `memoryview` itemsize trap its own
    # docstring describes — so a bare isinstance here would have left `record_digest_v4` and this
    # function disagreeing about what bytes are. Writing a second copy of a rule the module already
    # owns is the exact mistake this phase spent three verification rounds learning not to make, and
    # it was made again, here, in the fix for it.
    head = _as_bytes(attested_head)
    if head is None:
        raise TypeError(
            f"attested_head must be a byte sequence, not {type(attested_head).__name__}"
        )
    if not isinstance(issuer_aid, str):
        raise TypeError(f"issuer_aid must be a str, not {type(issuer_aid).__name__}")
    if not isinstance(tenant, str):
        raise TypeError(f"tenant must be a str, not {type(tenant).__name__}")
    # ``signature`` belongs in this pass too, and its absence was a hole in the rule rather than an
    # exemption from it. Every other argument answered a wrong TYPE with ``TypeError``; a wrong-typed
    # signature fell through to the blanket ``except`` below and came back ``False`` — and the slip
    # that produces it is the ordinary one, passing the hex STRING instead of the decoded bytes. A
    # caller who does that is told the attestation did not verify, and goes looking for a compromised
    # audit chain. A rule applied to five arguments out of six is a rule with a hole in the shape of
    # the sixth.
    if _as_bytes(signature) is None:
        raise TypeError(
            f"signature must be a byte sequence, not {type(signature).__name__} — hex and base64 "
            "are str, not bytes; decode at the boundary, where the encoding is visible"
        )
    for name, value, bits in slots:
        try:
            _uint_slot(name, value, bits)
        except ValueError:
            # Out of RANGE is tampered input, and this function's contract is that tampered input
            # returns ``False``. The ``TypeError`` `_uint_slot` raises for a wrong TYPE is left to
            # propagate on purpose — see above.
            return False
    try:
        pub = _aid_to_pubkey(issuer_aid)
    except Exception:
        return False

    def under(framing_tenant: str | None) -> bool:
        digest = _chain_head_attestation_digest(
            attested_len, head, attested_at, digest_schema, issuer_aid, framing_tenant
        )
        return _ed25519_verify_strict(pub, bytes(signature), digest)

    return under(tenant) if tenant else under(None)


def verify_chain_head_attestation_message(issuer_aid: str, attestation: Any) -> bool:
    """Verify a ``ChainHeadAttestation`` **message** (the ``seam.event.v1`` proto, or anything with its
    fields) against the PINNED ``issuer_aid``, taking every signed field — ``tenant`` included — from the
    artifact itself, so the framing is always the one its own tenant selects (seam-runtime #835 step 4).
    Prefer it to :func:`verify_chain_head_attestation` whenever you hold the message: the keyword form
    requires ``tenant`` too, but this one cannot be handed a tenant other than the artifact's.

    The attestation must also NAME the pinned issuer: one naming another AID returns ``False`` before
    any signature work (the pin is what makes the signature mean anything). Same contract otherwise —
    ``False`` on any tamper, ``TypeError`` on a wrong-typed field."""
    if not isinstance(issuer_aid, str):
        raise TypeError(f"issuer_aid must be a str, not {type(issuer_aid).__name__}")
    if attestation.issuer_aid != issuer_aid:
        return False
    return verify_chain_head_attestation(
        issuer_aid,
        attestation.attested_len,
        attestation.attested_head,
        attestation.attested_at,
        attestation.digest_schema,
        attestation.signature,
        tenant=attestation.tenant,
    )


# ── call_sig v4 (`seam-authorize-call-v4`, seam-runtime #2076, R5a) ───────────────────────────────
# v4 replaces v3 outright: no v3 path is kept (owner rule, 2026-11-28: no compatibility). It is the v3
# body under its own tag WITHOUT v3's retired `subject` slot, followed by two frames binding the
# recorded decision (`AuthorizeRequest.decision`). Spec: seam-runtime `docs/specs/authorize.v1.md`,
# "`call_sig` v4"; reference builder `seam_api::call_sig::call_sig_payload_v4`. Pinned by
# `conformance/call_sig_v4_payload_vector.json`, a byte-identical copy of the runtime's fixture,
# generated by an independent implementation.
CALL_SIG_V4_CONTEXT = b"seam-authorize-call-v4"


class CallSigDecision(_NamedTuple):
    """``AuthorizeRequest.decision`` as ``call_sig`` v4 signs it.

    ``outcome`` is signed as its UTF-8 bytes. ``data`` is never signed itself: the payload carries
    its raw 32-byte SHA-256. Validity (``outcome`` 1–64 bytes of ``[a-z0-9_.-]``, ``data`` at most
    65536 bytes) is the request builder's and the runtime's check, not the framing's.
    """

    outcome: str
    data: bytes = b""


def _frame(b: bytes) -> bytes:
    return struct.pack("<I", len(b)) + b


def call_sig_v4_payload(
    ticket: bytes,
    tool_input_digest: str,
    tool_name: str,
    agent_id: str,
    *,
    subjects: list[str] | tuple[str, ...] = (),
    client_request_id: str = "",
    session_id: str = "",
    features: dict[str, str] | None = None,
    decision: CallSigDecision | None = None,
) -> bytes:
    """The exact bytes :func:`call_sig_v4` signs:

    ``frame(context) || frame(ticket) || frame(tool_input_digest) || frame(tool_name) ||
    frame(agent_id) || frame(u32le(n)) || frame(subjects[i])... || frame(client_request_id) ||
    frame(session_id) || frame(u32le(m)) || (frame(key) || frame(value))... ||
    frame(outcome) || frame(data_digest)``

    ``frame(x) = u32le(len(x)) || x`` over UTF-8, lengths in BYTES. Note the counts are framed too.
    ``subjects`` are signed **in the order sent**: not deduped and not sorted, because the server
    verifies what is on the wire. ``features`` are signed **sorted by (key bytes, value bytes)**,
    because a protobuf map has no order on the wire. An absent optional field is the empty string.

    **Decision presence is the ``decision`` argument, never ``outcome == ""``.** ``None`` frames two
    empty frames; a :class:`CallSigDecision` frames its outcome and the 32-byte SHA-256 of its data,
    so a present decision is told apart from an absent one by the digest frame's length alone.

    Every argument must be the exact WIRE value of the ``AuthorizeRequest``. The runtime rebuilds
    this payload from the request it received, so any divergence is a rejected call.
    """
    feats = sorted(
        (k.encode("utf-8"), v.encode("utf-8")) for k, v in (features or {}).items()
    )
    if decision is None:
        tail = [_frame(b""), _frame(b"")]
    else:
        tail = [
            _frame(decision.outcome.encode("utf-8")),
            _frame(hashlib.sha256(bytes(decision.data)).digest()),
        ]
    parts = [
        _frame(CALL_SIG_V4_CONTEXT),
        _frame(ticket),
        _frame(tool_input_digest.encode("utf-8")),
        _frame(tool_name.encode("utf-8")),
        _frame(agent_id.encode("utf-8")),
        _frame(struct.pack("<I", len(subjects))),
        *(_frame(s.encode("utf-8")) for s in subjects),
        _frame(client_request_id.encode("utf-8")),
        _frame(session_id.encode("utf-8")),
        _frame(struct.pack("<I", len(feats))),
        *(_frame(k) + _frame(v) for k, v in feats),
        *tail,
    ]
    return b"".join(parts)


def call_sig_v4(
    agent_seed: bytes,
    ticket: bytes,
    digest: str,
    *,
    tool_name: str,
    agent_id: str,
    subjects: list[str] | tuple[str, ...],
    client_request_id: str,
    session_id: str,
    features: dict[str, str] | None,
    decision: CallSigDecision | None,
) -> bytes:
    """The v4 per-call proof-of-possession: Ed25519 by the agent key over :func:`call_sig_v4_payload`.

    Binding the digest, tool_name, agent_id and ticket stops a captured signature being re-pointed at
    another input, tool call, agent or ticket; the attribution fields stop it being replayed with a
    different subject set, session, client request id or feature set while the ticket is live; and the
    decision frames stop a recorded decision being swapped, added or stripped. Every field is
    keyword-only with no default: a defaulted field is a silent mismatch the server reports as a bad
    ticket.
    """
    return Ed25519PrivateKey.from_private_bytes(agent_seed).sign(
        call_sig_v4_payload(
            ticket,
            digest,
            tool_name,
            agent_id,
            subjects=subjects,
            client_request_id=client_request_id,
            session_id=session_id,
            features=features,
            decision=decision,
        )
    )


# ── Enrolment proof-of-possession (`seam-enroll-pop-v2`, seam-runtime #1157 / #1164 / #1687, SDK #205) ──
# `EnrollTenantRequest.pop` is the subject AID's own consent to ONE enrolment: an Ed25519 signature, by
# the key the AID embeds, over the tenant, namespace and (for a `voter`) participant it is being bound to. Without it a tenant-scoped
# operator could enrol any AID it has merely seen. Pinned by `conformance/enroll_pop_v2_payload_vector.json`,
# generated by an independent implementation. `EnrollProof` is a NamedTuple, not a dataclass:
# `scripts/` and the import-light tests load this file standalone by path, outside `sys.modules`, and
# `@dataclass` looks its own module up there.

#: v2 (#1687) adds the framed ``participant_id``; v1 is gone (runtime 0.87.0 refuses it).
ENROLL_POP_V2_CONTEXT = b"seam-enroll-pop-v2"
ENROLL_POP_NONCE_MAX_LEN = 128
_ENROLL_POP_NONCE_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"
)


def validate_enroll_pop_nonce(nonce: str) -> str:
    """Refuse a nonce the runtime would refuse: 1..=128 characters of ``[A-Za-z0-9_-]``. Returns it
    unchanged. Raises :class:`TypeError` for a non-``str`` and :class:`ValueError` otherwise, naming the
    rule, so the mistake surfaces at the client instead of as a server-side ``INVALID_ARGUMENT``."""
    if not isinstance(nonce, str):
        raise TypeError(f"enrol pop nonce must be a str, got {type(nonce).__name__}")
    if not 1 <= len(nonce) <= ENROLL_POP_NONCE_MAX_LEN:
        raise ValueError(
            f"enrol pop nonce must be 1..={ENROLL_POP_NONCE_MAX_LEN} characters, got {len(nonce)}"
        )
    if not set(nonce) <= _ENROLL_POP_NONCE_CHARS:
        raise ValueError("enrol pop nonce must use only [A-Za-z0-9_-]")
    return nonce


def new_enroll_pop_nonce() -> str:
    """A fresh nonce: 16 random bytes as unpadded base64url — 22 characters, inside the contract."""
    import secrets

    return _b64url_nopad(secrets.token_bytes(16))


def enroll_pop_payload(
    subject_aid: str,
    tenant: str,
    namespace: str,
    issued_at_ms: int,
    nonce: str,
    participant_id: str = "",
) -> bytes:
    """The exact bytes an enrolment proof signs:

    ``frame("seam-enroll-pop-v2") || frame(subject_aid) || frame(tenant) || frame(namespace) ||
    frame(participant_id) || frame(u64le(issued_at_ms)) || frame(nonce)``, with ``frame(x) = u32le(len(x)) || x`` over UTF-8,
    lengths in BYTES. ``issued_at_ms`` is Unix epoch MILLISECONDS as 8 raw little-endian bytes, not
    ASCII decimal. ``participant_id`` is the participant a ``voter`` enrolment binds and ``""`` for
    every other kind. Every argument must be exactly what goes on the wire: the runtime rebuilds this
    payload from the request it received."""
    return b"".join(
        (
            _frame(ENROLL_POP_V2_CONTEXT),
            _frame(subject_aid.encode("utf-8")),
            _frame(tenant.encode("utf-8")),
            _frame(namespace.encode("utf-8")),
            _frame(participant_id.encode("utf-8")),
            _frame(struct.pack("<Q", _uint_slot("issued_at_ms", issued_at_ms, 64))),
            _frame(nonce.encode("utf-8")),
        )
    )


class EnrollProof(_NamedTuple):
    """The parts of ``EnrollTenantRequest.pop`` (``EnrollPop``), produced by the AGENT being enrolled
    and handed to the operator who calls ``SeamAdminClient.enroll_tenant(..., pop=proof)``.

    ``signature`` is the RAW 64-byte Ed25519 signature, as the gRPC ``bytes`` field carries it;
    :meth:`to_rest` gives the ``POST /v1/tenants`` form, where it is unpadded base64url. The runtime
    accepts a proof at most 5 minutes old and at most 60 s in the future, so produce it just before
    the enrolment call."""

    issued_at_ms: int
    nonce: str
    signature: bytes

    @property
    def signature_b64url(self) -> str:
        return _b64url_nopad(self.signature)

    def to_rest(self) -> dict:
        """The REST body's ``pop`` object."""
        return {
            "issued_at_ms": self.issued_at_ms,
            "nonce": self.nonce,
            "signature": self.signature_b64url,
        }


def enroll_pop(
    agent_seed: bytes,
    tenant: str,
    namespace: str,
    *,
    issued_at_ms: int,
    nonce: str,
    participant_id: str = "",
) -> EnrollProof:
    """Sign an enrolment proof with the agent's own key. The subject AID is DERIVED from the seed —
    a proof can only ever speak for the key that signs it — and the nonce is validated first, since a
    proof the runtime will refuse is not worth producing. Prefer :meth:`seam_sdk.Agent.enrolment_proof`,
    which defaults ``issued_at_ms`` to now and ``nonce`` to a fresh random one."""
    validate_enroll_pop_nonce(nonce)
    sk = Ed25519PrivateKey.from_private_bytes(agent_seed)
    subject_aid = aid_from_pubkey(sk.public_key().public_bytes_raw())
    payload = enroll_pop_payload(
        subject_aid, tenant, namespace, issued_at_ms, nonce, participant_id
    )
    return EnrollProof(
        issued_at_ms=issued_at_ms, nonce=nonce, signature=sk.sign(payload)
    )


def verify_enroll_pop(
    subject_aid: str,
    tenant: str,
    namespace: str,
    issued_at_ms: int,
    nonce: str,
    signature: bytes,
    participant_id: str = "",
) -> bool:
    """``True`` iff ``signature`` is ``subject_aid``'s signature (Ed25519 or P-256, by the AID) over
    :func:`enroll_pop_payload` of these exact fields. The untagged ``aid:pubkey:<id>`` is ``False``: a key is
    enrolled in its full form only. Freshness is the runtime's call, on its clock."""
    try:
        return _canonical_aid(
            subject_aid
        ) == subject_aid and person_decision_signature_ok(
            subject_aid,
            enroll_pop_payload(
                subject_aid, tenant, namespace, issued_at_ms, nonce, participant_id
            ),
            signature,
        )
    except Exception:
        return False


# ── Voter proof-of-possession (`seam-voter-pop-v1`, seam-runtime #1687) ────────────────────────────
# Every binding vote, ballot and objection carries a proof signed by the voter's OWN enrolled `voter`
# key (never the caller's transport key), over the session's open identity, the decision content and
# the exact entry the runtime will seal. Normative: seam-runtime `docs/specs/voter-verification.v1.md`.
# Pinned by `conformance/voter_pop_v1_payload_vector.json` (generated by an independent implementation).

VOTER_POP_V1_DOMAIN = b"seam-voter-pop-v1"
VOTE_CONTENT_V1_DOMAIN = b"seam-vote-content-v1"
#: Version 2 also covers the case and the unit that the call states, through their statement digest.
VOTE_CONTENT_V2_DOMAIN = b"seam-vote-content-v2"
VOTE_STATEMENT_V1_DOMAIN = b"seam-vote-statement-v1"
#: The proof lifetime and clock skew the runtime enforces: ``expires_at - issued_at <= 15 min``,
#: ``issued_at <= now + 60 s``, ``now <= expires_at``.
VOTER_POP_MAX_LIFETIME_MS = 15 * 60 * 1000
VOTER_POP_MAX_SKEW_MS = 60 * 1000
#: A sensible default lifetime for a freshly signed proof (5 minutes).
VOTER_POP_DEFAULT_LIFETIME_MS = 5 * 60 * 1000


class VoterPopTarget(_NamedTuple):
    """Where a vote is cast: the runtime (``issuer`` AID from ``GET /v1/trust/issuer-aid`` and
    ``audience``, default ``seam-runtime``) and the session's ``tenant``/``namespace`` and open identity
    (``session_id``, ``opened_at_millis`` = ``SessionStep.opened_at_millis`` from the open; ``0`` on the
    one-shot ``RunDecision`` path)."""

    issuer: str
    tenant: str
    namespace: str
    session_id: str
    opened_at_millis: int = 0
    audience: str = "seam-runtime"


class VoterPop(_NamedTuple):
    """A signed voter proof: the parts of ``VoterProof.pop``. ``signature`` is the raw 64 bytes."""

    voter_aid: str
    issued_at_ms: int
    expires_at_ms: int
    signature: bytes

    def to_pb(self, pb_module: Any):
        """The generated ``VoterProof`` message (``VoterProof{pop: VoterPop{...}}``) of ``pb_module``
        (``seam_sdk._gen.seam.api.v1.seam_pb2``; passed in because this module imports no stubs)."""
        return pb_module.VoterProof(
            pop=pb_module.VoterPop(
                voter_aid=self.voter_aid,
                issued_at_ms=self.issued_at_ms,
                expires_at_ms=self.expires_at_ms,
                signature=self.signature,
            )
        )

    def to_rest(self) -> dict:
        """The REST/JSON ``proof`` object: ``{"pop": {..., "signature": <unpadded base64url>}}``."""
        return {
            "pop": {
                "voter_aid": self.voter_aid,
                "issued_at_ms": self.issued_at_ms,
                "expires_at_ms": self.expires_at_ms,
                "signature": _b64url_nopad(self.signature),
            }
        }


def _ctx_pair(c) -> tuple[str, str]:
    if isinstance(c, (tuple, list)) and len(c) == 2:
        return c[0], c[1] or ""
    return c["ctx_ref"], c.get("content_hash") or ""


def _count_frame(n: int) -> bytes:
    return _frame(struct.pack("<I", _uint_slot("count", n, 32)))


def vote_content_digest(
    mode: str,
    proposal_id: str,
    content: str,
    participants=(),
    on_behalf_of=(),
    context=(),
    features=(),
    policy=None,
    *,
    gate_case=None,
    unit=None,
) -> bytes:
    """What the vote is about (32 raw bytes). The runtime derives this from its own session state and never
    accepts it from a client; this is the same function, so a voter can compute what it signs.

    ``gate_case`` and ``unit`` are what the call states (:func:`vote_statement_digest` says in which forms):
    the one-shot request itself, or the session's open. With one of them stated the digest is
    ``seam-vote-content-v2``, which covers both; with neither it is ``seam-vote-content-v1``. The call fixes
    the version, so give here exactly what the call states: a vote for one case does not count for another. The runtime
    refuses a digest that is not the call's own as ``voter_proof_invalid``
    (:class:`~seam_sdk.PermissionDeniedError`), and so does a runtime that does not check version 2 yet
    (COMPATIBILITY.md).

    ``mode`` is the session's canonical mode id (``macp.mode.decision.v1`` / ``macp.mode.quorum.v1``;
    always decision on the one-shot path). ``proposal_id`` is the vote's/objection's proposal, or the
    ballot's ``request_id`` (``"p1"`` one-shot). ``content`` is the accepted proposal's ``option`` (vote,
    objection), the approval request's ``action`` (ballot), or ``votes[0].value`` (one-shot).
    ``participants`` and ``on_behalf_of`` are as opened, in request order. ``context`` is the sealed
    context provenance in sealed order: ``(ctx_ref, content_hash)`` pairs or mappings with those keys,
    ``content_hash`` ``""`` when the binding carries none.

    ``features`` is the one-shot ``RunDecisionRequest.features`` (a mapping or ``(key, value)`` pairs;
    framed sorted by UTF-8 key bytes, a repeated key refused, never deduplicated); a session vote has
    none. ``policy`` is the session's ``SessionStep.vote_policy`` from open (a generated ``VotePolicyRef``,
    a mapping with ``policy_version`` and ``rules_digest`` / ``rules_digest_hex``, or a pair), framed
    ``0x01‖F(policy_version)‖F(rules_digest)``; ``None`` frames ``0x00`` (the one-shot: server-resolved)."""
    statement = (
        None
        if gate_case is None and unit is None
        else vote_statement_digest(gate_case, unit)
    )
    return _vote_content(
        mode,
        proposal_id,
        content,
        participants,
        on_behalf_of,
        context,
        features,
        policy,
        statement,
    )


def vote_statement_digest(gate_case=None, unit=None) -> bytes:
    """``seam-vote-statement-v1``: the 32-byte digest of the case and the unit a call states.

    ``gate_case`` is a :class:`seam_sdk.GateCase`, a generated ``GateCase`` or a ``(domain, case_json)``
    pair. The bytes of ``case_json`` count as sent: they are not parsed, so voter and caller need the same
    bytes. An empty case is there and is not ``None``. ``unit`` is a :class:`seam_sdk.GateUnit`, a generated
    ``GateUnit`` or a mapping with ``business_event_id`` or ``unit_ref``. Refuses (``ValueError``) a call
    that states neither, which has no statement digest, and a unit without exactly one member."""
    if gate_case is None and unit is None:
        raise ValueError("neither a case nor a unit is stated: no statement digest")
    out = [_frame(VOTE_STATEMENT_V1_DOMAIN)]
    if gate_case is None:
        out.append(b"\x00")
    else:
        domain, case_json = (
            gate_case
            if isinstance(gate_case, (tuple, list))
            else (gate_case.domain, gate_case.case_json)
        )
        if not isinstance(case_json, (bytes, bytearray, memoryview)):
            raise TypeError("case_json must be the bytes that are sent")
        out += [b"\x01", _frame(domain.encode()), _frame(bytes(case_json))]
    if unit is None:
        out.append(b"\x00")
    else:
        event, ref = _unit_members(unit)
        if (event is None) == (ref is None):
            raise ValueError("a unit is exactly one of business_event_id or unit_ref")
        out += (
            [b"\x01", _frame(event.encode())]
            if event is not None
            else [b"\x02", _frame(ref.encode())]
        )
    return hashlib.sha256(b"".join(out)).digest()


def _unit_members(unit) -> tuple[Optional[str], Optional[str]]:
    if hasattr(unit, "WhichOneof"):  # a generated GateUnit reads an unset member as ""
        which = unit.WhichOneof("unit")
        return tuple(
            getattr(unit, k) if which == k else None
            for k in ("business_event_id", "unit_ref")
        )
    if hasattr(unit, "get"):
        return unit.get("business_event_id"), unit.get("unit_ref")
    return unit.business_event_id, unit.unit_ref


def _vote_content(
    mode,
    proposal_id,
    content,
    participants,
    on_behalf_of,
    context,
    features,
    policy,
    statement: Optional[bytes],
) -> bytes:
    """:func:`vote_content_digest` over a statement digest (version 2) or ``None`` (version 1)."""
    participants = list(participants)
    on_behalf_of = list(on_behalf_of)
    ctx = [_ctx_pair(c) for c in context]
    out = [
        _frame(VOTE_CONTENT_V1_DOMAIN if statement is None else VOTE_CONTENT_V2_DOMAIN),
        _frame(mode.encode()),
        _frame(proposal_id.encode()),
        _frame(content.encode()),
        _count_frame(len(participants)),
        *(_frame(p.encode()) for p in participants),
        _count_frame(len(on_behalf_of)),
        *(_frame(o.encode()) for o in on_behalf_of),
        _count_frame(len(ctx)),
    ]
    for ref, h in ctx:
        out += [_frame(ref.encode()), _frame(h.encode())]
    feats = _canonical_features(features)
    out.append(_count_frame(len(feats)))
    for k, v in feats:
        out += [_frame(k), _frame(v)]
    out.append(_vote_policy_slot(policy))
    if statement is not None:
        out.append(statement)
    return hashlib.sha256(b"".join(out)).digest()


def _canonical_features(features) -> list[tuple[bytes, bytes]]:
    pairs = list(features.items()) if hasattr(features, "items") else list(features)
    out: list[tuple[bytes, bytes]] = []
    for pair in pairs:
        k, v = pair
        if not isinstance(k, str) or not isinstance(v, str):
            raise TypeError(f"a feature is a (str, str) pair, not {pair!r}")
        out.append((k.encode(), v.encode()))
    out.sort(key=lambda kv: kv[0])
    for a, b in zip(out, out[1:]):
        if a[0] == b[0]:
            raise ValueError(
                f"feature key {a[0].decode()!r} is given twice (refused, never deduplicated)"
            )
    return out


def _vote_policy_slot(policy) -> bytes:
    if policy is None:
        return b"\x00"
    if hasattr(policy, "policy_version") and hasattr(policy, "rules_digest"):
        version, digest = policy.policy_version, bytes(policy.rules_digest)
    elif hasattr(policy, "get"):
        version = policy["policy_version"]
        digest = (
            bytes.fromhex(policy["rules_digest_hex"])
            if "rules_digest_hex" in policy
            else bytes(policy["rules_digest"])
        )
    else:
        version, digest = policy
        digest = bytes(digest)
    if not isinstance(version, str):
        raise TypeError("policy_version must be a str")
    if len(digest) != 32:
        raise ValueError(f"rules_digest must be 32 bytes, got {len(digest)}")
    return b"\x01" + _frame(version.encode()) + _frame(digest)


def vote_entry_bytes(
    kind: str,
    participant: str,
    proposal_id: str,
    value: str,
    reason: str = "",
    *,
    confidence: float | None = None,
    rationale_ref: str | None = None,
) -> bytes:
    """The frozen ``entry_bytes`` a voter signs: the entry the runtime will seal, framed on its own
    (``F(x) = be64(len) || x``). ``kind`` is ``vote``, ``ballot`` or ``objection``; ``participant`` is the
    voter (objector); ``proposal_id`` is the ballot's ``request_id`` for a ballot; ``value`` is the vote
    value, ballot choice, or objection severity (``""`` when omitted); ``reason`` as sealed. A stated
    ``-0.0`` confidence folds to ``+0.0``. Frozen: an explanation-digest bump never changes it."""
    import math

    if kind not in EXPLANATION_KINDS:
        raise ValueError(f"unknown explanation kind {kind!r}")
    out = [
        _be64_frame(kind.encode()),
        _be64_frame(participant.encode()),
        _be64_frame(proposal_id.encode()),
        _be64_frame(value.encode()),
        _be64_frame(reason.encode()),
    ]
    if confidence is None:
        out.append(b"\x00")
    else:
        c = float(confidence)
        if not math.isfinite(c):
            raise ValueError(f"non-finite confidence {confidence!r}")
        out.append(b"\x01" + struct.pack(">d", c + 0.0))  # -0.0 + 0.0 == +0.0
    out.append(
        b"\x00"
        if rationale_ref is None
        else b"\x01" + _be64_frame(rationale_ref.encode())
    )
    return b"".join(out)


def _entry_bytes_of(entry) -> bytes:
    """:func:`vote_entry_bytes` of an explanation-entry mapping, or the bytes themselves."""
    if isinstance(entry, (bytes, bytearray)):
        return bytes(entry)
    return vote_entry_bytes(
        entry["kind"],
        entry["participant"],
        entry["proposal_id"],
        entry["value"],
        entry.get("reason", ""),
        confidence=entry.get("confidence"),
        rationale_ref=entry.get("rationale_ref"),
    )


def voter_pop_payload(
    target: VoterPopTarget,
    voter_aid: str,
    content_digest: bytes,
    issued_at_ms: int,
    expires_at_ms: int,
    entry_bytes: bytes,
) -> bytes:
    """The exact bytes a voter proof signs (``framed(x) = u32le(len) || x``)::

    framed("seam-voter-pop-v1") || framed(issuer) || framed(audience) || framed(tenant)
    || framed(namespace) || framed(session_id) || framed(u64le(opened_at_millis)) || framed(voter_aid)
    || framed(content_digest[32]) || framed(u64le(issued_at_ms)) || framed(u64le(expires_at_ms))
    || framed(entry_bytes)
    """
    if len(content_digest) != 32:
        raise ValueError(f"content_digest must be 32 bytes, got {len(content_digest)}")
    u64 = lambda name, v: _frame(struct.pack("<Q", _uint_slot(name, v, 64)))  # noqa: E731
    return b"".join(
        (
            _frame(VOTER_POP_V1_DOMAIN),
            _frame(target.issuer.encode()),
            _frame(target.audience.encode()),
            _frame(target.tenant.encode()),
            _frame(target.namespace.encode()),
            _frame(target.session_id.encode()),
            u64("opened_at_millis", target.opened_at_millis),
            _frame(voter_aid.encode()),
            _frame(bytes(content_digest)),
            u64("issued_at_ms", issued_at_ms),
            u64("expires_at_ms", expires_at_ms),
            _frame(bytes(entry_bytes)),
        )
    )


def sign_voter_pop(
    voter_seed: bytes,
    target: VoterPopTarget,
    content_digest: bytes,
    entry,
    *,
    issued_at_ms: int | None = None,
    expires_at_ms: int | None = None,
) -> VoterPop:
    """Sign a ``seam-voter-pop-v1`` proof with the voter's OWN enrolled ``voter`` key (Ed25519 seed).

    ``entry`` is the entry the runtime will seal: a mapping (``kind``, ``participant``, ``proposal_id``,
    ``value``, ``reason``, optional ``confidence``/``rationale_ref``) or :func:`vote_entry_bytes` output.
    ``issued_at_ms`` defaults to now and ``expires_at_ms`` to five minutes later. The window is checked
    here against the runtime's rule (``issued <= expires``, ``expires - issued <= 15 min``) so a proof the
    runtime must refuse is never produced. The voter AID is DERIVED from the seed."""
    issued = int(time.time() * 1000) if issued_at_ms is None else issued_at_ms
    expires = (
        issued + VOTER_POP_DEFAULT_LIFETIME_MS
        if expires_at_ms is None
        else expires_at_ms
    )
    if not issued <= expires or expires - issued > VOTER_POP_MAX_LIFETIME_MS:
        raise ValueError(
            "voter proof window must satisfy issued_at_ms <= expires_at_ms <= issued_at_ms + 15 min"
        )
    sk = Ed25519PrivateKey.from_private_bytes(voter_seed)
    voter_aid = aid_from_pubkey(sk.public_key().public_bytes_raw())
    payload = voter_pop_payload(
        target, voter_aid, content_digest, issued, expires, _entry_bytes_of(entry)
    )
    return VoterPop(voter_aid, issued, expires, sk.sign(payload))


def verify_voter_pop(
    target: VoterPopTarget,
    voter_aid: str,
    content_digest: bytes,
    issued_at_ms: int,
    expires_at_ms: int,
    entry,
    signature: bytes,
) -> bool:
    """``True`` iff ``signature`` is ``voter_aid``'s over :func:`voter_pop_payload`: Ed25519 or P-256, by the
    AID, under the same strict rule as a person's decision (:func:`person_decision_signature_ok`).
    The binding only; the window is the caller's to check (see :func:`verify_voter_record`)."""
    try:
        return person_decision_signature_ok(
            voter_aid,
            voter_pop_payload(
                target,
                voter_aid,
                content_digest,
                issued_at_ms,
                expires_at_ms,
                _entry_bytes_of(entry),
            ),
            signature,
        )
    except Exception:
        return False


def _voter_record_failure(entry) -> Optional[str]:
    """Why one sealed entry's voter record does not re-check offline, or ``None`` when it does. The names
    are the runtime's ``VoterRecordFailure`` variants: ``Missing``, ``UnsupportedMethod``, ``Malformed``
    (the window does not hold at ``accepted_at_ms``, or a POP carries a certificate) and ``BadSignature``.

    The kind branch (person-decision.v1): a ``person_decision`` entry is signed under
    ``seam-person-decision-v1`` (its own framing, over the participant and reason as sealed) and holds
    under the frozen offline rule with no maximum lifetime; ``vote``, ``ballot`` and ``objection`` keep
    ``seam-voter-pop-v1`` and its 15-minute window."""
    vv = entry.get("voter_verification")
    if vv is None:
        return "Missing"
    if vv.get("method") != "pop":
        return "UnsupportedMethod"
    try:
        issued, expires = int(vv["issued_at_ms"]), int(vv["expires_at_ms"])
        accepted = int(vv["accepted_at_ms"])
        cert = _vv_bytes(vv, "signer_certificate")
        if entry["kind"] == PERSON_DECISION_KIND:
            if cert or not person_decision_offline_window_holds(
                issued, expires, accepted
            ):
                return "Malformed"
            signed = person_decision_signed(
                vv["issuer"],
                vv["audience"],
                vv["principal"],
                entry["participant"],
                _vv_bytes(vv, "content_digest"),
                issued,
                expires,
                entry.get("reason", ""),
            )
            ok = person_decision_signature_ok(
                vv["principal"], signed, _vv_bytes(vv, "signature")
            )
            return None if ok else "BadSignature"
        if cert or not (
            issued <= expires
            and expires - issued <= VOTER_POP_MAX_LIFETIME_MS
            and issued <= accepted + VOTER_POP_MAX_SKEW_MS
            and accepted <= expires
        ):
            return "Malformed"
        target = VoterPopTarget(
            issuer=vv["issuer"],
            tenant=vv["tenant"],
            namespace=vv["namespace"],
            session_id=vv["session_id"],
            opened_at_millis=int(vv["opened_at_millis"]),
            audience=vv["audience"],
        )
        ok = verify_voter_pop(
            target,
            vv["principal"],
            _vv_bytes(vv, "content_digest"),
            issued,
            expires,
            entry,
            _vv_bytes(vv, "signature"),
        )
        return None if ok else "BadSignature"
    except Exception:
        return "BadSignature"


def verify_voter_record(entry) -> bool:
    """Re-check one sealed entry's ``voter_verification`` offline, from the record alone: rebuild the
    signed input from the record's own addressing fields and the entry, check the window at
    ``accepted_at_ms``, and verify the signature with the key ``principal`` embeds. ``False`` for a
    missing record, a non-``pop`` method, or anything that does not verify.

    Branches on the entry's kind: a ``person_decision`` entry is re-checked under
    ``seam-person-decision-v1`` (Ed25519 or P-256 by the AID, the offline rule with no maximum lifetime);
    every other kind under ``seam-voter-pop-v1``. Whether a person decision's ``content_digest`` is this
    record's is the reader rule's (:func:`seam_sdk.check_person_route`), not this check's."""
    return _voter_record_failure(entry) is None


def _commitment_voters_failure(
    entries,
    issuer: str,
    decision: tuple[str, str] | None,
    person_reader: bool,
    *,
    bind_person_to_decision: bool = True,
) -> Optional[str]:
    """The first failure of :func:`verify_commitment_voters`, named as the runtime's
    ``CommitmentVoterFailure`` (``PersonDecisionUnchecked``, ``UnexpectedRecord``, ``WrongIssuer``,
    ``MixedSession``, ``WrongDecision``, ``KeyInTwoSpellings``) or its record failure (:func:`_voter_record_failure`), or
    ``KeyOfTwoParticipants``, or ``None``. ``bind_person_to_decision=False`` leaves a ``person_decision`` record's decision check to
    the reader rule, which names it ``person_decision_content_mismatch``."""
    addressing = None
    keys: dict[str, tuple[str, str]] = {}
    for e in entries:
        kind = e["kind"]
        if kind == PERSON_DECISION_KIND and not person_reader:
            return "PersonDecisionUnchecked"
        vv = e.get("voter_verification")
        binds = kind in VOTER_VERIFIED_KINDS or kind == PERSON_DECISION_KIND
        if vv is None:
            if binds:
                return "Missing"
            continue
        if not binds:
            return "UnexpectedRecord"
        if vv.get("issuer") != issuer:
            return "WrongIssuer"
        a = (
            vv.get("tenant"),
            vv.get("namespace"),
            vv.get("session_id"),
            vv.get("opened_at_millis"),
            vv.get("audience"),
        )
        if addressing is None:
            addressing = a
        elif a != addressing:
            return "MixedSession"
        if (
            decision is not None
            and (kind != PERSON_DECISION_KIND or bind_person_to_decision)
            and (a[0], a[2]) != tuple(decision)
        ):
            return "WrongDecision"
        failure = _voter_record_failure(e)
        if failure is not None:
            return failure
        aid, who = vv["principal"], e["participant"]
        spelling, participant = keys.setdefault(_canonical_aid(aid), (aid, who))
        if spelling != aid:
            return "KeyInTwoSpellings"
        if participant != who:
            return "KeyOfTwoParticipants"
    return None


def verify_commitment_voters(
    entries,
    issuer: str,
    decision: tuple[str, str] | None = None,
    *,
    person_reader: bool = False,
) -> bool:
    """The commitment-level voter check every verifier runs (``voter-verification.v1.md`` §The sealed
    record). ``True`` iff: every ``vote``, ``ballot``, ``objection`` and ``person_decision`` carries a
    record and no ``evaluation`` or ``proposal`` does; every record's ``issuer`` is ``issuer`` (the one the
    verifier pinned); all records share one ``(tenant, namespace, session_id, opened_at_millis,
    audience)``; when ``decision`` = ``(tenant, session_id)`` is known, that is the records' own; each
    record re-checks (:func:`verify_voter_record`, which branches on the kind); and no key counts as two
    voters: one key has one spelling and one participant, compared by the key and not by its text alone
    (one participant may sign several entries with one key). An explanation with no
    voter-kind entries passes. ``content_digest`` is not re-derived: what it covers is not in the
    commitment.

    **Fail closed on a person's decision.** A ``person_decision`` entry is refused unless
    ``person_reader=True``: only person-decision.v1's reader rule (:func:`seam_sdk.check_person_route`)
    rebuilds its ``content_digest``, and without it the entry would verify on any record. A caller that
    passes ``person_reader=True`` MUST also run that rule under the decision id the record is bound to
    (:func:`seam_sdk.verify_commitment_proof` does both)."""
    return _commitment_voters_failure(entries, issuer, decision, person_reader) is None


# ── context_digest (wire tag 11) — seam.audit.context-provenance.v4 ─────────────────────────────────

#: Domain tag of the v4 context-provenance sub-digest (wire tag 11). ``.v4`` is the only formula:
#: ``.v1``-``.v3`` are not dispatched (``seam-event.v1.md`` §"Sub-digest domain tags").
CONTEXT_PROVENANCE_DOMAIN_V4 = b"seam.audit.context-provenance.v4"
#: The closed, PascalCase ``receipt_key_status`` vocabulary (``ContextBinding`` tag 14). ACDP's own JSON
#: form is lowercase; Seam seals the variant name, so ``"historical"`` is refused, not case-folded.
RECEIPT_KEY_STATUSES = ("Current", "Historical")


class ContextProvenanceError(ValueError):
    """A binding cannot enter the ``context-provenance.v4`` preimage — refused **before** hashing.

    Raised when ``receipt_key_status`` and ``receipt_hash`` are not paired (the spec requires the first
    to be present *exactly when* the second is) or when ``receipt_key_status`` is outside
    :data:`RECEIPT_KEY_STATUSES`. The runtime refuses such a record at seal, so one reaching a verifier
    was not produced by an honest seal: hashing it as given would hand back a digest for a record that
    cannot exist. ``index`` is the binding's position in stored order; ``field`` names the slot.
    Subclasses ``ValueError`` so an existing ``except ValueError`` keeps catching it.
    """

    def __init__(self, message: str, index: int, field: str) -> None:
        super().__init__(message)
        #: The binding's 0-based position in stored order.
        self.index = index
        #: The slot refused: ``receipt_key_status``.
        self.field = field


_CTX_TEXT = ("ctx_ref", "fidelity", "classification")
_CTX_OPT_TAIL = (
    "content_hash",
    "receipt_hash",
    "key_status",
    "resolved_status",
    "receipt_key_status",
)


def _ctx_get(binding: object, name: str, optional: bool) -> object:
    """A slot from a mapping (spec field names) or a ``pb.ContextBinding``. On the message an unset
    ``optional`` field reads as ``None`` through ``HasField`` — never as the proto default ``""``,
    which would frame an absent slot as present-and-empty."""
    if isinstance(binding, dict):
        return binding.get(name) if optional else binding[name]
    if optional and name != "derived_from":  # repeated: no presence bit
        return getattr(binding, name) if binding.HasField(name) else None  # type: ignore[attr-defined]
    return getattr(binding, name)


def context_digest_v4(bindings) -> bytes:
    """``context_digest`` (wire tag 11) — ``seam.audit.context-provenance.v4``.

    Transcribed from ``seam-event.v1.md`` §"context_digest"::

        SHA256( frame(domain) ‖ le32(len(bindings))
              ‖ per binding, STORED order:
                    frame(ctx_ref) ‖ frame(fidelity) ‖ frame(classification)
                  ‖ opt(lineage_id) ‖ frame(le32(version))
                  ‖ le32(len(derived_from)) ‖ frame(each)
                  ‖ opt(content_hash) ‖ opt(receipt_hash) ‖ opt(key_status) ‖ opt(resolved_status)
                  ‖ opt(receipt_key_status) )

    ``bindings`` is a list of ``pb.ContextBinding`` or of dicts keyed by the spec's field names. Stored
    order is hashed as given: nothing is sorted or de-duplicated, and no string is case-folded —
    ``key_status``/``receipt_key_status`` are closed PascalCase and ``resolved_status`` is open
    lowercase, all byte-identical to the preimage. ``retraction`` and the revocation pair are not in
    the preimage.

    Raises :class:`ContextProvenanceError` on an unpaired ``receipt_key_status``/``receipt_hash`` or an
    out-of-vocabulary ``receipt_key_status``; every binding is checked before any byte is hashed.
    """
    if isinstance(bindings, (str, bytes, dict)):
        raise TypeError(
            "bindings must be a list of ContextBinding (or dicts), not a single value"
        )
    rows = []
    for i, bd in enumerate(bindings):
        text = [
            _rd_text(f"bindings[{i}].{n}", _ctx_get(bd, n, False), False)
            for n in _CTX_TEXT
        ]
        lineage = _rd_text(
            f"bindings[{i}].lineage_id", _ctx_get(bd, "lineage_id", True), True
        )
        version = _uint_slot(
            f"bindings[{i}].version", _ctx_get(bd, "version", False), 32
        )
        derived = _ctx_get(bd, "derived_from", True)
        derived = [] if derived is None else list(derived)
        derived = [
            _rd_text(f"bindings[{i}].derived_from[{j}]", d, False)
            for j, d in enumerate(derived)
        ]
        tail = [
            _rd_text(f"bindings[{i}].{n}", _ctx_get(bd, n, True), True)
            for n in _CTX_OPT_TAIL
        ]
        receipt_hash, receipt_key_status = tail[1], tail[4]
        if (receipt_key_status is None) != (receipt_hash is None):
            raise ContextProvenanceError(
                f"bindings[{i}]: receipt_key_status is present exactly when receipt_hash is, and here "
                f"{'receipt_hash' if receipt_key_status is None else 'receipt_key_status'} stands "
                f"alone. The runtime refuses this at seal; refuse it rather than hash it.",
                i,
                "receipt_key_status",
            )
        if (
            receipt_key_status is not None
            and receipt_key_status not in RECEIPT_KEY_STATUSES
        ):
            raise ContextProvenanceError(
                f"bindings[{i}]: receipt_key_status {receipt_key_status!r} is outside the closed "
                f"vocabulary {RECEIPT_KEY_STATUSES} (PascalCase; ACDP's lowercase form is not it)",
                i,
                "receipt_key_status",
            )
        rows.append((text, lineage, version, derived, tail))
    pre = _frame(CONTEXT_PROVENANCE_DOMAIN_V4) + struct.pack("<I", len(rows))
    for text, lineage, version, derived, tail in rows:
        for t in text:
            pre += _frame(_rd_enc(t))
        pre += _rd_opt_text(lineage) + _frame(struct.pack("<I", version))
        pre += struct.pack("<I", len(derived))
        for d in derived:
            pre += _frame(_rd_enc(d))
        for t in tail:
            pre += _rd_opt_text(t)
    return hashlib.sha256(pre).digest()


# ── option selection (`seam.selection.weighted_plurality` v1, runtime 0.90.0) ───────────────────────
#
# Written from seam-runtime ``docs/specs/selection-rule.v1.md`` and pinned by
# ``conformance/selection_rule_v1_vectors.json``. Kept in this file (re-exported by
# :mod:`seam_sdk.selection`) because ``verify_tct`` needs it and this module must stay loadable as a single
# file (``tests/test_errors_is_import_light.py``).

#: The domain tag of v5 field 9.
SELECTION_DIGEST_DOMAIN = b"seam-selection-digest:v1"
#: The same for a block of layout 2, which also carries the statement digest of its votes.
SELECTION_DIGEST_V2_DOMAIN = b"seam-selection-digest:v2"
#: The one rule v1 defines, and its parameters' only v1 values.
SELECTION_RULE = "seam.selection.weighted_plurality"
SELECTION_RULE_VERSION = 1
SELECTION_TIE = "no_winner"
SELECTION_ABSTENTION = "excluded_counts_for_quorum"
#: Selection is admitted only on the decision mode, so the vote-content mode is this constant (§4.2).
SELECTION_MODE = "macp.mode.decision.v1"
#: The ``0x04`` trailer marker and its body version byte (§4.3).
SELECTION_TRAILER_MARKER = 0x04
SELECTION_BODY_V1 = 0x01
SELECTION_BODY_V2 = 0x02
#: The statement digest over "no case, no unit". A block never carries it: that is layout 1.
_STATEMENT_OF_NOTHING = hashlib.sha256(
    _frame(VOTE_STATEMENT_V1_DOMAIN) + b"\x00\x00"
).digest()
VOTE_VALUES = ("APPROVE", "REJECT", "ABSTAIN")

_U32_MAX = 2**32 - 1


class SelectionDecodeError(ValueError):
    """A selection block (or ``0x04`` trailer) that does not strictly decode. ``reason`` is the spec's
    name: ``truncated``, ``u32_overflow``, ``weights_not_canonical``, ``rules_digest_not_32``,
    ``invalid_utf8``, ``empty_winner``, ``trailing_bytes``, ``statement_digest_not_32``,
    ``statement_of_nothing``, and for the trailer ``zero_length_body``,
    ``unknown_version``, ``wrong_marker``. The whole commitment is refused."""

    def __init__(self, reason: str) -> None:
        super().__init__(f"selection block refused: {reason}")
        self.reason = reason


class SelectionResult(_NamedTuple):
    """The outcome of :func:`verify_selection`. ``result`` is ``"verified"`` or one of the spec's verifier
    result names (``selection_malformed``, ``selection_no_winner_sealed``, ``selection_winner_mismatch``,
    ``selection_action_mismatch``, ``selection_vote_unverified``, ``selection_content_link_mismatch``,
    ``selection_principal_not_one_to_one``). ``at`` is the entry index where the check failed, when the
    spec names one; ``reason`` is ``decide()``'s reason for a malformed or no-winner record;
    ``recomputed`` is the winner this verifier computed when it disagrees with the sealed one."""

    result: str
    winner_proposal_id: Optional[str] = None
    votes_linked: int = 0
    at: Optional[int] = None
    reason: Optional[str] = None
    recomputed: Optional[str] = None

    @property
    def ok(self) -> bool:
        return self.result == "verified"


# ── the canonical body (§4.2) ────────────────────────────────────────────────────────────────────────


def _F(b: bytes) -> bytes:
    return struct.pack(">Q", len(b)) + b


def _U(n: int) -> bytes:
    if isinstance(n, bool) or not isinstance(n, int) or not 0 <= n < 2**64:
        raise ValueError(f"not an unsigned integer: {n!r}")
    return struct.pack(">Q", n)


def _u32(name: str, n) -> int:
    if isinstance(n, bool) or not isinstance(n, int) or not 0 <= n <= _U32_MAX:
        raise ValueError(f"selection {name} must be a u32, got {n!r}")
    return n


def _rules_digest(v) -> bytes:
    if isinstance(v, str):
        if len(v) != 64 or any(c not in "0123456789abcdef" for c in v):
            raise ValueError(
                "selection rules_digest must be 64 lowercase hex characters"
            )
        return bytes.fromhex(v)
    b = bytes(v)
    if len(b) != 32:
        raise ValueError(f"selection rules_digest must be 32 bytes, got {len(b)}")
    return b


def _statement_digest(v) -> Optional[bytes]:
    """A block's statement digest: ``None`` is layout 1; there but not a digest of something is refused."""
    if v is None:
        return None
    b = _digest_bytes(v)
    if len(b) != 32:
        raise SelectionDecodeError("statement_digest_not_32")
    if b == _STATEMENT_OF_NOTHING:
        raise SelectionDecodeError("statement_of_nothing")
    return b


def _pair(item, a: str, b: str) -> tuple:
    if isinstance(item, dict):
        return item[a], item[b]
    if isinstance(item, (tuple, list)):
        x, y = item
        return x, y
    return getattr(item, a), getattr(item, b)


def _stated_digest(record):
    """A record's ``statement_digest`` in any form, ``None`` when it has none. A generated message reads an
    unset one as ``b""``, so there its presence counts."""
    if isinstance(record, dict):
        return record.get("statement_digest")
    v = getattr(record, "statement_digest", None)
    if v is not None and hasattr(record, "HasField"):
        return v if record.HasField("statement_digest") else None
    return v


def selection_block_of(record) -> dict:
    """A selection block as a plain dict (the vector's ``block`` shape, ``rules_digest`` as 32 raw bytes),
    from a generated ``SelectionRecord`` or a mapping with the same field names. ``statement_digest`` is
    ``None`` for a block of layout 1."""
    get = record.get if isinstance(record, dict) else (lambda k: getattr(record, k))
    return {
        "rule": get("rule"),
        "rule_version": _u32("rule_version", get("rule_version")),
        "default_weight": _u32("default_weight", get("default_weight")),
        "weights": [
            {"participant": p, "weight": _u32("weight", w)}
            for p, w in (_pair(x, "participant", "weight") for x in get("weights"))
        ],
        "tie": get("tie"),
        "abstention": get("abstention"),
        "min_ballots": _u32("min_ballots", get("min_ballots")),
        "policy_version": get("policy_version"),
        "rules_digest": _rules_digest(get("rules_digest")),
        "participants": list(get("participants")),
        "on_behalf_of": list(get("on_behalf_of")),
        "context": [
            {"ctx_ref": r, "content_hash": h or ""}
            for r, h in (_pair(x, "ctx_ref", "content_hash") for x in get("context"))
        ],
        "winner_proposal_id": get("winner_proposal_id"),
        "statement_digest": _statement_digest(_stated_digest(record)),
    }


def selection_body(record) -> bytes:
    """The canonical selection block body (§4.2) of a ``SelectionRecord`` or mapping.

    Refuses (``ValueError``) a block the runtime could not have sealed rather than hashing it: weights not
    strictly ascending by the participant's UTF-8 bytes, a ``rules_digest`` that is not 32 bytes, an empty
    winner. The result always round-trips through :func:`decode_selection_body`. A ``statement_digest`` is
    checked but is no part of the body: :func:`selection_block_digest` covers it."""
    blk = selection_block_of(record)
    out = [
        _F(blk["rule"].encode()),
        _U(blk["rule_version"]),
        _U(blk["default_weight"]),
        _U(len(blk["weights"])),
    ]
    for w in blk["weights"]:
        out += [_F(w["participant"].encode()), _U(w["weight"])]
    out += [
        _F(blk["tie"].encode()),
        _F(blk["abstention"].encode()),
        _U(blk["min_ballots"]),
        _F(blk["policy_version"].encode()),
        _F(blk["rules_digest"]),
        _U(len(blk["participants"])),
        *(_F(p.encode()) for p in blk["participants"]),
        _U(len(blk["on_behalf_of"])),
        *(_F(o.encode()) for o in blk["on_behalf_of"]),
        _U(len(blk["context"])),
    ]
    for c in blk["context"]:
        out += [_F(c["ctx_ref"].encode()), _F(c["content_hash"].encode())]
    out.append(_F(blk["winner_proposal_id"].encode()))
    body = b"".join(out)
    decode_selection_body(
        body
    )  # the strict decode is the one definition of "could have been sealed"
    return body


def selection_digest(body: bytes) -> bytes:
    """v5 field 9's 32 bytes for a block of layout 1: ``SHA-256(F("seam-selection-digest:v1") ‖ body)``. The
    trailer's version byte is not hashed. :func:`selection_block_digest` takes a block of either layout."""
    return hashlib.sha256(_F(SELECTION_DIGEST_DOMAIN) + bytes(body)).digest()


def selection_block_digest(record) -> bytes:
    """v5 field 9's 32 bytes for a selection block. A block without ``statement_digest`` has layout 1
    (:func:`selection_digest`); with one it has layout 2:
    ``SHA-256(F("seam-selection-digest:v2") ‖ body ‖ F(statement_digest))``."""
    blk = selection_block_of(record)
    body, statement = selection_body(blk), blk["statement_digest"]
    if statement is None:
        return selection_digest(body)
    return hashlib.sha256(
        _F(SELECTION_DIGEST_V2_DOMAIN) + body + _F(statement)
    ).digest()


class _Reader:
    def __init__(self, b: bytes) -> None:
        self.b, self.i = b, 0

    def take(self, n: int) -> bytes:
        if n > len(self.b) - self.i:
            raise SelectionDecodeError("truncated")
        out = self.b[self.i : self.i + n]
        self.i += n
        return out

    def u(self) -> int:
        return struct.unpack(">Q", self.take(8))[0]

    def u32(self) -> int:
        n = self.u()
        if n > _U32_MAX:
            raise SelectionDecodeError("u32_overflow")
        return n

    def count(self, min_item: int) -> int:
        n = self.u()
        if n * min_item > len(self.b) - self.i:
            raise SelectionDecodeError("truncated")
        return n

    def raw(self) -> bytes:
        return self.take(self.u())

    def text(self) -> str:
        try:
            return self.raw().decode("utf-8")
        except UnicodeDecodeError:
            raise SelectionDecodeError("invalid_utf8") from None


def decode_selection_body(body: bytes) -> dict:
    """Strictly decode a selection block body (§4.2) to a block dict (``rules_digest`` as 32 raw bytes,
    ``statement_digest`` ``None``: a body alone is layout 1).

    Raises :class:`SelectionDecodeError` on anything the runtime could not have sealed. Semantic checks
    (rule name, version, electorate, …) are :func:`decide`'s, not the decoder's."""
    return _decode_selection(bytes(body), with_statement=False)


def _decode_selection(body: bytes, with_statement: bool) -> dict:
    r = _Reader(body)
    blk: dict = {
        "rule": r.text(),
        "rule_version": r.u32(),
        "default_weight": r.u32(),
        "weights": [],
    }
    for _ in range(r.count(16)):
        blk["weights"].append({"participant": r.text(), "weight": r.u32()})
    keys = [w["participant"].encode() for w in blk["weights"]]
    if any(a >= b for a, b in zip(keys, keys[1:])):
        raise SelectionDecodeError("weights_not_canonical")
    blk["tie"] = r.text()
    blk["abstention"] = r.text()
    blk["min_ballots"] = r.u32()
    blk["policy_version"] = r.text()
    rd = r.raw()
    if len(rd) != 32:
        raise SelectionDecodeError("rules_digest_not_32")
    blk["rules_digest"] = rd
    blk["participants"] = [r.text() for _ in range(r.count(8))]
    blk["on_behalf_of"] = [r.text() for _ in range(r.count(8))]
    blk["context"] = [
        {"ctx_ref": r.text(), "content_hash": r.text()} for _ in range(r.count(16))
    ]
    blk["winner_proposal_id"] = r.text()
    if blk["winner_proposal_id"] == "":
        raise SelectionDecodeError("empty_winner")
    blk["statement_digest"] = _statement_digest(r.raw()) if with_statement else None
    if r.i != len(r.b):
        raise SelectionDecodeError("trailing_bytes")
    return blk


def decode_selection_trailer(trailer: bytes) -> dict:
    """Strictly decode a whole ``0x04`` trailer (§4.3): ``0x04 ‖ u32_LE(n) ‖ 0x01 ‖ body``, or for layout 2
    ``0x04 ‖ u32_LE(n) ‖ 0x02 ‖ body ‖ F(statement_digest)``."""
    t = bytes(trailer)
    if len(t) < 5:
        raise SelectionDecodeError("truncated")
    if t[0] != SELECTION_TRAILER_MARKER:
        raise SelectionDecodeError("wrong_marker")
    n = struct.unpack("<I", t[1:5])[0]
    if n == 0:
        raise SelectionDecodeError("zero_length_body")
    if len(t) - 5 < n:
        raise SelectionDecodeError("truncated")
    if len(t) - 5 > n:
        raise SelectionDecodeError("trailing_bytes")
    if t[5] not in (SELECTION_BODY_V1, SELECTION_BODY_V2):
        raise SelectionDecodeError("unknown_version")
    return _decode_selection(t[6:], with_statement=t[5] == SELECTION_BODY_V2)


# ── decide() (§3) ────────────────────────────────────────────────────────────────────────────────────


def _record_malformed(blk: dict) -> Optional[str]:
    if blk["rule"] != SELECTION_RULE:
        return "unknown_rule"
    if blk["rule_version"] != SELECTION_RULE_VERSION:
        return "unknown_rule_version"
    if blk["tie"] != SELECTION_TIE:
        return "unknown_tie"
    if blk["abstention"] != SELECTION_ABSTENTION:
        return "unknown_abstention"
    keys = [w["participant"].encode() for w in blk["weights"]]
    if any(a >= b for a, b in zip(keys, keys[1:])):
        return "weights_not_canonical"
    if blk["default_weight"] == 0 and all(w["weight"] == 0 for w in blk["weights"]):
        return "zero_electorate"
    if blk["min_ballots"] == 0:
        return "min_ballots_zero"
    if not blk["participants"]:
        return "no_participants"
    if len(set(blk["participants"])) != len(blk["participants"]):
        return "duplicate_participant"
    return None


def decide(record, entries) -> dict:
    """``decide(record, entries)`` (§3): a pure function of the selection record (its winner is ignored)
    and the sealed explanation entries (``kind`` as the lowercase digest word).

    Returns ``{"result": "winner", "winner_proposal_id", "option", "scores", "ballots"}``,
    ``{"result": "no_winner", "reason", "scores", "ballots"}`` or ``{"result": "malformed", "reason",
    "at"}`` (``at`` is the entry index, ``None`` for a record-level check). ``scores`` lists every
    proposal in sealed order. Options compare by UTF-8 bytes, never normalised."""
    blk = (
        record
        if isinstance(record, dict) and "weights" in record
        else selection_block_of(record)
    )
    bad = _record_malformed(blk)
    if bad:
        return {"result": "malformed", "reason": bad, "at": None}
    weights = {w["participant"]: w["weight"] for w in blk["weights"]}
    participants = set(blk["participants"])
    proposals: dict[str, str] = {}
    options: set[bytes] = set()
    voted: set[tuple[str, str]] = set()
    approvers: set[str] = set()
    voters: list[str] = []
    approvals: list[tuple[str, str]] = []
    seen_vote = False
    for i, e in enumerate(entries):
        kind = e["kind"]

        def mal(reason: str, i: int = i) -> dict:
            return {"result": "malformed", "reason": reason, "at": i}

        if kind == "proposal":
            if seen_vote:
                return mal("proposal_after_vote")
            if e.get("voter_verification") is not None:
                return mal("proposal_has_voter_record")
            if (
                e.get("reason", "") != ""
                or e.get("confidence") is not None
                or e.get("rationale_ref") is not None
            ):
                return mal("proposal_has_extra_fields")
            if e["proposal_id"] == "":
                return mal("empty_proposal_id")
            if e["value"] == "":
                return mal("empty_option")
            if e["proposal_id"] in proposals:
                return mal("duplicate_proposal_id")
            if e["value"].encode() in options:
                return mal("duplicate_option")
            proposals[e["proposal_id"]] = e["value"]
            options.add(e["value"].encode())
        elif kind == "vote":
            seen_vote = True
            who, pid = e["participant"], e["proposal_id"]
            if pid not in proposals:
                return mal("vote_unknown_proposal")
            if e["value"] not in VOTE_VALUES:
                return mal("vote_bad_value")
            if who not in participants:
                return mal("vote_not_participant")
            if (who, pid) in voted:
                return mal("duplicate_vote")
            if e["value"] == "APPROVE":
                if who in approvers:
                    return mal("double_approve")
                approvers.add(who)
                approvals.append((who, pid))
            voted.add((who, pid))
            if who not in voters:
                voters.append(who)
        elif kind in ("evaluation", "objection"):
            continue  # sealed, never scored (v1 admits no objection veto)
        elif kind == "ballot":
            return mal("ballot_in_selection")
        else:
            return mal("unknown_kind")
    if not proposals:
        return {"result": "malformed", "reason": "no_proposals", "at": None}
    scores = dict.fromkeys(proposals, 0)
    for who, pid in approvals:
        scores[pid] += weights.get(who, blk["default_weight"])
    ballots = len(voters)
    top = max(scores.values())
    leaders = [pid for pid, sc in scores.items() if sc == top]
    tally = {
        "scores": [{"proposal_id": p, "score": sc} for p, sc in scores.items()],
        "ballots": ballots,
    }
    if ballots < blk["min_ballots"]:
        return {"result": "no_winner", "reason": "below_min_ballots", **tally}
    if top == 0:
        return {"result": "no_winner", "reason": "no_positive_score", **tally}
    if len(leaders) > 1:
        return {"result": "no_winner", "reason": "tie", **tally}
    return {
        "result": "winner",
        "winner_proposal_id": leaders[0],
        "option": proposals[leaders[0]],
        **tally,
    }


# ── the verifier's selection steps (§5 steps 4, 6-9) ─────────────────────────────────────────────────


def _digest_bytes(v) -> bytes:
    if isinstance(v, str):
        return bytes.fromhex(v)
    return bytes(v)


def verify_selection(record, entries, action: str) -> SelectionResult:
    """§5 steps 6-9 over a decoded selection record, the sealed entries and ``Commitment.action``.

    Step 6 recomputes the winner (:func:`decide`) and checks it is the sealed one; step 7 checks the
    winner's sealed option is ``action`` byte for byte; step 8 re-derives every vote's content digest from
    sealed inputs alone and checks it is the one the voter signed (the record's ``content_digest``): version
    2 over the block's ``statement_digest`` when it has one, else version 1, and never the other; step 9
    checks participant ↔ principal is one-to-one across the votes. It does not re-check signatures or the TCT: that is :func:`~seam_sdk.crypto.verify_tct`'s
    (steps 1-3 and 5), which calls this when the commitment carries a block."""
    blk = (
        record
        if isinstance(record, dict) and "weights" in record
        else selection_block_of(record)
    )
    entries = list(entries)
    d = decide(blk, entries)
    if d["result"] == "malformed":
        return SelectionResult("selection_malformed", reason=d["reason"], at=d["at"])
    if d["result"] == "no_winner":
        return SelectionResult("selection_no_winner_sealed", reason=d["reason"])
    if d["winner_proposal_id"] != blk["winner_proposal_id"]:
        return SelectionResult(
            "selection_winner_mismatch", recomputed=d["winner_proposal_id"]
        )
    if d["option"].encode() != action.encode():
        return SelectionResult("selection_action_mismatch")
    proposals = {
        e["proposal_id"]: e["value"] for e in entries if e["kind"] == "proposal"
    }
    policy = (blk["policy_version"], _rules_digest(blk["rules_digest"]))
    statement = _statement_digest(blk.get("statement_digest"))
    linked = 0
    for i, e in enumerate(entries):
        if e["kind"] != "vote":
            continue
        vv = e.get("voter_verification")
        if vv is None:
            return SelectionResult("selection_vote_unverified", at=i)
        want = _vote_content(
            SELECTION_MODE,
            e["proposal_id"],
            proposals[e["proposal_id"]],
            blk["participants"],
            blk["on_behalf_of"],
            blk["context"],
            (),
            policy,
            statement,
        )
        if _digest_bytes(vv["content_digest"]) != want:
            return SelectionResult("selection_content_link_mismatch", at=i)
        linked += 1
    by_participant: dict[str, str] = {}
    by_key: dict[str, str] = {}
    for i, e in enumerate(entries):
        if e["kind"] != "vote":
            continue
        p, a = e["participant"], e["voter_verification"]["principal"]
        k = _canonical_aid(a)
        if by_participant.setdefault(p, a) != a or by_key.setdefault(k, p) != p:
            return SelectionResult("selection_principal_not_one_to_one", at=i)
    return SelectionResult(
        "verified", winner_proposal_id=d["winner_proposal_id"], votes_linked=linked
    )


# ── seam-commitment-digest:v6 and the Gate block v1 (Flows W2: readers only) ─────────────────────────
# Specs: seam-runtime `docs/specs/seam-commitment-digest.v6.md` and `docs/specs/seam-gate-block.v1.md`.
# Pinned by `conformance/commitment_digest_v6_vector.json`, `commitment_digest_v6_signed_vector.json`
# and `gate_block_vector.json` (byte-identical to the runtime's, via its `sdk-digest-parity`).
#
# v6 is v5 plus field 12 (the env, `sandbox` or `live`), and it DEFINES field 10 as the Gate digest over
# the `0x05` body. v5 above is unchanged and stays verify-only until W9. Nothing here writes v6.
#
# Every refusal raises :class:`CommitmentRefused` before anything is hashed. Its ``rule`` names the spec
# rule, but rule names are ADVISORY (v6 §Refusal rules): where an input breaks two rules this reader may
# name either. Only the refusal is normative.

#: The v5 and v6 commitment digest domain tags (field 0).
COMMITMENT_DIGEST_V5_DOMAIN = "seam-commitment-digest:v5"
COMMITMENT_DIGEST_V6_DOMAIN = "seam-commitment-digest:v6"
#: The v7 domain tag (``seam-commitment-digest.v7.md``): written only for a seal carrying a Gate body
#: v2 or v3; selected by the same three-member statement as v6.
COMMITMENT_DIGEST_V7_DOMAIN = "seam-commitment-digest:v7"
#: The v8 domain tag (record format v8): v7's thirteen fields plus items, critical item types and
#: requester; selected by the same three-member statement.
COMMITMENT_DIGEST_V8_DOMAIN = "seam-commitment-digest:v8"
#: The Gate digest's domain tag: ``gate_digest = SHA-256(F("seam-gate-digest:v1") ‖ gate_body)``.
GATE_DIGEST_DOMAIN = b"seam-gate-digest:v1"
#: The Gate trailer (``0x05``) and the governing trailer (``0x06``): ``marker ‖ u32le(len) ‖ body``.
GATE_TRAILER_MARKER = 0x05
GOVERNING_TRAILER_MARKER = 0x06
#: The Gate body's version byte (inside the hashed body, unlike ``0x04``'s).
GATE_BODY_V1 = 0x01
#: The ``0x06`` body versions: v1 ``0x01 ‖ doc`` (v5's), v2 ``0x02 ‖ doc ‖ env slot`` (v6's).
GOVERNING_BODY_V1 = 0x01
GOVERNING_BODY_V2 = 0x02
#: The only env values: exactly these ASCII bytes, case-sensitive, compared byte for byte.
FLOW_ENVS = ("sandbox", "live")

_GATE_STATUS = {1: "answered", 2: "unavailable"}
_GATE_ON_OUTAGE = {1: "refuse_seal", 2: "seal_gate_unavailable"}
# 4 (invalid_response) is reserved and refused: an unverifiable answer is never sealed.
_GATE_REASON = {
    1: "timeout",
    2: "connect",
    3: "http_5xx",
    5: "circuit_open",
    6: "token_mint",
}
_GATE_REASON_RESERVED = 4
_GATE_SIGNATURE_LEN = 64
# Legal trailer markers of a sealed commitment that are NOT part of the `0x05`/`0x06` run this reader
# takes (the selection `0x04` is read by :func:`decode_selection_trailer`, as v5 already does).
_OTHER_TRAILER_MARKERS = frozenset({0x01, 0x02, 0x03, 0x04, 0x07})
_HEX64 = frozenset("0123456789abcdef")
_STATEMENT_TYPE = "seam:commitment"
_UNNAMED_MEMBERS = frozenset({"type", "commitment_digest"})
_DOMAIN_MEMBERS = frozenset({"type", "commitment_digest", "commitment_digest_domain"})


class CommitmentRefused(ValueError):
    """A v6 / Gate-block refusal. ``rule`` is the spec's rule name, which is advisory: only the
    refusal itself is normative (v6 §Refusal rules)."""

    def __init__(self, rule: str, detail: str = "") -> None:
        super().__init__(f"{rule}: {detail}" if detail else rule)
        self.rule = rule


class _FrameReader:
    """Strict reader over one body: every overrun refuses as ``truncated``, never wraps. A ``be64``
    frame length is a Python int compared with what remains, so ``2**64 - 1`` refuses."""

    def __init__(self, b: bytes, truncated: str) -> None:
        self.b, self.i, self.truncated = b, 0, truncated

    def take(self, n: int) -> bytes:
        if n > len(self.b) - self.i:
            raise CommitmentRefused(self.truncated)
        out = self.b[self.i : self.i + n]
        self.i += n
        return out

    def u8(self) -> int:
        return self.take(1)[0]

    def be64(self) -> int:
        return struct.unpack(">Q", self.take(8))[0]

    def framed(self) -> bytes:
        return self.take(self.be64())

    def at_end(self) -> bool:
        return self.i == len(self.b)

    def done(self, rule: str) -> None:
        if not self.at_end():
            raise CommitmentRefused(rule)

    def gate_text(self, *, allow_empty: bool = False) -> str:
        raw = self.framed()
        try:
            out = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise CommitmentRefused("gate_text_not_utf8") from None
        if not out and not allow_empty:
            raise CommitmentRefused("gate_text_empty")
        return out


def _env_of(raw: bytes) -> str:
    """The env rule on raw bytes: exactly ``b"sandbox"`` or ``b"live"``. A byte match, never a text
    decode, so the empty string, another case, padding and non-ASCII / non-UTF-8 bytes all refuse."""
    if raw not in (b"sandbox", b"live"):
        raise CommitmentRefused("env_not_sandbox_or_live", repr(raw))
    return raw.decode("ascii")


def decode_gate_body(body: bytes) -> dict:
    """Strictly decode a Gate body v1 (the ``0x05`` trailer's body, version byte included).

    Returns ``status`` (``"answered"`` / ``"unavailable"``), ``attempt_id``, ``domain``, ``flow_id``,
    ``env``, ``timeout_ms``, ``on_outage`` (``"refuse_seal"`` / ``"seal_gate_unavailable"``) and
    ``requested_at_ms``; then, answered: ``receipt_jcs``, ``key_id``, ``signature`` (64 raw bytes) and
    ``certificate_jcs`` (``None`` iff the frame is empty, a route answer); unavailable: ``reason`` and
    ``given_up_at_ms``. The ``be64`` fields are ints (0..2**64-1). The receipt is framed, never parsed,
    and the policy ranges (``timeout_ms``, VG7) are verifier checks, not decode rules.

    Raises :class:`CommitmentRefused` on every ``gate_*`` rule the body alone can check (seam-gate-block.v1
    §Refusal rules). The binding to the commitment's env is :func:`decode_commitment_trailers`'s."""
    b = bytes(body)
    if not b:
        raise CommitmentRefused("gate_body_empty")
    r = _FrameReader(b, "gate_body_truncated")
    if r.u8() != GATE_BODY_V1:
        raise CommitmentRefused("gate_body_unknown_version")
    status = r.u8()
    if status not in _GATE_STATUS:
        raise CommitmentRefused("gate_status_invalid")
    blk: dict = {"status": _GATE_STATUS[status]}
    blk["attempt_id"] = r.gate_text()
    blk["domain"] = r.gate_text()
    blk["flow_id"] = r.gate_text()
    blk["env"] = _env_of(r.framed())
    blk["timeout_ms"] = r.be64()
    on_outage = r.u8()
    if on_outage not in _GATE_ON_OUTAGE:
        raise CommitmentRefused("gate_on_outage_invalid")
    blk["on_outage"] = _GATE_ON_OUTAGE[on_outage]
    blk["requested_at_ms"] = r.be64()
    if status == 1:
        blk["receipt_jcs"] = r.gate_text()
        blk["key_id"] = r.gate_text()
        sig = r.framed()
        if len(sig) != _GATE_SIGNATURE_LEN:
            raise CommitmentRefused("gate_signature_length")
        blk["signature"] = sig
        blk["certificate_jcs"] = r.gate_text(allow_empty=True) or None
    else:
        # Under refuse_seal an outage is a typed refusal and nothing is sealed: such a body is a forgery.
        if on_outage == 1:
            raise CommitmentRefused("gate_unavailable_under_refuse_seal")
        reason = r.u8()
        if reason == _GATE_REASON_RESERVED:
            raise CommitmentRefused("gate_reason_reserved")
        if reason not in _GATE_REASON:
            raise CommitmentRefused("gate_reason_invalid")
        blk["reason"] = _GATE_REASON[reason]
        blk["given_up_at_ms"] = r.be64()
    r.done("gate_body_trailing_bytes")
    return blk


def gate_digest(body: bytes) -> bytes:
    """``seam-gate-digest:v1`` (32 raw bytes): ``SHA-256(be64(19) ‖ "seam-gate-digest:v1" ‖ gate_body)``,
    the body hashed whole, version byte included. The body is strictly decoded first
    (:func:`decode_gate_body`), so a body the runtime could not have sealed is refused, never hashed."""
    b = bytes(body)
    decode_gate_body(b)
    return hashlib.sha256(_be64_frame(GATE_DIGEST_DOMAIN) + b).digest()


def _read_trailer(t: bytes, pos: int, truncated: str) -> tuple[bytes, int]:
    """``marker ‖ u32le(len) ‖ body`` at ``pos`` -> (body, next position)."""
    if len(t) - pos < 5:
        raise CommitmentRefused(truncated)
    n = struct.unpack("<I", t[pos + 1 : pos + 5])[0]
    if len(t) - pos - 5 < n:
        raise CommitmentRefused(truncated)
    return t[pos + 5 : pos + 5 + n], pos + 5 + n


def _decode_governing_body(
    body: bytes, scheme: Optional[str]
) -> tuple[int, bytes, Optional[str]]:
    """The ``0x06`` body -> (body version, doc_sha256, env). ``scheme=None`` accepts both versions."""
    if not body:
        raise CommitmentRefused("governing_body_empty")
    version = body[0]
    if version not in (GOVERNING_BODY_V1, GOVERNING_BODY_V2):
        raise CommitmentRefused("governing_body_unknown_version")
    if (
        scheme is not None
        and version != _COMMITMENT_VERSIONS[scheme].governing_body_version
    ):
        raise CommitmentRefused(f"{scheme}_refuses_governing_body_v{version}")
    if version == GOVERNING_BODY_V1:
        if len(body) != 33:
            raise CommitmentRefused("governing_body_length")
        return version, body[1:], None
    r = _FrameReader(body[1:], "governing_body_truncated")
    doc = r.take(32)
    if r.at_end():
        raise CommitmentRefused("env_presence_missing")
    presence = r.u8()
    env = None
    if presence == 0x01:
        env = _env_of(r.framed())
    elif presence != 0x00:
        raise CommitmentRefused("env_presence_invalid")
    r.done("governing_body_trailing_bytes")
    return version, doc, env


def _slot32(d: Optional[bytes]) -> bytes:
    """Fields 9/10/11: ``0x00`` absent, else ``0x01 ‖ F(d)`` over exactly 32 bytes."""
    if d is None:
        return b"\x00"
    if len(d) != 32:
        raise CommitmentRefused("slot_length_not_32", f"got {len(d)} bytes")
    return b"\x01" + _be64_frame(d)


def _env_slot(env: Optional[bytes]) -> bytes:
    """Field 12: ``0x00`` absent, else ``0x01 ‖ F(env)`` (the env already checked)."""
    return b"\x00" if env is None else b"\x01" + _be64_frame(env)


class CommitmentTrailers(_NamedTuple):
    """A decoded ``0x05`` / ``0x06`` trailer run (:func:`decode_commitment_trailers`).

    ``field_10`` / ``field_11`` / ``field_12`` are the digest encodings, presence byte included.
    ``field_12`` is ``None`` where the reading has no field 12: under v5, and scheme-free unless a body
    v2 was read. ``governing_body_version`` is the ``0x06`` body version read (``None`` with no ``0x06``).
    """

    field_10: bytes
    field_11: bytes
    field_12: Optional[bytes]
    governing_body_version: Optional[int]
    gate_block: Optional[dict]
    gate_digest: Optional[bytes]
    governing_doc_sha256: Optional[bytes]
    env: Optional[str]


def _bytes_or_hex(v) -> bytes:
    return bytes.fromhex(v) if isinstance(v, str) else bytes(v)


def decode_commitment_trailers(trailers, scheme: Optional[str]) -> CommitmentTrailers:
    """Decode a commitment's ``0x05`` / ``0x06`` trailer run (raw bytes, or hex) under ``scheme``.

    ``scheme`` is ``"v5"``, ``"v6"`` or ``None``. A verifier takes it from statement selection
    (:func:`select_commitment_version`); ``None`` is the scheme-free decode (v6 §Where the scheme comes
    from), which accepts both ``0x06`` body versions, reports which it read, and leaves the scheme rules
    (``v5_refuses_*``, ``v6_refuses_governing_body_v1``) to the caller.

    Rules: markers strictly increase (a repeated or misordered ``0x05`` is ``marker_order``), a marker
    outside ``0x01``-``0x07`` is ``unknown_marker``, nothing follows the last trailer; ``0x05`` is decoded
    strictly (:func:`decode_gate_body`) and frames field 10 from this reader's own
    ``seam-gate-digest:v1`` over it (VG1); ``0x06`` v1/v2 frames fields 11 and 12; and a ``0x05`` is
    legal only beside a ``0x06`` body v2 carrying the same env (``gate_env_binding``). Under v5 any
    ``0x05`` refuses. The other legal markers (``0x01``-``0x04``, ``0x07``) are not part of this input
    and refuse: the selection trailer stays with :func:`decode_selection_trailer`, as in v5.

    Raises :class:`CommitmentRefused`; any refusal refuses the whole commitment."""
    if scheme is not None and (
        scheme not in _COMMITMENT_VERSIONS
        or _COMMITMENT_VERSIONS[scheme].governing_body_version is None
    ):
        raise ValueError(f"scheme must be 'v5', 'v6' or None, got {scheme!r}")
    t = _bytes_or_hex(trailers)
    pos, last = 0, 0
    gate_body: Optional[bytes] = None
    version: Optional[int] = None
    doc: Optional[bytes] = None
    env: Optional[str] = None
    while pos < len(t):
        marker = t[pos]
        if marker <= last:
            raise CommitmentRefused("marker_order", f"{marker:#04x} after {last:#04x}")
        last = marker
        if marker == GATE_TRAILER_MARKER:
            if scheme is not None and not _COMMITMENT_VERSIONS[scheme].gate_trailer:
                raise CommitmentRefused(f"{scheme}_refuses_gate_block")
            gate_body, pos = _read_trailer(t, pos, "gate_trailer_truncated")
            decode_gate_body(gate_body)
        elif marker == GOVERNING_TRAILER_MARKER:
            body, pos = _read_trailer(t, pos, "governing_trailer_truncated")
            version, doc, env = _decode_governing_body(body, scheme)
        elif marker in _OTHER_TRAILER_MARKERS:
            raise CommitmentRefused(
                "marker_not_gate_or_governing",
                f"{marker:#04x} is a legal trailer, but not part of the 0x05/0x06 run",
            )
        else:
            raise CommitmentRefused("unknown_marker", f"{marker:#04x}")
    gate_block = None
    gd = None
    if gate_body is not None:
        gate_block = decode_gate_body(gate_body)
        if doc is None or env is None or env != gate_block["env"]:
            raise CommitmentRefused("gate_env_binding")
        gd = gate_digest(gate_body)
    env_b = None if env is None else env.encode("ascii")
    has_field_12 = GOVERNING_BODY_V2 == (
        version
        if scheme is None
        else _COMMITMENT_VERSIONS[scheme].governing_body_version
    )
    return CommitmentTrailers(
        field_10=_slot32(gd),
        field_11=_slot32(doc),
        field_12=_env_slot(env_b) if has_field_12 else None,
        governing_body_version=version,
        gate_block=gate_block,
        gate_digest=gd,
        governing_doc_sha256=doc,
        env=env,
    )


def _slot_input(commitment: dict, name: str) -> Optional[bytes]:
    v = commitment.get(name)
    return None if v is None else _bytes_or_hex(v)


def _env_input(v) -> Optional[bytes]:
    """A caller-supplied env (str or bytes) as checked bytes, or ``None`` when absent. An empty string
    is a refusal, not absence: absence is ``None``."""
    if v is None:
        return None
    if isinstance(v, str):
        try:
            raw = v.encode("utf-8")
        except UnicodeEncodeError:
            raise CommitmentRefused("env_not_sandbox_or_live") from None
    else:
        raw = bytes(v)
    return _env_of(raw).encode("ascii")


def commitment_digest_v6(commitment: dict) -> str:
    """``seam-commitment-digest:v6`` (hex): v5's fields 0-11 (tag ``:v6``) plus field 12, the env.

    Fields 1-9 are read exactly as v5 reads them (``id`` … ``committer``, the explanation, and field 9
    from ``selection`` or ``selection_digest``). Fields 10-12 come one of two ways:

    * **from ``trailers``** (raw bytes or hex; the ``0x05`` / ``0x06`` run the sealed commitment carries,
      ``""`` when it has neither): decoded under v6 (:func:`decode_commitment_trailers`), so field 10 is
      this reader's own Gate digest and field 12 the ``0x06`` body v2 env. A ``governing_doc_sha256``,
      ``gate_digest`` or ``env`` given beside must agree with the derived value, or it raises;
    * **digest-only** (``trailers`` absent or ``None``): ``gate_digest`` (32 bytes), ``governing_doc_sha256``
      (32 bytes) and ``env`` (``"sandbox"`` / ``"live"``, or absent) are taken as given. This is the
      vectors' ``digest_only`` path; a verifier uses ``trailers`` (VG1, :func:`verify_tct`).

    Refuses before hashing (:class:`CommitmentRefused`): a present slot that is not 32 bytes, an env that
    is not exactly ``sandbox`` / ``live`` (the empty string included), and an env without a governing
    doc. ``certificate_digest`` is v5's field-10 name and raises here: v6 field 10 is the Gate digest.
    """
    if commitment.get("certificate_digest") is not None:
        raise ValueError(
            "certificate_digest is v5's opaque field 10; v6 field 10 is the gate digest"
        )
    trailers = commitment.get("trailers")
    if trailers is None:
        gate = _slot_input(commitment, "gate_digest")
        doc = _slot_input(commitment, "governing_doc_sha256")
        env = _env_input(commitment.get("env"))
    else:
        dec = decode_commitment_trailers(trailers, "v6")
        gate, doc = dec.gate_digest, dec.governing_doc_sha256
        env = None if dec.env is None else dec.env.encode("ascii")
        beside = (
            ("gate_digest", _slot_input(commitment, "gate_digest"), gate),
            (
                "governing_doc_sha256",
                _slot_input(commitment, "governing_doc_sha256"),
                doc,
            ),
            ("env", _env_input(commitment.get("env")), env),
        )
        for name, given, derived in beside:
            if given is not None and given != derived:
                raise ValueError(f"{name} does not match the commitment's trailers")
    field_10, field_11 = _slot32(gate), _slot32(doc)
    if env is not None and doc is None:
        raise CommitmentRefused("env_without_governing_doc")
    if commitment.get("selection") is None:
        field_9 = _slot32(_slot_input(commitment, "selection_digest"))
    else:
        field_9 = _selection_slot(commitment)
    supersedes = commitment.get("supersedes")
    out = [
        _be64_frame(COMMITMENT_DIGEST_V6_DOMAIN.encode()),
        _be64_frame(commitment["id"].encode()),
        _be64_frame(commitment["action"].encode()),
        _be64_frame(commitment["authority"].encode()),
        b"\x00" if supersedes is None else b"\x01" + _be64_frame(supersedes.encode()),
        _be64_frame(commitment["auth_method"].encode()),
        _be64_frame(commitment["trust_basis"].encode()),
        _be64_frame((commitment.get("committer") or "").encode()),
        _be64_frame(_commitment_explanation_digest(commitment)),
        field_9,
        field_10,
        field_11,
        _env_slot(env),
    ]
    return hashlib.sha256(b"".join(out)).hexdigest()


def _refuse_duplicate_members(pairs: list) -> dict:
    """``json.loads`` hook, called for EVERY object at every depth with all its members, before any map
    keeps one of two: a repeated name refuses. Names arrive unescaped, so ``"type"`` and
    ``"\\u0074ype"`` are the same name (AITP's raw-bytes duplicate-key guard, RFC-AITP-0001 §5.4.5)."""
    out: dict = {}
    for k, v in pairs:
        if k in out:
            raise CommitmentRefused("statement_duplicate_member", repr(k))
        out[k] = v
    return out


def _refuse_constant(name: str):
    # NaN / Infinity are not JSON; Python's parser accepts them unless told otherwise.
    raise CommitmentRefused("statement_not_json", name)


def _select_statement_version(stmt) -> str:
    """Selection by exact member set over the (strictly parsed) statement object: ``"v5"``, ``"v6"``,
    ``"v7"`` or ``"v8"``."""
    if not isinstance(stmt, dict):
        raise CommitmentRefused("statement_not_object")
    members = set(stmt)
    names_domain = members == _DOMAIN_MEMBERS
    if not names_domain and members != _UNNAMED_MEMBERS:
        raise CommitmentRefused("statement_member_set", repr(sorted(members)))
    domain = stmt["commitment_digest_domain"] if names_domain else None
    version = next(
        (
            v
            for v, row in _COMMITMENT_VERSIONS.items()
            if row.names_domain is names_domain
            and (not names_domain or row.domain == domain)
        ),
        None,
    )
    if version is None:
        # The rule keeps its v6-era name for every domain no row names (v7 spec §1).
        raise CommitmentRefused("statement_domain_not_v6", repr(domain))
    if stmt["type"] != _STATEMENT_TYPE:
        raise CommitmentRefused("statement_type")
    d = stmt["commitment_digest"]
    if not isinstance(d, str) or len(d) != 64 or not set(d) <= _HEX64:
        raise CommitmentRefused("statement_digest_not_lowercase_hex")
    return version


def select_commitment_version(ext_raw) -> str:
    """Pick the commitment digest version from a TCT's raw ``ext`` JSON text (str or UTF-8 bytes).

    v6 §Verifiers, by exact member set of the ``com.zer07labs.seam`` statement: ``{type,
    commitment_digest}`` is ``"v5"``; ``{type, commitment_digest, commitment_digest_domain}`` with the
    domain exactly ``"seam-commitment-digest:v6"`` is ``"v6"``, and exactly
    ``"seam-commitment-digest:v7"`` is ``"v7"``, ``"seam-commitment-digest:v8"`` is ``"v8"`` (both are
    verified by :func:`verify_tct` or :func:`seam_sdk.verify_commitment_proof`). Member order is not
    significant.
    Everything else raises :class:`CommitmentRefused`: not JSON, not an object, no statement, a
    duplicate member name ANYWHERE in ``ext`` (compared after JSON unescaping, detected before any map
    keeps one of the two), another member set, another domain value (``:v5``, ``:v9``, a non-string),
    another ``type``, or a digest that is not exactly 64 lowercase hex characters.

    The caller then recomputes under the selected version ONLY. It never tries both and never falls
    back: a 2-member statement over a v6 commitment selects v5, the v5 digest differs, and it is refused.
    """
    if isinstance(ext_raw, (bytes, bytearray, memoryview)):
        try:
            ext_raw = bytes(ext_raw).decode("utf-8")
        except UnicodeDecodeError:
            raise CommitmentRefused("statement_not_json") from None
    try:
        ext = json.loads(
            ext_raw,
            object_pairs_hook=_refuse_duplicate_members,
            parse_constant=_refuse_constant,
        )
    except CommitmentRefused:
        raise
    except (ValueError, RecursionError):
        raise CommitmentRefused("statement_not_json") from None
    if not isinstance(ext, dict):
        raise CommitmentRefused("statement_not_object")
    if COMMITMENT_EXT_KEY not in ext:
        raise CommitmentRefused("statement_missing")
    return _select_statement_version(ext[COMMITMENT_EXT_KEY])


def _v5_commitment_input(commitment: dict) -> dict:
    """The commitment as the v5 digest reads it, with v5's scheme rules applied first: no env
    (``v5_refuses_env``), no Gate (``v5_refuses_gate_block``), and, when it carries its raw
    ``trailers``, only a ``0x06`` body v1, which then frames field 11 (a ``governing_doc_sha256`` given
    beside must agree). Without ``trailers`` and without an env or Gate, it is returned unchanged, so
    every pre-v6 v5 input digests byte-for-byte as before."""
    if commitment.get("env") is not None:
        raise CommitmentRefused("v5_refuses_env")
    if commitment.get("gate_digest") is not None:
        raise CommitmentRefused("v5_refuses_gate_block")
    trailers = commitment.get("trailers")
    if trailers is None:
        return commitment
    dec = decode_commitment_trailers(trailers, "v5")
    given = _slot_input(commitment, "governing_doc_sha256")
    if given is not None and given != dec.governing_doc_sha256:
        raise ValueError(
            "governing_doc_sha256 does not match the commitment's trailers"
        )
    return {**commitment, "governing_doc_sha256": dec.governing_doc_sha256}


def served_commitment_trailers(gate_body, governing_doc_sha256, env) -> bytes:
    """The raw v6 ``0x05`` / ``0x06`` trailer run a served ``seam.api.v1.Commitment`` projects (#420).

    ``Commitment`` carries no raw trailers. It carries ``gate = 13`` (``GateRecord.body``, the exact
    ``0x05`` body, byte for byte), ``governing_doc_sha256 = 11`` and ``env = 14``, and that projection is
    lossless under v6: the ``0x06`` body v2 is exactly ``0x02 ‖ doc ‖ env slot``. So this rebuilds the run
    (``""`` when the record has neither trailer) and the verifier then decodes it under every v6 rule
    (:func:`decode_commitment_trailers`): field 10 is still this reader's own ``seam-gate-digest:v1`` over
    the body (VG1), and a Gate block must still match the governing env (``gate_env_binding``). Nothing
    served is trusted: each value is hashed into the digest the TCT signs, so a wrong one fails it.

    v6 only: v5 frames a governed record from ``governing_doc_sha256`` beside the commitment, as before.
    Refuses (:class:`CommitmentRefused`) an env without a governing doc (``env_without_governing_doc``),
    an env that is not exactly ``sandbox`` / ``live``, and a doc that is not 32 bytes."""
    out = b""
    if gate_body is not None:
        body = _bytes_or_hex(gate_body)
        out += bytes([GATE_TRAILER_MARKER]) + struct.pack("<I", len(body)) + body
    env_b = _env_input(env)
    if governing_doc_sha256 is None:
        if env_b is not None:
            raise CommitmentRefused("env_without_governing_doc")
        return out
    doc = _bytes_or_hex(governing_doc_sha256)
    if len(doc) != 32:
        raise CommitmentRefused("slot_length_not_32", f"got {len(doc)} bytes")
    body = bytes([GOVERNING_BODY_V2]) + doc + _env_slot(env_b)
    return out + bytes([GOVERNING_TRAILER_MARKER]) + struct.pack("<I", len(body)) + body


def _supersedes_binary(s: str) -> Optional[tuple[str, bytes]]:
    """``{session}/sha256:<64 lowercase hex>`` split at the LAST ``/sha256:``, or ``None``."""
    at = s.rfind("/sha256:")
    if at < 0:
        return None
    hx = s[at + len("/sha256:") :]
    if len(hx) != 64 or not set(hx) <= _HEX64:
        return None
    return s[:at], bytes.fromhex(hx)


def v7_field_4(supersedes: Optional[str]) -> bytes:
    """v7 field 4: ``0x00`` (no supersedes) or ``0x01 ‖ F(session) ‖ digest[32]``. Any other form of
    ``supersedes`` refuses (``v7_supersedes_not_binary``)."""
    if supersedes is None:
        return b"\x00"
    split = _supersedes_binary(supersedes)
    if split is None:
        raise CommitmentRefused(
            "v7_supersedes_not_binary",
            "supersedes is not session/sha256:<64 lowercase hex>",
        )
    session, digest = split
    return b"\x01" + _be64_frame(session.encode()) + digest


def v7_field_6(trust_basis: str, committer: str) -> bytes:
    """v7 field 6: ``0x00 ‖ F(level)`` when ``trust_basis`` is ``{committer}:{level}`` with a non-empty
    committer, else ``0x01 ‖ F(trust_basis)``."""
    if committer and trust_basis.startswith(committer + ":"):
        return b"\x00" + _be64_frame(trust_basis[len(committer) + 1 :].encode())
    return b"\x01" + _be64_frame(trust_basis.encode())


def commitment_digest_v7(commitment: dict) -> str:
    """``seam-commitment-digest:v7`` (hex) over a commitment-shaped record (``seam-commitment-digest.v7.md``
    §1): v6's thirteen fields in v6's order with four changed::

        ENC(0)  = F("seam-commitment-digest:v7")
        ENC(4)  = 0x00 | 0x01 ‖ F(session) ‖ digest[32]          (v7_field_4)
        ENC(6)  = 0x00 ‖ F(level) | 0x01 ‖ F(trust_basis)        (v7_field_6)
        ENC(10) = 0x00 | 0x01 ‖ be64(32) ‖ gate_digest_v2        over the whole Gate body v2 or v3
        ENC(12) = 0x00 | 0x01 ‖ F(env)                           the CHAIN's env; no governing doc needed

    Field 10 comes from ``gate_v2`` (the exact Gate body v2/v3 bytes, strictly decoded and digested here;
    a body v1 refuses ``v7_refuses_gate_body_v1``) or, digest-only (the vectors), from ``gate_digest_v2``
    (32 bytes). ``env`` is ``"sandbox"`` / ``"live"`` or absent (``env_not_sandbox_or_live`` otherwise).
    Fields 1-3, 5, 7-9 and 11 read as in v6 (``explanation`` / ``explanation_digest``, ``selection`` /
    ``selection_digest``, ``governing_doc_sha256``). Raises :class:`CommitmentRefused`."""
    body = commitment.get("gate_v2")
    if body is not None and _bytes_or_hex(body)[:1] == bytes([GATE_BODY_V1]):
        raise CommitmentRefused("v7_refuses_gate_body_v1")
    slots = _v7_slots(COMMITMENT_DIGEST_V7_DOMAIN, commitment)
    return hashlib.sha256(b"".join(slots)).hexdigest()


#: The seal kinds of a person's decision, with the model's answer and in an outage of the model.
PERSON_SEAL_KINDS = ("person_decided", "person_decided_in_outage")


def _refuse_gate_body_v4(raw: bytes) -> None:
    if raw[:1] == b"\x04":
        raise CommitmentRefused(
            "gate_seal_body_unknown_version", "a Gate body v4 is sealed under v8 only"
        )


def _v7_slots(domain: str, commitment: dict) -> list[bytes]:
    """Fields 0-12 as v7 and v8 both write them, under ``domain``."""
    env = commitment.get("env")
    env_b = None if env is None else _env_input(env)
    body = commitment.get("gate_v2")
    if body is not None:
        if commitment.get("gate_digest_v2") is not None:
            raise ValueError("gate_v2 and gate_digest_v2 are exclusive")
        raw = _bytes_or_hex(body)
        if domain == COMMITMENT_DIGEST_V7_DOMAIN:
            _refuse_gate_body_v4(raw)
        gate = _gate_seal_reader()(raw)[0]
    else:
        gate = _slot_input(commitment, "gate_digest_v2")
    if commitment.get("selection") is None:
        field_9 = _slot32(_slot_input(commitment, "selection_digest"))
    else:
        field_9 = _selection_slot(commitment)
    return [
        _be64_frame(domain.encode()),
        _be64_frame(commitment["id"].encode()),
        _be64_frame(commitment["action"].encode()),
        _be64_frame(commitment["authority"].encode()),
        v7_field_4(commitment.get("supersedes")),
        _be64_frame(commitment["auth_method"].encode()),
        v7_field_6(commitment["trust_basis"], commitment.get("committer") or ""),
        _be64_frame((commitment.get("committer") or "").encode()),
        _be64_frame(_commitment_explanation_digest(commitment)),
        field_9,
        _slot32(gate),
        _slot32(_slot_input(commitment, "governing_doc_sha256")),
        _env_slot(env_b),
    ]


def items_hash(body: Optional[bytes]) -> bytes:
    """``SHA-256(F("seam-items:v1") ‖ items_body)``, 32 raw bytes. A decision with no items (``None``)
    has the hash of nothing."""
    return hashlib.sha256(_be64_frame(b"seam-items:v1") + (body or b"")).digest()


def requester_hash(body: Optional[bytes]) -> bytes:
    """``SHA-256(F("seam-requester:v1") ‖ requester_body)``, 32 raw bytes. A decision with no requester
    (``None``) has the hash of nothing."""
    return hashlib.sha256(_be64_frame(b"seam-requester:v1") + (body or b"")).digest()


def _content_hash(name: str, given: Optional[dict], nothing: bytes) -> bytes:
    """The hash v8 signs for ``commitment["items"]`` or ``["requester"]``: ``nothing`` when absent."""
    if given is None:
        return nothing
    digest = _bytes_or_hex(given.get("digest") or b"")
    if not digest:
        raise CommitmentRefused(f"{name}_hash_missing")
    if len(digest) != 32:
        raise CommitmentRefused("digest_length", f"{name}: got {len(digest)} bytes")
    return digest


def _critical_types_slot(types: list[int]) -> bytes:
    """v8 field 14: ``F(be16 ‖ be16 ‖ ...)`` over the critical item types, strictly rising."""
    if not isinstance(types, (list, tuple)):
        raise CommitmentRefused("critical_types_form", "not a list")
    last = 0x7FFF
    for t in types:
        if isinstance(t, bool) or not isinstance(t, int) or not last < t <= 0xFFFF:
            raise CommitmentRefused("critical_types_form", repr(t))
        last = t
    return _be64_frame(b"".join(struct.pack(">H", t) for t in types))


def _v8_slots(commitment: dict) -> list[bytes]:
    items, requester = commitment.get("items"), commitment.get("requester")
    return [
        *_v7_slots(COMMITMENT_DIGEST_V8_DOMAIN, commitment),
        _be64_frame(_content_hash("items", items, items_hash(None))),
        _critical_types_slot([] if items is None else items.get("critical_types")),
        _be64_frame(_content_hash("requester", requester, requester_hash(None))),
    ]


def commitment_digest_v8(commitment: dict) -> str:
    """``seam-commitment-digest:v8`` (hex): v7's thirteen fields (tag ``:v8``) plus three::

        ENC(13) = F(items_hash)       ENC(14) = F(be16 of each critical item type)
        ENC(15) = F(requester_hash)

    Fields 0-12 are read as :func:`commitment_digest_v7` reads them; a v8 record may have no Gate body.
    ``items`` is ``{"digest", "critical_types"}`` and ``requester`` is ``{"digest"}`` (32 bytes, raw or
    hex); absent means the decision has none, which signs the hash of nothing. Only the hashes are read
    here: :func:`seam_sdk.verify_commitment_proof` also checks a shown body against them. Raises
    :class:`CommitmentRefused`."""
    return hashlib.sha256(b"".join(_v8_slots(commitment))).hexdigest()


def _v7_projected(commitment: dict, person_reader: bool) -> dict:
    """The v7 reading of a commitment-shaped record (seam-runtime ``project_commitment``, v7 §2a): the
    exact Gate body v2/v3 (``gate_v2``, field 15) and the chain env (``env``, field 14) are both
    required; a Gate body v1 (``gate_body``, field 13) beside or instead refuses; a ``person_decided``
    body (seal kind 6) is refused unless the caller runs the reader rule. Raw v6 ``trailers`` are not a
    v7 input. Returns the commitment with ``gate_v2`` as checked bytes."""
    if commitment.get("trailers") is not None:
        raise CommitmentRefused(
            "v7_trailers_not_read", "a v7 record is read from gate_v2 and env"
        )
    v1 = commitment.get("gate_body")
    body = commitment.get("gate_v2")
    if v1 is not None and body is not None:
        raise CommitmentRefused("gate_v1_and_v2")
    # A bare v1 ``gate_digest`` is a field-13 value: v7 has no slot for it (audit 188 sweep).
    if v1 is not None or commitment.get("gate_digest") is not None:
        raise CommitmentRefused("v7_refuses_gate_body_v1")
    if body is None:
        raise CommitmentRefused("v7_gate_v2_missing")
    raw = _bytes_or_hex(body)
    _refuse_gate_body_v4(raw)
    _, seal_kind = _gate_seal_reader()(raw)
    if seal_kind in PERSON_SEAL_KINDS and not person_reader:
        raise CommitmentRefused("seal_person_decided_unchecked")
    env = commitment.get("env")
    if env is None:
        raise CommitmentRefused("v7_env_missing")
    _env_input(env)
    return {**commitment, "gate_v2": raw}


def _v8_projected(commitment: dict, person_reader: bool) -> dict:
    """The v8 reading of a commitment-shaped record: as v7's, but the Gate body may be absent. A person's
    decision is made at the Gate, so its entry without a Gate body is refused."""
    if commitment.get("trailers") is not None:
        raise CommitmentRefused(
            "v8_trailers_not_read", "a v8 record is read from its members"
        )
    if (
        commitment.get("gate_body") is not None
        or commitment.get("gate_digest") is not None
    ):
        raise CommitmentRefused("public_gate_v1")
    if commitment.get("env") is None:
        raise CommitmentRefused("public_env_missing")
    body = commitment.get("gate_v2")
    if body is None:
        # A Gate digest with no body is one no check here can read: the seal kind, the person route
        # and the selection all hang off the body (audit 188 F1).
        if commitment.get("gate_digest_v2") is not None:
            raise CommitmentRefused("gate_digest_without_body")
        entries = commitment.get("explanation") or []
        if any(e.get("kind") == PERSON_DECISION_KIND for e in entries):
            raise CommitmentRefused("person_decision_without_gate")
        return commitment
    raw = _bytes_or_hex(body)
    _, seal_kind = _gate_seal_reader()(raw)
    if seal_kind in PERSON_SEAL_KINDS and not person_reader:
        raise CommitmentRefused("seal_person_decided_unchecked")
    return {**commitment, "gate_v2": raw}


def _tct_commitment_digest(
    version: str, commitment: dict, *, person_reader: bool = False
) -> str:
    """The digest :func:`verify_tct` compares, under the selected ``version`` only. Under v6 fields 10-12
    come from the raw ``trailers`` only, never from values beside them (VG1). A commitment without raw
    ``trailers`` is a served one: its ``gate_body`` / ``governing_doc_sha256`` / ``env`` projection is
    rebuilt into the trailers (:func:`served_commitment_trailers`, #420), so a governed record fetched
    through ``GetCommitmentProof`` verifies. A bare ``gate_digest`` beside is never a source: it must agree
    with the digest recomputed over the Gate body, so with no body it refuses.

    Under v7 the record is read as seam-runtime's ``project_commitment`` reads a served ``Commitment``
    (:func:`_v7_projected`: ``gate_v2`` and ``env`` required, a kind-6 body refused unless
    ``person_reader``); v5 and v6 refuse a ``gate_v2`` (``gate_body_v2_outside_v7``). Under v8
    (:func:`_v8_projected`) the Gate body may be absent. Items and requester are v8's: an older digest
    does not sign them, so beside one they are refused (``public_field_needs_v8``)."""
    row = _COMMITMENT_VERSIONS[version]
    if not row.content_fields and (
        commitment.get("items") is not None or commitment.get("requester") is not None
    ):
        raise CommitmentRefused("public_field_needs_v8")
    if not row.gate_sealed and (
        commitment.get("gate_v2") is not None
        or commitment.get("gate_digest_v2") is not None
    ):
        raise CommitmentRefused("gate_body_v2_outside_v7")
    # Field 10 of v5 only: v6 refuses it in its own reader; v7 and v8 have no slot (audit 188 sweep).
    if row.gate_sealed and commitment.get("certificate_digest") is not None:
        raise CommitmentRefused("certificate_digest_outside_v5")
    return row.digest(commitment, person_reader)


def _v5_tct_digest(commitment: dict, _person_reader: bool) -> str:
    if commitment.get("gate_body") is not None:
        raise CommitmentRefused("v5_refuses_gate_block")
    return _seam_commitment_digest(_v5_commitment_input(commitment))


def _v6_tct_digest(commitment: dict, _person_reader: bool) -> str:
    if commitment.get("trailers") is None:
        served = served_commitment_trailers(
            commitment.get("gate_body"),
            commitment.get("governing_doc_sha256"),
            commitment.get("env"),
        )
        commitment = {
            **commitment,
            "trailers": served,
            "governing_doc_sha256": None,
            "env": None,
        }
    elif commitment.get("gate_body") is not None or commitment.get("env") is not None:
        # The raw trailers are the only source: a served projection beside them is refused, as in
        # every port, never compared.
        raise CommitmentRefused(
            "served_projection_beside_trailers",
            "gate_body / env beside raw trailers",
        )
    return commitment_digest_v6(commitment)


def _v7_tct_digest(commitment: dict, person_reader: bool) -> str:
    return commitment_digest_v7(_v7_projected(commitment, person_reader))


def _v8_tct_digest(commitment: dict, person_reader: bool) -> str:
    return commitment_digest_v8(_v8_projected(commitment, person_reader))


class _CommitmentVersion(_NamedTuple):
    """What one commitment digest version is, for every place that depends on it. No field has a
    default: a new version is one new row, and a row that leaves a question open does not construct."""

    #: The digest's domain tag (field 0).
    domain: str
    #: Whether the statement carries ``commitment_digest_domain`` (all but v5).
    names_domain: bool
    #: The one ``0x06`` body version its raw trailers may hold; ``None``: not read from trailers.
    governing_body_version: Optional[int]
    #: Whether its raw trailers may hold a ``0x05`` Gate body v1.
    gate_trailer: bool
    #: Whether it may seal a Gate body v2/v3 (``gate_v2``; v7 always does, v8 may not): the record is
    #: then read with the person decision, seal kind and environment rules. Every other version refuses
    #: a ``gate_v2``.
    gate_sealed: bool
    #: Whether it signs ``items`` and ``requester``. Every other version refuses them.
    content_fields: bool
    #: ``(commitment, person_reader) -> hex``: the digest a token's statement is compared with.
    digest: Callable[[dict, bool], str]


#: The one table of commitment digest versions. No code outside it asks for a version by name.
_COMMITMENT_VERSIONS: dict[str, _CommitmentVersion] = {
    "v5": _CommitmentVersion(
        domain=COMMITMENT_DIGEST_V5_DOMAIN,
        names_domain=False,
        governing_body_version=GOVERNING_BODY_V1,
        gate_trailer=False,
        gate_sealed=False,
        content_fields=False,
        digest=_v5_tct_digest,
    ),
    "v6": _CommitmentVersion(
        domain=COMMITMENT_DIGEST_V6_DOMAIN,
        names_domain=True,
        governing_body_version=GOVERNING_BODY_V2,
        gate_trailer=True,
        gate_sealed=False,
        content_fields=False,
        digest=_v6_tct_digest,
    ),
    "v7": _CommitmentVersion(
        domain=COMMITMENT_DIGEST_V7_DOMAIN,
        names_domain=True,
        governing_body_version=None,
        gate_trailer=False,
        gate_sealed=True,
        content_fields=False,
        digest=_v7_tct_digest,
    ),
    "v8": _CommitmentVersion(
        domain=COMMITMENT_DIGEST_V8_DOMAIN,
        names_domain=True,
        governing_body_version=None,
        gate_trailer=False,
        gate_sealed=True,
        content_fields=True,
        digest=_v8_tct_digest,
    ),
}


TCT_V8_HEADER = b'{"alg":"EdDSA","typ":"aitp-tct+jwt"}'
"""The one protected-header text a token carrying a v8 statement may have."""


def _is_v8_statement(stmt) -> bool:
    """Whether ``stmt`` selects v8. A statement that selects nothing is left to the callers to refuse."""
    try:
        return _select_statement_version(stmt) == "v8"
    except CommitmentRefused:
        return False


def _tct_envelope(issuer_aid: str, tct_jws: str, now_s: Optional[int]) -> dict:
    """The TCT envelope checks :func:`verify_tct` and :func:`verify_commitment_proof` share: the seal-key
    certificate under the pinned issuer, the EdDSA JWS under the certified seal key, ``typ`` / ``alg``,
    the ``ver``, ``iss == sub == aud``, ``cnf.jkt``, an integer ``iat`` inside the certificate window and an
    integer ``exp``, both read with the runtime's :data:`TCT_CLOCK_SKEW_S`, the ``grants`` marker and the
    exact ``ext`` member set. The three segments are strict unpadded base64url and the signature check is
    the strict one. Returns the verified payload; raises on anything
    else (the caller fails closed)."""
    parts = tct_jws.split(".")
    if len(parts) != 3 or not all(parts):
        raise CommitmentRefused("tct_not_compact_jws")
    try:
        header_raw, payload_raw, sig = (_b64url_decode_strict(p) for p in parts)
    except ValueError:
        raise CommitmentRefused("tct_segment_not_base64url") from None
    # S-4 (1): read the seal-key certificate member from the not-yet-verified payload (parsed with the
    # duplicate-key guard): the token's signer is only known once the certificate names it.
    try:
        payload = _strict_json(payload_raw)
    except ValueError:
        raise CommitmentRefused("tct_payload_shape") from None
    if not isinstance(payload, dict) or not isinstance(payload.get("ext"), dict):
        raise CommitmentRefused("tct_payload_shape")
    peeked = payload["ext"].get(SEAL_KEY_CERT_EXT_KEY)
    cert_bytes, cert_sig = _seal_key_cert_member(peeked)
    # (2) the certificate, under the PINNED issuer it must name.
    cert = verify_seal_key_cert(issuer_aid, cert_bytes, cert_sig)
    if cert is None:
        raise CommitmentRefused("seal_key_cert_unverified")
    seal_aid = "aid:pubkey:" + _b64url_nopad(cert.seal_pk)
    # (3) the token as a self-attestation by the certified seal key.
    if not _ed25519_verify_strict(
        cert.seal_pk, sig, f"{parts[0]}.{parts[1]}".encode("ascii")
    ):
        raise CommitmentRefused("tct_unverified")
    try:
        header = _strict_json(header_raw)
    except ValueError:
        raise CommitmentRefused("tct_header") from None
    if (
        not isinstance(header, dict)
        or header.get("alg") != "EdDSA"
        or header.get("typ") != "aitp-tct+jwt"
    ):
        raise CommitmentRefused("tct_header")
    # A v8 statement's header is one exact text (audit 188 F5): no other key order, no other member.
    # Older tokens keep the JSON reading above.
    if header_raw != TCT_V8_HEADER and _is_v8_statement(
        payload["ext"].get(COMMITMENT_EXT_KEY)
    ):
        raise CommitmentRefused("tct_header")
    if payload.get("ver") != TCT_VER:
        raise CommitmentRefused("tct_ver")
    if not (payload.get("iss") == payload.get("sub") == payload.get("aud") == seal_aid):
        raise CommitmentRefused("tct_subject")
    cnf = payload.get("cnf")
    if not isinstance(cnf, dict) or cnf.get("jkt") != _jwk_thumbprint(cert.seal_pk):
        raise CommitmentRefused("tct_cnf")
    if payload["ext"].get(SEAL_KEY_CERT_EXT_KEY) != peeked:
        raise CommitmentRefused("tct_cert_member")
    # (4) iat inside the certificate window, no grace. `bool` subclasses `int`: refuse it first.
    iat = payload.get("iat")
    if isinstance(iat, bool) or not isinstance(iat, int):
        raise CommitmentRefused("tct_iat")
    t = iat * 1000
    if not (-(2**63) <= t <= _I64_MAX):
        raise CommitmentRefused("tct_iat")
    if not (cert.not_before_ms <= t <= cert.not_after_ms):
        raise CommitmentRefused("tct_iat_outside_cert_window")
    # ``exp`` is an integer, as ``iat`` is: a string, a bool (which subclasses ``int``) or any float
    # spelling is refused, never rounded, and so is a value past int64.
    exp = payload.get("exp")
    if (
        isinstance(exp, bool)
        or not isinstance(exp, int)
        or not -(2**63) <= exp <= _I64_MAX
    ):
        raise CommitmentRefused("tct_exp")
    now = now_s if now_s is not None else int(time.time())
    if iat > now + TCT_CLOCK_SKEW_S:
        raise CommitmentRefused("tct_not_yet_valid")
    if exp < now - TCT_CLOCK_SKEW_S:
        raise CommitmentRefused("tct_expired")
    if payload.get("grants") != [ATTESTATION_GRANT]:
        raise CommitmentRefused("tct_grants")
    ext = payload.get("ext")
    if not isinstance(ext, dict) or set(ext) != {
        COMMITMENT_EXT_KEY,
        SEAL_KEY_CERT_EXT_KEY,
    }:
        raise CommitmentRefused("tct_ext_members")
    return payload


# ── person-decision.v1 (seam-person-decision-v1): the byte constructions and the offline check ────────
#
# Here, not in `_person_decision.py`, because the voter check (`verify_voter_record`) branches on the
# entry's kind and this file stays loadable as a single file (no package imports). See
# :mod:`seam_sdk._person_decision` for the framing, the sign helper and the reader rule.

#: The explanation kind word of a person's decision (person-decision.v1): its voter record is signed
#: under ``seam-person-decision-v1``, and only a reader that runs the reader rule may accept it.
PERSON_DECISION_KIND = "person_decision"

#: The domain tag, framed first in both ``content`` and ``signed`` (FROZEN: a change is a ``-v2`` tag).
PERSON_DECISION_DOMAIN = b"seam-person-decision-v1"
#: The runtime's admission default for ``expires_at_ms - issued_at_ms``
#: (``SEAM_PERSON_DECISION_MAX_LIFETIME_MS``). Admission only: no reader applies it.
PERSON_DECISION_MAX_LIFETIME_MS_DEFAULT = 15 * 60 * 1000
#: :func:`sign_person_decision`'s default lifetime (5 minutes).
PERSON_DECISION_DEFAULT_LIFETIME_MS = 5 * 60 * 1000

_PD_U64_MAX = 2**64 - 1
_PD_SIG_LEN = 64
# The P-256 group order, for the explicit low-S rule.
_P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_ED25519_PREFIXES = ("aid:pubkey:ed25519:", "aid:pubkey:")
_P256_PREFIX = "aid:pubkey:p256:"


def _pd_frame(x: bytes) -> bytes:
    if len(x) > 0xFFFFFFFF:
        raise ValueError("a framed field is over u32::MAX bytes")
    return struct.pack("<I", len(x)) + x


def _pd_u64(name: str, v: object) -> int:
    if isinstance(v, bool) or not isinstance(v, int) or not 0 <= v <= _PD_U64_MAX:
        raise ValueError(f"{name} must be an integer in [0, 2**64 - 1]")
    return v


def _case_digest_bytes(case_digest: str | bytes) -> bytes:
    """``sha256:<64 lowercase hex>`` (an answer's ``inputs_hash``) or its 32 raw bytes."""
    if isinstance(case_digest, str):
        hx = case_digest[len("sha256:") :] if case_digest.startswith("sha256:") else ""
        if len(hx) != 64 or not all(c in "0123456789abcdef" for c in hx):
            raise ValueError(
                "case_digest must be 'sha256:<64 lowercase hex>' or 32 raw bytes"
            )
        return bytes.fromhex(hx)
    b = bytes(case_digest)
    if len(b) != 32:
        raise ValueError(f"case_digest must be 32 bytes, got {len(b)}")
    return b


def person_decision_content(
    tenant: str,
    namespace: str,
    decision_id: str,
    case_digest: str | bytes,
    action: str,
) -> bytes:
    """``content`` (32 raw bytes): what the person decided. ``case_digest`` is the answer's
    ``inputs_hash`` (``sha256:<hex>`` or its raw 32 bytes); it is hashed raw, never framed."""
    m = (
        _pd_frame(PERSON_DECISION_DOMAIN)
        + _pd_frame(tenant.encode())
        + _pd_frame(namespace.encode())
        + _pd_frame(decision_id.encode())
        + _case_digest_bytes(case_digest)
        + _pd_frame(action.encode())
    )
    return hashlib.sha256(m).digest()


def person_decision_signed(
    issuer: str,
    audience: str,
    voter_aid: str,
    participant: str,
    content: bytes,
    issued_at_ms: int,
    expires_at_ms: int,
    reason: str = "",
) -> bytes:
    """``signed``: the exact bytes the person's key signs. ``content`` is
    :func:`person_decision_content` (32 raw bytes, never framed); the times are ``be64``."""
    content = bytes(content)
    if len(content) != 32:
        raise ValueError(f"content must be 32 bytes, got {len(content)}")
    return b"".join(
        (
            _pd_frame(PERSON_DECISION_DOMAIN),
            _pd_frame(issuer.encode()),
            _pd_frame(audience.encode()),
            _pd_frame(voter_aid.encode()),
            _pd_frame(participant.encode()),
            content,
            struct.pack(">Q", _pd_u64("issued_at_ms", issued_at_ms)),
            struct.pack(">Q", _pd_u64("expires_at_ms", expires_at_ms)),
            _pd_frame(reason.encode()),
        )
    )


def _p256_public_key(aid: str):
    from cryptography.hazmat.primitives.asymmetric import ec

    try:
        raw = _b64url_decode_strict(aid[len(_P256_PREFIX) :])
        if len(raw) != 33 or raw[0] not in (2, 3):
            return None
        return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw)
    except Exception:
        return None


def _canonical_aid(aid: str) -> str:
    """The one spelling that names ``aid``'s key: ``aid:pubkey:<id>`` is ``aid:pubkey:ed25519:<id>``, every other
    text is itself. Two AIDs under which :func:`person_decision_signature_ok` passed have equal results exactly
    when their keys are equal, because it decodes strictly."""
    head, sep, key = str(aid).partition("aid:pubkey:")
    if sep and not head and ":" not in key:
        return "aid:pubkey:ed25519:" + key
    return aid


def person_decision_signature_ok(
    voter_aid: str, signed: bytes, signature: bytes
) -> bool:
    """Whether ``signature`` is ``voter_aid``'s over ``signed``, by the algorithm the AID pins: exactly 64
    bytes; Ed25519 strict (a non-canonical ``S`` or a small-order key or ``R`` refuses), or P-256 ES256
    over one SHA-256 of ``signed``, raw ``R ‖ S``, with ``0 < R < n`` and ``0 < S <= n/2`` (a high-S twin
    refuses). An AID of any other form, or one that does not decode, is ``False``. Never raises."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

    try:
        sig, msg = bytes(signature), bytes(signed)
        if len(sig) != _PD_SIG_LEN or not isinstance(voter_aid, str):
            return False
        if voter_aid.startswith(_P256_PREFIX):
            pk = _p256_public_key(voter_aid)
            if pk is None:
                return False
            r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
            if not (0 < r < _P256_N and 0 < s <= _P256_N // 2):
                return False
            try:
                pk.verify(encode_dss_signature(r, s), msg, ec.ECDSA(hashes.SHA256()))
            except InvalidSignature:
                return False
            return True
        for prefix in _ED25519_PREFIXES:
            if voter_aid.startswith(prefix):
                rest = voter_aid[len(prefix) :]
                if ":" in rest:
                    return False
                return _ed25519_verify_strict(_b64url_decode_strict(rest), sig, msg)
        return False
    except Exception:
        return False


def person_decision_offline_window_holds(
    issued_at_ms: int, expires_at_ms: int, accepted_at_ms: int
) -> bool:
    """The frozen offline rule every reader applies: ``issued <= expires``, ``issued <= accepted + 60 s``
    (in u64, saturating) and ``accepted <= expires``. There is no maximum lifetime offline."""
    try:
        i, e, a = (
            _pd_u64("issued_at_ms", issued_at_ms),
            _pd_u64("expires_at_ms", expires_at_ms),
            _pd_u64("accepted_at_ms", accepted_at_ms),
        )
    except ValueError:
        return False
    return i <= e and i <= min(a + VOTER_POP_MAX_SKEW_MS, _PD_U64_MAX) and a <= e


# ── the Gate seal reader (record format v7) ──────────────────────────────────────────────────────────
#
# The v7 digest's field 10 and the v7 reading of a served commitment need a strict Gate body v2/v3
# decoder, which lives in `_gate_v2.py` / `_gate_v3.py`. This file stays loadable as a single file, so the
# decoder is registered here when the package imports `_gate_v3` (`seam_sdk` always does). Loaded alone,
# a v7 record with a Gate body is refused (`gate_seal_reader_unavailable`); a bare `gate_digest_v2` still
# reads.

_GATE_SEAL_READER: Optional[Any] = None


def _gate_seal_reader():
    """``body -> (seam-gate-digest:v2 [32], seal kind word or None)``, strictly decoded (raises)."""
    if _GATE_SEAL_READER is None:
        raise CommitmentRefused(
            "gate_seal_reader_unavailable",
            "a Gate body v2/v3 needs seam_sdk._gate_v3 (import the package)",
        )
    return _GATE_SEAL_READER
