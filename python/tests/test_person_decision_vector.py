"""person-decision.v1: every row of ``conformance/person_decision_v1_vector.json`` (seam-runtime's frozen
vector), and the sign helper.

Each case rebuilds ``content`` and ``signed`` byte for byte, then reads the offline verdict in the spec's
order: the signature first (``bad_signature``), then the offline window (``lifetime``). The admission
default (a 15-minute maximum lifetime) is the runtime's alone; the sign helper refuses what it would.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from seam_sdk import (
    PERSON_DECISION_DEFAULT_LIFETIME_MS,
    PERSON_DECISION_DOMAIN,
    PERSON_DECISION_MAX_LIFETIME_MS_DEFAULT,
    PersonDecisionProof,
    person_decision_content,
    person_decision_offline_window_holds,
    person_decision_signature_ok,
    person_decision_signed,
    sign_person_decision,
)
from seam_sdk._gen.seam.api.v1 import seam_pb2 as pb
from seam_sdk.ids import InvalidDecisionIdError

VECTOR = json.loads(
    (
        Path(__file__).resolve().parents[2]
        / "conformance"
        / "person_decision_v1_vector.json"
    ).read_text()
)
CASES = {c["name"]: c for c in VECTOR["cases"]}
# RFC 8032 §7.1 test 1: the vector's `ed25519` voter key.
RFC8032_SEED = bytes.fromhex(
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
)


def _built(f: dict) -> tuple[bytes, bytes]:
    content = person_decision_content(
        f["tenant"], f["namespace"], f["decision_id"], f["case_digest"], f["action"]
    )
    signed = person_decision_signed(
        f["issuer"],
        f["audience"],
        f["voter_aid"],
        f["participant"],
        content,
        f["issued_at_ms"],
        f["expires_at_ms"],
        f["reason"],
    )
    return content, signed


def _offline(case: dict) -> str:
    f = case["fields"]
    _, signed = _built(f)
    if not person_decision_signature_ok(
        f["voter_aid"], signed, bytes.fromhex(case["signature_hex"])
    ):
        return "bad_signature"
    if not person_decision_offline_window_holds(
        f["issued_at_ms"], f["expires_at_ms"], f["accepted_at_ms"]
    ):
        return "lifetime"
    return "ok"


def test_the_vector_is_the_one_this_reader_knows():
    assert VECTOR["domain"].encode() == PERSON_DECISION_DOMAIN
    assert VECTOR["skew_ms"] == 60_000
    assert (
        VECTOR["admission_max_lifetime_ms_default"]
        == PERSON_DECISION_MAX_LIFETIME_MS_DEFAULT
    )
    assert len(CASES) == len(VECTOR["cases"]) == 32


@pytest.mark.parametrize("case", VECTOR["cases"], ids=lambda c: c["name"])
def test_every_case_builds_its_bytes_and_reads_its_verdict(case):
    content, signed = _built(case["fields"])
    assert content.hex() == case["content_hex"]
    assert signed.hex() == case["signed_hex"]
    assert _offline(case) == case["expect"]["offline"]


def test_the_case_digest_reads_as_text_or_raw_bytes():
    f = CASES["ed25519"]["fields"]
    raw = bytes.fromhex(f["case_digest"][len("sha256:") :])
    assert person_decision_content(
        f["tenant"], f["namespace"], f["decision_id"], raw, f["action"]
    ) == bytes.fromhex(CASES["ed25519"]["content_hex"])
    for bad in ("sha256:" + "A" * 64, "sha256:" + "a" * 63, "a" * 64, b"\x00" * 31):
        with pytest.raises(ValueError):
            person_decision_content("t", "n", "d", bad, "a")


def test_the_offline_window_has_no_maximum():
    assert person_decision_offline_window_holds(0, 2**64 - 1, 5)
    assert not person_decision_offline_window_holds(10, 9, 9)
    assert person_decision_offline_window_holds(60_000, 70_000, 0)
    assert not person_decision_offline_window_holds(60_001, 70_000, 0)
    assert not person_decision_offline_window_holds(0, 10, 11)
    assert person_decision_offline_window_holds(2**64 - 1, 2**64 - 1, 2**64 - 1)
    assert not person_decision_offline_window_holds(True, 1, 1)


def test_an_aid_of_another_form_never_verifies():
    case = CASES["ed25519"]
    _, signed = _built(case["fields"])
    sig = bytes.fromhex(case["signature_hex"])
    aid = case["fields"]["voter_aid"]
    assert person_decision_signature_ok(aid, signed, sig)
    bare = "aid:pubkey:" + aid[len("aid:pubkey:ed25519:") :]
    assert person_decision_signature_ok(bare, signed, sig)
    for other in ("aid:pubkey:p256:" + aid[19:], "aid:key:x", aid + "=", ""):
        assert not person_decision_signature_ok(other, signed, sig)


# ── the sign helper ──────────────────────────────────────────────────────────────────────────────────


def _sign_fields(f: dict, key, **kw) -> PersonDecisionProof:
    return sign_person_decision(
        key,
        tenant=f["tenant"],
        namespace=f["namespace"],
        decision_id=f["decision_id"],
        case_digest=f["case_digest"],
        action=f["action"],
        issuer=f["issuer"],
        participant=f["participant"],
        reason=f["reason"],
        audience=f["audience"],
        **kw,
    )


def test_the_sign_helper_reproduces_the_ed25519_row():
    case = CASES["ed25519"]
    f = case["fields"]
    p = _sign_fields(
        f,
        RFC8032_SEED,
        issued_at_ms=f["issued_at_ms"],
        expires_at_ms=f["expires_at_ms"],
    )
    assert p.voter_aid == f["voter_aid"]
    assert p.content_digest.hex() == case["content_hex"]
    assert p.signature.hex() == case["signature_hex"]  # Ed25519 is deterministic


def test_a_p256_signature_round_trips_low_s():
    f = CASES["p256"]["fields"]
    key = ec.generate_private_key(ec.SECP256R1())
    for _ in range(8):  # ECDSA is randomised: low-S must hold on every draw
        p = _sign_fields(key=key, f=f, issued_at_ms=1000, expires_at_ms=2000)
        assert p.voter_aid.startswith("aid:pubkey:p256:")
        assert int.from_bytes(p.signature[32:], "big") <= (
            0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551 // 2
        )
        signed = person_decision_signed(
            f["issuer"],
            f["audience"],
            p.voter_aid,
            f["participant"],
            p.content_digest,
            1000,
            2000,
            f["reason"],
        )
        assert person_decision_signature_ok(p.voter_aid, signed, p.signature)


def test_the_default_window_is_five_minutes_from_now():
    f = CASES["ed25519"]["fields"]
    p = _sign_fields(f, RFC8032_SEED)
    assert p.expires_at_ms - p.issued_at_ms == PERSON_DECISION_DEFAULT_LIFETIME_MS
    p2 = _sign_fields(f, RFC8032_SEED, issued_at_ms=5)
    assert (p2.issued_at_ms, p2.expires_at_ms) == (5, 5 + 300_000)


@pytest.mark.parametrize(
    "window",
    [
        dict(issued_at_ms=10, expires_at_ms=9),
        dict(issued_at_ms=0, expires_at_ms=PERSON_DECISION_MAX_LIFETIME_MS_DEFAULT + 1),
        dict(issued_at_ms=-1, expires_at_ms=5),
    ],
    ids=["issued_after_expiry", "over_15_minutes", "negative"],
)
def test_the_sign_helper_refuses_a_window_admission_would(window):
    with pytest.raises(ValueError):
        _sign_fields(CASES["ed25519"]["fields"], RFC8032_SEED, **window)


def test_the_sign_helper_refuses_a_non_canonical_decision_id():
    f = dict(CASES["ed25519"]["fields"])
    for bad in ("dec:acme:s1", f["decision_id"].upper(), "x"):
        f["decision_id"] = bad
        with pytest.raises(InvalidDecisionIdError):
            _sign_fields(f, RFC8032_SEED)


def test_the_sign_helper_refuses_another_key_type():
    f = CASES["ed25519"]["fields"]
    with pytest.raises(TypeError):
        _sign_fields(f, "seed")
    with pytest.raises(ValueError):
        _sign_fields(f, ec.generate_private_key(ec.SECP384R1()))


def test_to_pb_and_to_rest():
    f = CASES["ed25519"]["fields"]
    p = _sign_fields(f, RFC8032_SEED, issued_at_ms=1, expires_at_ms=2)
    m = p.to_pb()
    assert isinstance(m, pb.PersonDecision)
    assert m.participant == f["participant"] and m.reason == f["reason"]
    pop = m.proof.pop
    assert (pop.voter_aid, pop.issued_at_ms, pop.expires_at_ms) == (p.voter_aid, 1, 2)
    assert pop.signature == p.signature
    rest = p.to_rest()
    assert rest["participant"] == f["participant"] and rest["reason"] == f["reason"]
    assert rest["proof"] == p.pop.to_rest()
