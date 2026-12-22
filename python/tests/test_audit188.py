"""Audit 188: what a caller can give a reader beside the signed record, and the edges the readers share.

F1: a v8 commitment with ``gate_digest_v2`` and no ``gate_v2`` fills the Gate slot without its body, so no
Gate, seal-kind or person rule can run: refused (``gate_digest_without_body``). F2: v8's items and
requester on a v5, v6 or v7 token are refused (``public_field_needs_v8``). The sweep: every other value a
caller can put beside a commitment that fills a signed slot unchecked, or that belongs to another version.
F4: the last second of int64. F5: a v8 token's protected header is the one exact text. F8: part proofs."""

from __future__ import annotations

import dataclasses
import base64
import copy
import json

import pytest
from seal_key_tokens import mint, seeded_seal_seed, sign
from test_commitment_v8_vectors import (
    ACCEPTED,
    DECISION,
    FORMS,
    IAT,
    ISSUER,
    SEALED_AT_MS,
    SEED,
    WHOLE,
    _proof,
)
from test_verify_tct_v7 import CASES as V7_CASES
from test_verify_tct_v7 import ISSUER as V7_ISSUER
from test_verify_tct_v7 import _tct as _v7_tct

from seam_sdk import (
    CommitmentProofRefused,
    CommitmentRefused,
    check_part_proof,
    part_proof,
    tct_jti,
    verify_commitment_proof,
    verify_tct,
)
from seam_sdk import _commitment_proof as proof_steps
from seam_sdk import _items, crypto
from seam_sdk._commitment_proof import _commitment_of

REFUSED = {c["name"]: c for c in FORMS if not c["accept"]}


def _bound_v8(case):
    decision = case.get("decision_id", DECISION)
    root = copy.deepcopy(_proof(case, tct_jti(decision, SEALED_AT_MS)))
    c, token = proof_steps._read_proof(root)
    return decision, c, token


def _v8_tct(token, c, decision):
    return verify_tct(
        ISSUER, token, c, IAT, decision_id=decision, sealed_at_ms=SEALED_AT_MS
    )


def _digest_only(c):
    """``c`` with its Gate body swapped for the body's digest."""
    slot = crypto._gate_seal_reader()(c["gate_v2"])[0]
    return {**c, "gate_v2": None, "gate_digest_v2": slot}


# ── F1: a Gate digest without its body ─────────────────────────────────────


@pytest.mark.parametrize("bound", [True, False])
def test_f1_a_v8_gate_digest_without_its_body_is_refused(bound):
    """The audit's input: ``person_route_without_an_entry`` (kind 6, no person's entry), its token real,
    the Gate body stripped and its digest given instead."""
    decision, c, token = _bound_v8(REFUSED["person_route_without_an_entry"])
    assert c["gate_v2"] is not None
    kw = (
        {"decision_id": decision, "sealed_at_ms": SEALED_AT_MS}
        if bound
        else {"decision_id": None}
    )
    assert verify_tct(ISSUER, token, c, IAT, **kw) is False
    stripped = _digest_only(c)
    # The digest is the one the token signs: only the missing body can refuse it.
    assert crypto._tct_commitment_digest(
        "v8", c, person_reader=True
    ) == crypto.commitment_digest_v8({**stripped})
    assert verify_tct(ISSUER, token, stripped, IAT, **kw) is False
    with pytest.raises(CommitmentRefused) as e:
        crypto._tct_commitment_digest("v8", stripped, person_reader=True)
    assert e.value.rule == "gate_digest_without_body"


def test_f1_a_whole_record_with_a_gate_body_still_verifies():
    case = next(
        c
        for c in ACCEPTED.values()
        if c["result"]["answer"] == "yes" and "gate_v2" in c["fields"]
    )
    decision, c, token = _bound_v8(case)
    assert _v8_tct(token, c, decision) is True
    assert _v8_tct(token, _digest_only(c), decision) is False
    # Both at once is not a way round it either.
    slot = crypto._gate_seal_reader()(c["gate_v2"])[0]
    assert _v8_tct(token, {**c, "gate_digest_v2": slot}, decision) is False


def test_f1_no_own_path_sets_a_gate_digest_v2():
    """``verify_commitment_proof`` reads the proof's members by name, and ``gate_digest_v2`` is not one."""
    decision, c, _ = _bound_v8(ACCEPTED[WHOLE])
    assert "gate_digest_v2" not in c
    root = copy.deepcopy(_proof(ACCEPTED[WHOLE], tct_jti(decision, SEALED_AT_MS)))
    assert "gate_digest_v2" not in _commitment_of(root)


def test_f1_v7_already_refused_it():
    whole = _commitment_of(V7_CASES["valid"]["proof"])
    assert _v7_tct(V7_CASES["valid"]["proof"], whole) is True
    assert _v7_tct(V7_CASES["valid"]["proof"], _digest_only(whole)) is False


# ── F2: v8's fields on an older token ──────────────────────────────────────


_ITEMS = {"digest": bytes(range(32)), "critical_types": [0xFFFF]}
_HELD_ITEMS = {"digest": bytes(range(32)), "critical_types": [0x8001]}
_REQUESTER = {"digest": bytes(range(1, 33))}


@pytest.mark.parametrize(
    "extra",
    [{"items": _ITEMS}, {"items": _HELD_ITEMS}, {"requester": _REQUESTER}],
    ids=["unknown_critical", "held", "requester"],
)
def test_f2_v8_fields_on_a_v7_token_are_refused(extra):
    """Already right here: the older digests do not sign them."""
    proof = V7_CASES["valid"]["proof"]
    whole = _commitment_of(proof)
    assert _v7_tct(proof, whole) is True
    assert _v7_tct(proof, {**whole, **extra}) is False
    with pytest.raises(CommitmentRefused) as e:
        crypto._tct_commitment_digest("v7", {**whole, **extra}, person_reader=True)
    assert e.value.rule == "public_field_needs_v8"


@pytest.mark.parametrize("version", ["v5", "v6"])
@pytest.mark.parametrize("member", ["items", "requester"])
def test_f2_v8_fields_on_v5_and_v6_are_refused(version, member):
    c = {
        "id": "c",
        "action": "a",
        "authority": "x",
        "auth_method": "m",
        "trust_basis": "t",
        member: _ITEMS if member == "items" else _REQUESTER,
    }
    with pytest.raises(CommitmentRefused) as e:
        crypto._tct_commitment_digest(version, c)
    assert e.value.rule == "public_field_needs_v8"


# ── the sweep: values of another version beside a commitment ───────────────


@pytest.mark.parametrize(
    "extra,rule",
    [
        ({"gate_digest": bytes(32)}, "v7_refuses_gate_body_v1"),
        ({"certificate_digest": bytes(32)}, "certificate_digest_outside_v5"),
    ],
    ids=["gate_digest", "certificate_digest"],
)
def test_sweep_a_foreign_gate_slot_on_v7_is_refused(extra, rule):
    proof = V7_CASES["valid"]["proof"]
    whole = _commitment_of(proof)
    assert _v7_tct(proof, {**whole, **extra}) is False
    with pytest.raises(CommitmentRefused) as e:
        crypto._tct_commitment_digest("v7", {**whole, **extra}, person_reader=True)
    assert e.value.rule == rule


@pytest.mark.parametrize(
    "extra,rule",
    [
        ({"gate_digest": bytes(32)}, "public_gate_v1"),
        ({"certificate_digest": bytes(32)}, "certificate_digest_outside_v5"),
    ],
    ids=["gate_digest", "certificate_digest"],
)
def test_sweep_a_foreign_gate_slot_on_v8_is_refused(extra, rule):
    decision, c, token = _bound_v8(ACCEPTED[WHOLE])
    assert _v8_tct(token, c, decision) is True
    assert _v8_tct(token, {**c, **extra}, decision) is False
    with pytest.raises(CommitmentRefused) as e:
        crypto._tct_commitment_digest("v8", {**c, **extra}, person_reader=True)
    assert e.value.rule == rule


@pytest.mark.parametrize("version", ["v5", "v6"])
def test_sweep_a_gate_digest_v2_before_v7_is_refused(version):
    c = {
        "id": "c",
        "action": "a",
        "authority": "x",
        "auth_method": "m",
        "trust_basis": "t",
        "gate_digest_v2": bytes(32),
    }
    with pytest.raises(CommitmentRefused) as e:
        crypto._tct_commitment_digest(version, c)
    assert e.value.rule == "gate_body_v2_outside_v7"


# ── F4: the last second of int64 ───────────────────────────────────────────


def test_f4_the_last_808_ms_of_int64_are_a_time():
    seal_ms = 9_223_372_036_854_775_807
    iat = 9_223_372_036_854_775
    jti = tct_jti(DECISION, seal_ms)
    assert proof_steps._seal_time_of(DECISION, iat, jti) == seal_ms
    assert proof_steps._seal_time_of(DECISION, iat + 1, jti) is None


# ── F5: a v8 token's header is one exact text ──────────────────────────────


_EXACT = b'{"alg":"EdDSA","typ":"aitp-tct+jwt"}'
_REORDERED = b'{"typ":"aitp-tct+jwt","alg":"EdDSA"}'
_CRIT = b'{"alg":"EdDSA","typ":"aitp-tct+jwt","crit":["x"]}'


def _reheaded(token, header):
    """``token`` with its protected header replaced and re-signed by the same seal key."""
    _, body, _ = token.split(".")
    payload = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
    return sign(seeded_seal_seed(SEED), header, payload)


@pytest.mark.parametrize("header", [_REORDERED, _CRIT], ids=["reordered", "crit"])
def test_f5_a_v8_token_with_another_header_text_is_refused(header):
    decision, c, token = _bound_v8(ACCEPTED[WHOLE])
    assert _v8_tct(token, c, decision) is True
    assert _v8_tct(_reheaded(token, _EXACT), c, decision) is True
    other = _reheaded(token, header)
    assert _v8_tct(other, c, decision) is False
    with pytest.raises(CommitmentRefused) as e:
        crypto._tct_envelope(ISSUER, other, IAT)
    assert e.value.rule == "tct_header"
    root = copy.deepcopy(_proof(ACCEPTED[WHOLE], tct_jti(decision, SEALED_AT_MS)))
    root["signed_artifact"] = list(other.encode())
    with pytest.raises(CommitmentProofRefused) as e:
        verify_commitment_proof(ISSUER, root, decision_id=decision, now_s=IAT)
    assert e.value.rule == "tct_header"


@pytest.mark.parametrize("header", [_REORDERED, _CRIT], ids=["reordered", "crit"])
def test_f5_an_older_token_keeps_reading_its_header_as_json(header):
    proof = V7_CASES["valid"]["proof"]
    token = bytes(proof["signed_artifact"]).decode()
    assert _v7_tct(proof) is True
    reheaded = _reheaded_v7(token, header)
    assert _v7_tct({**proof, "signed_artifact": list(reheaded.encode())}) is True
    assert (
        crypto._tct_envelope(V7_ISSUER, reheaded, None)["iat"]
        == json.loads(
            base64.urlsafe_b64decode(
                token.split(".")[1] + "=" * (-len(token.split(".")[1]) % 4)
            )
        )["iat"]
    )


def _reheaded_v7(token, header):
    """The v7 records' issuer seed is 32 bytes of 0x51; its seal key is the seeded one."""
    seal_seed = seeded_seal_seed(bytes([0x51]) * 32)
    _, body, _ = token.split(".")
    payload = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
    return sign(seal_seed, header, payload)


# ── F8: part proofs ────────────────────────────────────────────────────────


def _held(plain_length):
    return _items.HeldItem(
        type=0x8001,
        role=1,
        media=1,
        message_number=0,
        plain_length=plain_length,
        stored_length=plain_length,
        proof=bytes(32),
        stored_hash=bytes(32),
    )


@pytest.mark.parametrize("salt_len", [0, 31, 33])
def test_f8_a_wrong_salt_length_is_a_no_not_an_error(salt_len):
    assert check_part_proof(_held(1), bytes(salt_len), b"x") is False


@pytest.mark.parametrize("role,media", [(-1, 1), (0x100, 1), (1, -1), (1, 0x10000)])
def test_n2_a_role_or_media_out_of_range_is_a_no_not_an_error(role, media):
    """Audit 192 N2: a held item whose role is outside 0..0xFF or media outside 0..0xFFFF cannot be the
    text it was sealed with; check_part_proof answers False, never struct.error."""
    item = dataclasses.replace(_held(1), role=role, media=media)
    assert check_part_proof(item, bytes(32), b"x") is False


def test_f8_a_length_past_the_limit_is_a_no_not_an_error():
    big = 16 * 1024 * 1024 + 1
    assert check_part_proof(_held(big), bytes(32), bytes(big)) is False


def test_f8_a_right_proof_still_checks():
    salt = bytes(range(32))
    proof = part_proof(salt, 1, 1, b"hello")
    item = _items.HeldItem(
        type=0x8001,
        role=1,
        media=1,
        message_number=0,
        plain_length=5,
        stored_length=5,
        proof=proof,
        stored_hash=bytes(32),
    )
    assert check_part_proof(item, salt, b"hello") is True


@pytest.mark.parametrize("length", [0, 16 * 1024 * 1024 + 1])
def test_f8_part_proof_takes_1_byte_to_16_mib(length):
    with pytest.raises(ValueError):
        part_proof(bytes(32), 1, 1, bytes(length))


@pytest.mark.parametrize("length", [1, 16 * 1024 * 1024])
def test_f8_part_proof_edges_are_inside(length):
    assert len(part_proof(bytes(32), 1, 1, bytes(length))) == 32


def test_mint_writes_the_exact_header():
    token = mint(SEED, {"type": "seam:commitment", "commitment_digest": "00" * 32})
    head = token.split(".")[0]
    assert base64.urlsafe_b64decode(head + "=" * (-len(head) % 4)) == _EXACT
