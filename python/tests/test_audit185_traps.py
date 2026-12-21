"""Audit 185: the seven traps a v8 reader can fall into, each pinned for this SDK's reader. The page is
``contract/sealed-entry-v8/SPEC.md``; the cases are the conformance vectors, as the v8 suite reads them."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest
from seal_key_tokens import cert_member, mint, seeded_seal_seed
from test_commitment_v8_vectors import (
    ACCEPTED,
    DECISION,
    FORMS,
    IAT,
    ISSUER,
    PERSON_CASES,
    REFUSED_HERE,
    SEALED_AT_MS,
    SEED,
    WHOLE,
    _proof,
    _rest,
    _tct,
    _read_form,
    _verify,
)

from seam_sdk import (
    CommitmentProofRefused,
    CommitmentRefused,
    tct_jti,
    verify_commitment_proof,
    verify_tct,
)
from seam_sdk import _commitment_proof as proof_steps
from seam_sdk import aio, crypto
from seam_sdk.client import SeamClient

REFUSED = {c["name"]: c for c in FORMS if not c["accept"]}
#: Items and requester by their hashes only: the state is ``not_shown``.
HIDDEN = "hashes_only"


def _bound(case):
    """The case's proof under a token that names the decision; a copy, for ``_rest`` shares the case's
    ``items`` and ``requester`` objects."""
    decision = case.get("decision_id", DECISION)
    return decision, copy.deepcopy(_proof(case, tct_jti(decision, SEALED_AT_MS)))


def _resigned(root, decision):
    """``root`` under a token whose statement is the digest of what ``root`` now carries."""
    c, _ = proof_steps._read_proof(root)
    statement = {
        "type": "seam:commitment",
        "commitment_digest": crypto._tct_commitment_digest("v8", c, person_reader=True),
        "commitment_digest_domain": "seam-commitment-digest:v8",
    }
    return {**root, "signed_artifact": list(_mint(statement, decision).encode())}


def _mint(statement, decision=DECISION, member=None):
    return mint(
        SEED,
        statement,
        nb=IAT * 1000 - 1_000,
        na=IAT * 1000 + 900_000,
        iat=IAT,
        exp=4_920_825_600,
        member=member,
        edit=lambda p: p.update(jti=tct_jti(decision, SEALED_AT_MS)),
    )


# ── 1. record_too_long ─────────────────────────────────────────────────────


@pytest.mark.parametrize("length", [16 * 1024 * 1024, 16 * 1024 * 1024 + 1])
def test_1_no_record_body_is_read_here(length):
    """n/a: this SDK decodes no v7 or v8 record body, so it has no length rule to put first. A single-record
    export is refused for what it is, whatever its length, before anything in it is parsed."""
    with pytest.raises(CommitmentProofRefused) as e:
        verify_commitment_proof(ISSUER, {"record_export": "A" * length}, now_s=IAT)
    assert e.value.rule == "record_export"
    package = Path(crypto.__file__).parent
    readers = [
        p.name for p in package.glob("*.py") if "record_too_long" in p.read_text()
    ]
    assert readers == [], (
        "a record reader landed: it owes the record_too_long rule first"
    )


# ── 2. a boolean answer is a yes only for complete content ─────────────────


def test_2_every_boolean_answer_is_no_unless_complete():
    for name in (
        HIDDEN,
        "raw_items_with_held_content",
        "person_decided_with_everything",
    ):
        case = ACCEPTED[name]
        assert case["result"]["content_state"] == "not_shown"
        assert _tct(_bound(case)[1]) is False, name
    for name in ("hidden_unknown_item", "raw_unknown_item"):
        assert _tct(_bound(REFUSED[name])[1]) is False, name
    assert _tct(_bound(ACCEPTED[WHOLE])[1]) is True


@pytest.mark.parametrize(
    "method",
    [
        SeamClient.verify_decision,
        aio.SeamClient.verify_decision,
    ],
)
def test_2_the_client_booleans_say_a_yes_needs_everything_shown(method):
    doc = " ".join(method.__doc__.split())
    assert "nothing is missing" in doc, method.__qualname__


# ── 3. an unknown item is its own refusal ──────────────────────────────────


@pytest.mark.parametrize("name", ["hidden_unknown_item", "raw_unknown_item"])
def test_3_an_unknown_item_is_named_as_one(name):
    with pytest.raises(CommitmentProofRefused) as e:
        _verify(_bound(REFUSED[name])[1])
    assert e.value.rule == "unknown_item"


@pytest.mark.parametrize(
    "name, rule",
    [
        # the runtime's order (seam-runtime sealed_v8.rs: unknown_item while the digest is computed),
        # which every SDK keeps; the page's step 3 would name person_decision_without_route
        ("person_order_route_before_items", "unknown_item"),
        # this SDK's name for selection_body, refused while the digest is computed
        ("order_selection_before_items", "commitment_unreadable"),
    ],
)
def test_3_an_unknown_item_beside_a_bad_route_or_selection_is_refused(name, rule):
    """Two faults: a refusal either way, never a bad signature and never not_shown."""
    case = REFUSED[name]
    assert 65535 in case["new_fields_rest"]["items"]["critical_types"]
    with pytest.raises(CommitmentProofRefused) as e:
        _read_form(case)
    assert e.value.rule == rule


# ── 4. not_shown comes last ────────────────────────────────────────────────


@pytest.mark.parametrize("name", sorted(REFUSED_HERE.keys() | set(PERSON_CASES)))
def test_4_hidden_content_does_not_hide_a_bad_voter_route_person_or_selection(name):
    """Each case broken at step 3, given the hidden items and requester of ``hashes_only`` and signed
    again: the digest matches and the state would be not_shown, but the step-3 refusal is the answer."""
    hidden = copy.deepcopy(_rest(ACCEPTED[HIDDEN]))
    case = ACCEPTED[name]
    decision = case.get("decision_id", DECISION)
    root = {**_rest(case), "items": hidden["items"], "requester": hidden["requester"]}
    root = _resigned(root, decision)
    want = REFUSED_HERE.get(name, "WrongIssuer")
    with pytest.raises(CommitmentProofRefused) as e:
        _verify(root, decision)
    assert e.value.rule == want


# ── 5. null and missing members ────────────────────────────────────────────


def _edits():
    def put(obj, key, value):
        return lambda r: r[obj].__setitem__(key, value)

    def drop(obj, key):
        return lambda r: r[obj].pop(key)

    return {
        "items null": lambda r: r.__setitem__("items", None),
        "requester null": lambda r: r.__setitem__("requester", None),
        "items.digest null": put("items", "digest", None),
        "items.critical_types null": put("items", "critical_types", None),
        "items.raw null": put("items", "raw", None),
        "requester.digest null": put("requester", "digest", None),
        "requester.raw null": put("requester", "raw", None),
        "items.digest missing": drop("items", "digest"),
        "items.critical_types missing": drop("items", "critical_types"),
        "requester.digest missing": drop("requester", "digest"),
    }


@pytest.mark.parametrize("edit", _edits())
@pytest.mark.parametrize("as_text", [False, True])
def test_5_null_and_missing_members_are_json_field(edit, as_text):
    root = _bound(ACCEPTED[WHOLE])[1]
    _edits()[edit](root)
    with pytest.raises(CommitmentRefused) as e:
        _verify(json.dumps(root) if as_text else root)
    assert e.value.rule == "json_field"
    c, token = root, bytes(root["signed_artifact"]).decode()
    assert verify_tct(ISSUER, token, c) is False


# ── 6. doubled member names ────────────────────────────────────────────────


@pytest.mark.parametrize(
    "where",
    ["the proof", "an explanation entry", "a voter record", "items", "requester"],
)
def test_6_a_doubled_name_is_refused_at_every_depth(where):
    name = {"items": WHOLE, "requester": WHOLE}.get(where, "person_decided")
    root = _bound(ACCEPTED[name])[1]
    if where in ("the proof", "an explanation entry", "a voter record"):
        root.pop("items", None)
        root.pop("requester", None)
    target = {
        "the proof": root,
        "an explanation entry": (root.get("explanation") or [{}])[0],
        "a voter record": next(
            (
                e["voter_verification"]
                for e in root.get("explanation", ())
                if e.get("voter_verification")
            ),
            None,
        ),
        "items": root.get("items"),
        "requester": root.get("requester"),
    }[where]
    assert isinstance(target, dict), where
    target["twice_named"] = 1
    text = json.dumps(root)
    doubled = text.replace('"twice_named": 1', '"twice_named": 1, "twice_named": 1')
    assert doubled.count("twice_named") == 2
    with pytest.raises(CommitmentProofRefused) as e:
        _verify(doubled)
    assert e.value.rule == "proof_malformed"
    assert "twice" in str(e.value) or "duplicate" in str(e.value).lower()


# ── 7. an empty seal-key certificate ───────────────────────────────────────


@pytest.mark.parametrize(
    "cert, sig_len",
    [("empty", 64), ("real", 0), ("real", 63), ("real", 65)],
)
def test_7_an_empty_cert_or_a_sig_not_64_bytes_is_refused(cert, sig_len):
    """The record's certificate entry is n/a (no record reader, see 1); the token's seal-key certificate is
    the same {cert, sig} and is held to the same rule."""
    member = cert_member(
        SEED, seeded_seal_seed(SEED), IAT * 1000 - 1_000, IAT * 1000 + 900_000
    )
    good_cert = crypto._b64url_decode_strict(member["cert"])
    good_sig = crypto._b64url_decode_strict(member["sig"])
    assert crypto.verify_seal_key_cert(ISSUER, good_cert, good_sig) is not None
    c = b"" if cert == "empty" else good_cert
    s = (good_sig * 2)[:sig_len]
    assert crypto.verify_seal_key_cert(ISSUER, c, s) is None
    edited = {"cert": crypto._b64url_nopad(c), "sig": crypto._b64url_nopad(s)}
    root = _bound(ACCEPTED[WHOLE])[1]
    statement = {
        "type": "seam:commitment",
        "commitment_digest": "00" * 32,
        "commitment_digest_domain": "seam-commitment-digest:v8",
    }
    token = _mint(statement, member=edited)
    root["signed_artifact"] = list(token.encode())
    with pytest.raises(CommitmentProofRefused) as e:
        _verify(root)
    assert e.value.rule == "seal_key_cert_unverified"
    assert _tct(root) is False
