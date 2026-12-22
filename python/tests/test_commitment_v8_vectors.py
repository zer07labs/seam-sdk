"""Record format v8 (items, requester, ``seam-commitment-digest:v8``), replayed from the shared vectors.

Every case of the sections a proof reader needs runs here. Accept or refuse and the whole result must
match. The refusal names are advisory: where this SDK already had its own name for a rule it keeps it, and
``NAMES`` and ``PUBLIC_NAMES`` list exactly those places.
"""

from __future__ import annotations

import asyncio
import base64
import copy
import dataclasses
import json
from pathlib import Path
from types import SimpleNamespace

import grpc
import pytest

from seal_key_tokens import mint, untagged_aid
from test_error_details import KEY as DETAILS_KEY
from test_error_details import error_info, retry_info, status
from seam_sdk import (
    COMMITMENT_DIGEST_V8_DOMAIN,
    CommitmentProofRefused,
    CommitmentRefused,
    commitment_digest_v8,
    select_commitment_version,
    tct_jti,
    verify_commitment_proof,
    verify_tct,
)
from seam_sdk import _commitment_proof as proof_steps
from seam_sdk import _items
from seam_sdk import aio, crypto, errors, resend, retry
from seam_sdk._gen.seam.api.v1 import seam_pb2 as pb
from seam_sdk.client import SeamClient

VEC = json.loads(
    (Path(__file__).resolve().parents[2] / "conformance/v8/vectors.json").read_text()
)
COUNTS = {
    # section: (cases, accepted)
    "items": (77, 40),
    "secrets": (17, 1),
    "requester": (13, 6),
    "digest_v8": (30, 17),
    "statement_selection": (23, 6),
    "token_binding": (19, 5),
    "public_form": (128, 32),
    "public_json": (39, 14),
}

#: Page name -> this SDK's older name for the same rule, in the sections with one fault per case.
NAMES = {
    # the digest function shares its slots with v7
    "gate_body_version": "gate_seal_body_unknown_version",
    "supersedes_not_binary": "v7_supersedes_not_binary",
    # statement selection is one function for every version
    "statement_json": "statement_not_json",
    "statement_doubled_member": "statement_duplicate_member",
    "statement_domain_unknown": "statement_domain_not_v6",
    "statement_digest_form": "statement_digest_not_lowercase_hex",
}


#: Statement selection names the member that is wrong, where the page names the kind of fault.
STATEMENT_NAMES = {
    "domain_not_a_string": {"statement_member_type": "statement_domain_not_v6"},
    "statement_absent": {"statement_member_set": "statement_missing"},
    "statement_not_an_object": {"statement_member_set": "statement_not_object"},
}


def _cases(section):
    return pytest.mark.parametrize("case", VEC[section], ids=lambda c: c["name"])


def _hexed(value):
    """A typed result as the vectors write it: bytes as hex, absent as ``None``."""
    if isinstance(value, bytes):
        return value.hex()
    if dataclasses.is_dataclass(value):
        return {
            f.name: _hexed(getattr(value, f.name)) for f in dataclasses.fields(value)
        }
    if isinstance(value, dict):
        return {k: _hexed(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_hexed(v) for v in value]
    return value


def _replay(case, read, names=NAMES):
    if case["accept"]:
        assert read() == case["result"]
        return
    with pytest.raises(CommitmentRefused) as e:
        read()
    assert e.value.rule == names.get(case["rule"], case["rule"])


@pytest.mark.parametrize("section", COUNTS)
def test_the_section_is_whole(section):
    cases = VEC[section]
    assert (len(cases), sum(c["accept"] for c in cases)) == COUNTS[section]
    assert len({c["name"] for c in cases}) == len(cases)


# ── the bodies ─────────────────────────────────────────────────────────────


@_cases("items")
def test_items(case):
    _replay(case, lambda: _hexed(_items.decode_items(bytes.fromhex(case["body"]))))


@_cases("secrets")
def test_secrets(case):
    def read():
        items = _items.decode_items(bytes.fromhex(case["items_body"]))
        return _hexed(_items.decode_item_secrets(bytes.fromhex(case["body"]), items))

    _replay(case, read)


@_cases("requester")
def test_requester(case):
    _replay(case, lambda: _hexed(_items.decode_requester(bytes.fromhex(case["body"]))))


def test_every_item_kind_is_in_the_vectors():
    seen = {
        i["kind"] for c in VEC["items"] if c["accept"] for i in c["result"]["items"]
    }
    assert seen == {
        "held",
        "reference",
        "decision",
        "customer_box",
        "must_refuse",
        "unknown",
    }


def test_a_secret_is_not_printed():
    case = next(c for c in VEC["secrets"] if c["accept"])
    items = _items.decode_items(bytes.fromhex(case["items_body"]))
    (first, *_) = _items.decode_item_secrets(bytes.fromhex(case["body"]), items)
    assert first.key.hex() not in repr(first) and repr(first.key) not in repr(first)
    assert first.salt.hex() not in repr(first) and repr(first.salt) not in repr(first)


def test_part_proof_has_six_cases():
    assert len(VEC["part_proof"]) == 6


@_cases("part_proof")
def test_part_proof(case):
    salt, plain = bytes.fromhex(case["salt"]), bytes.fromhex(case["plain"])
    role, media = case["role"], case["media"]
    made = _items.part_proof(salt, role, media, plain)
    assert made.hex() == case["proof"]
    held = _items.HeldItem(
        type=0x8001,
        role=role,
        media=media,
        message_number=0,
        plain_length=len(plain),
        stored_length=42,
        proof=made,
        stored_hash=bytes(32),
    )
    assert _items.check_part_proof(held, salt, plain)
    assert not _items.check_part_proof(held, salt, plain + b"\x00")
    assert not _items.check_part_proof(held, bytes(32), plain)
    for other in (
        {"role": role % 255 + 1},
        {"media": media % 65535 + 1},
        {"plain_length": len(plain) + 1},
        {"proof": bytes(32)},
    ):
        assert not _items.check_part_proof(
            dataclasses.replace(held, **other), salt, plain
        )


def test_constants():
    want = VEC["constants"]
    assert set(want) == {
        "items_hash_none",
        "requester_hash_none",
        "digest_domain",
        "critical_types_none",
        "ed25519_small_order_y",
    }
    assert _items.items_hash(None).hex() == want["items_hash_none"]
    assert _items.items_hash(b"").hex() == want["items_hash_none"]
    assert _items.requester_hash(None).hex() == want["requester_hash_none"]
    assert COMMITMENT_DIGEST_V8_DOMAIN == want["digest_domain"]
    assert crypto._critical_types_slot([]).hex() == want["critical_types_none"]
    assert {bytes.fromhex(y) for y in want["ed25519_small_order_y"]} <= set(
        crypto._SMALL_ORDER_ENCODINGS
    )


# ── the digest and what picks it ───────────────────────────────────────────


def _digest_input(row):
    c = {
        k: row[k]
        for k in (
            "id",
            "action",
            "authority",
            "auth_method",
            "trust_basis",
            "supersedes",
            "committer",
            "explanation",
            "explanation_digest",
            "selection_digest",
            "env",
        )
    }
    return {
        **c,
        "gate_v2": row["gate_body"],
        "governing_doc_sha256": row["doc_sha256"],
        "items": {"digest": row["items_hash"], "critical_types": row["critical_types"]},
        "requester": {"digest": row["requester_hash"]},
    }


@_cases("digest_v8")
def test_digest_v8(case):
    def read():
        c = _digest_input(case["commitment"])
        return {
            "slots": [s.hex() for s in crypto._v8_slots(c)],
            "commitment_digest": commitment_digest_v8(c),
        }

    _replay(case, read)


def test_the_digest_without_items_and_requester_is_the_hash_of_nothing():
    case = next(c for c in VEC["digest_v8"] if c["name"] == "gate_v2")
    c = _digest_input(case["commitment"])
    given = {k: v for k, v in c.items() if k not in ("items", "requester")}
    none = {
        **given,
        "items": {"digest": _items.items_hash(None), "critical_types": []},
        "requester": {"digest": _items.requester_hash(None)},
    }
    assert commitment_digest_v8(given) == commitment_digest_v8(none)


@_cases("statement_selection")
def test_statement_selection(case):
    def read():
        version = select_commitment_version(case["ext"])
        stmt = json.loads(case["ext"])["com.zer07labs.seam"]
        return {
            "version": int(version.removeprefix("v")),
            "commitment_digest": stmt["commitment_digest"],
        }

    names = NAMES | STATEMENT_NAMES.get(case["name"], {})
    _replay(case, read, names)


@_cases("token_binding")
def test_token_binding(case):
    ms = proof_steps._seal_time_of(case["decision_id"], case["iat"], case["jti"])
    if case["accept"]:
        assert {"sealed_at_ms": ms} == case["result"]
    else:
        assert ms is None


# ── the public form ────────────────────────────────────────────────────────


@_cases("public_json")
def test_public_json(case):
    def read():
        return _hexed(_items.read_content_objects(case["fields"], case["form"]))

    _replay(case, read)


#: Cases that are only protobuf bytes (a message no JSON can say). The published stubs have no fields 16
#: and 17, so this SDK never decodes such a message; the Rust reader replays them.
WIRE_ONLY = {
    "token_not_ascii",
    "token_not_ascii_but_utf8",
    "wire_explanation_kind_0",
    "wire_explanation_kind_7",
    "wire_confidence_above_1",
    "wire_text_not_utf8",
    "wire_cut_off",
    "wire_group_not_closed",
    "wire_group_closed_with_another_number",
    "wire_field_number_0",
}
FORMS = [c for c in VEC["public_form"] if c["name"] not in WIRE_ONLY]


def _ints(hexed):
    return list(bytes.fromhex(hexed))


def _rest(case):
    """The case as the REST proof object: byte members as integer arrays."""
    c = copy.deepcopy(case["fields"])
    c["signed_artifact"] = list(c["signed_artifact"].encode())
    for k in ("explanation_digest", "governing_doc_sha256", "gate", "gate_v2"):
        if k in c:
            c[k] = _ints(c[k])
    for e in c.get("explanation", ()):
        record = e.get("voter_verification")
        for k in ("content_digest", "signature", "signer_certificate"):
            if record is not None and k in record:
                record[k] = _ints(record[k])
    if "rules_digest" in c.get("selection", {}):
        c["selection"]["rules_digest"] = _ints(c["selection"]["rules_digest"])
    return {**c, **case["new_fields_rest"]}


def _signed_payload(case, tct):
    """The token under the case's own key. Its certificate and claims are not a real issuer's (page
    section 7.1), so the envelope check of the public function cannot run on it."""
    head, body, sig = tct.split(".")
    key = bytes.fromhex(case["signing_key"])
    assert crypto._ed25519_verify_strict(
        key, crypto._b64url_decode_strict(sig), f"{head}.{body}".encode()
    )
    return crypto._strict_json(crypto._b64url_decode_strict(body))


def _digested(case):
    """The proof read and its signed digest checked, which is all the vector's result speaks of."""
    c, tct = proof_steps._read_proof(_rest(case))
    stmt = _signed_payload(case, tct)["ext"]["com.zer07labs.seam"]
    return c, proof_steps._check_statement(stmt, c)


def _read_form(case):
    """Everything the public function does except the token's certificate, claims and decision."""
    key = bytes.fromhex(case["signing_key"])
    issuer = "aid:pubkey:ed25519:" + base64.urlsafe_b64encode(key).decode().rstrip("=")
    c, signed = _digested(case)
    return proof_steps._report(signed, c, issuer, case.get("decision_id"), None)


def test_the_cases_without_fields_are_the_wire_ones():
    assert {c["name"] for c in VEC["public_form"] if "fields" not in c} == WIRE_ONLY
    assert len(FORMS) == 118


#: Accepted by the page, refused here, by rules that are older than v8 and hold for every version. Each
#: vector carries a filler where such a rule wants the real thing. The digest and the state still match.
REFUSED_HERE = {
    # a vote, an objection or a ballot without its voter record
    "explanation": "Missing",
    "selection_with_everything": "Missing",
    "person_decided_with_everything": "Missing",
    # the winner is counted again, and there are no ballots behind this one
    "selection": "selection_malformed",
    "selection_defaults_left_out": "selection_malformed",
    "selection_two_weights": "selection_malformed",
    "selection_context_without_hash": "selection_malformed",
    "wire_selection_in_two_pieces": "selection_malformed",
    # the answer's unit digest is not the hash of the shown unit_ref (gate-block.v3 rule 5)
    "person_not_asked": "seal_unit_ref_mismatch",
}
#: Page name -> this SDK's name for the same rule, on the whole form.
FORM_NAMES = {
    "digest_mismatch": "commitment_digest_mismatch",
    "gate_body_version": "gate_seal_body_unknown_version",
}
#: Case -> this SDK's name, where one page name covers several rules here or the order of checks differs.
CASE_NAMES = {
    "document_hash_31_bytes": "slot_length_not_32",
    "document_hash_empty": "slot_length_not_32",
    "gate_body_one_byte": "gate_v2_truncated",
    "gate_body_one_byte_v3": "gate_v3_truncated",
    "gate_body_cut_off": "gate_v2_truncated",
    "gate_body_one_byte_more": "gate_v2_trailing_bytes",
    "gate_body_answer_v3_without_a_unit": "gate_v3_not_canonical",
    "selection_weights_not_rising": "commitment_unreadable",
    "selection_weight_twice": "commitment_unreadable",
    "selection_without_a_winner": "commitment_unreadable",
    "selection_rules_digest_31_bytes": "proof_malformed",
    "selection_rules_digest_empty": "proof_malformed",
    "selection_empty_message": "proof_malformed",
    "person_entry_on_a_delegate_answer": "seal_unit_ref_mismatch",
    "person_entry_without_a_voter_record": "Missing",
    "person_not_signed_by_the_person": "UnsupportedMethod",
    "person_accepted_after_the_end": "Malformed",
    "person_reason_changed": "BadSignature",
    "person_signed_with_another_key": "BadSignature",
    # two faults, and this SDK meets the other one first
    "order_gate_body_before_explanation": "explanation_digest_mismatch",
    "order_selection_before_items": "commitment_unreadable",
    "person_order_route_before_items": "unknown_item",
}


def _state(signed):
    return {
        "commitment_digest": signed.digest,
        "content_state": signed.content_state,
        "requester_not_shown": signed.requester_not_shown,
        "answer": "yes" if signed.content_state == "complete" else "no",
    }


@pytest.mark.parametrize("case", FORMS, ids=lambda c: c["name"])
def test_public_form(case):
    name = case["name"]
    if not case["accept"]:
        with pytest.raises(CommitmentRefused) as e:
            _read_form(case)
        rule = case["rule"]
        assert e.value.rule == CASE_NAMES.get(name, FORM_NAMES.get(rule, rule))
        return
    _, signed = _digested(case)
    assert _state(signed) == case["result"]
    if name in REFUSED_HERE:
        with pytest.raises(CommitmentRefused) as e:
            _read_form(case)
        assert e.value.rule == REFUSED_HERE[name]
        return
    report = _read_form(case)
    assert report.verified and report.digest_version == "v8"
    assert report.content_state == case["result"]["content_state"]
    assert report.requester_not_shown is case["result"]["requester_not_shown"]
    assert report.answer is (case["result"]["answer"] == "yes")


def test_the_lists_of_differences_name_real_cases():
    accepted = {c["name"] for c in FORMS if c["accept"]}
    refused = {c["name"]: c["rule"] for c in FORMS if not c["accept"]}
    assert REFUSED_HERE.keys() <= accepted
    assert all(refused[name] != ours for name, ours in CASE_NAMES.items())
    assert FORM_NAMES.keys() <= set(refused.values())


# ── the public function ────────────────────────────────────────────────────

SEED = bytes(range(32))
ISSUER = untagged_aid(SEED)
DECISION = "dec:acme:flow_1:l:019b0c4e-8f00-7abc-8def-0123456789ab"
IAT = 1_767_225_600
SEALED_AT_MS = IAT * 1000 + 7
ACCEPTED = {c["name"]: c for c in FORMS if c["accept"]}
#: Items and requester, both shown, and complete.
WHOLE = "raw_for_a_record_reader"
PERSON_CASES = ("person_decided", "person_decided_without_a_reason")


def _proof(case, jti=None, statement=None):
    """The case's proof with a token of a real shape: certificate and claims under ``ISSUER``. ``jti`` is
    the case's own unless given."""
    root = _rest(case)
    payload = _signed_payload(case, bytes(root["signed_artifact"]).decode())
    token = mint(
        SEED,
        statement or payload["ext"]["com.zer07labs.seam"],
        nb=IAT * 1000 - 1_000,
        na=IAT * 1000 + 900_000,
        iat=IAT,
        exp=4_920_825_600,
        edit=lambda p: p.update(jti=jti or payload["jti"]),
    )
    root["signed_artifact"] = list(token.encode())
    return root


def _verify(root, decision_id=DECISION):
    return verify_commitment_proof(ISSUER, root, decision_id=decision_id, now_s=IAT)


def _tct(root):
    c, token = proof_steps._read_proof(root)
    return verify_tct(ISSUER, token, c)


@pytest.mark.parametrize("name", ACCEPTED)
def test_the_public_function_binds_the_token_to_the_decision(name):
    """The vectors' tokens name no decision, so each accepted case is refused for exactly that, and is
    read as the page says once the token names the decision."""
    case = ACCEPTED[name]
    decision = case.get("decision_id", DECISION)
    with pytest.raises(CommitmentProofRefused) as e:
        _verify(_rest(case), decision)
    assert e.value.rule == "tct_unverified"
    with pytest.raises(CommitmentProofRefused) as e:
        _verify(_proof(case), decision)
    assert e.value.rule == "record_v7_decision_binding"

    bound = _proof(case, tct_jti(decision, SEALED_AT_MS))
    # The person's record names the vectors' issuer, whose secret key is not in them.
    refused = REFUSED_HERE | dict.fromkeys(PERSON_CASES, "WrongIssuer")
    if name in refused:
        with pytest.raises(CommitmentProofRefused) as e:
            _verify(bound, decision)
        assert e.value.rule == refused[name]
        return
    report = _verify(bound, decision)
    assert (report.decision_id, report.digest_version) == (decision, "v8")
    assert report.content_state == case["result"]["content_state"]
    assert report.answer is (case["result"]["answer"] == "yes")


def test_what_is_not_shown_is_never_a_yes():
    hidden = [
        c
        for name, c in ACCEPTED.items()
        if c["result"]["answer"] == "no" and name not in REFUSED_HERE
    ]
    assert hidden
    for case in hidden:
        root = _proof(case, tct_jti(DECISION, SEALED_AT_MS))
        assert _verify(root).verified and not _verify(root).answer
        assert _tct(root) is False


def test_verify_tct_reads_a_whole_v8_commitment():
    case = ACCEPTED[WHOLE]
    assert _tct(_proof(case)) is True


def test_a_state_this_sdk_does_not_know_is_not_a_yes():
    want = VEC["unknown_state"]
    assert want["client_reads_it_as"] == "not complete"
    report = _verify(_proof(ACCEPTED[WHOLE], tct_jti(DECISION, SEALED_AT_MS)))
    assert report.answer
    assert not dataclasses.replace(report, content_state=want["state"]).answer


@pytest.mark.parametrize("member", ["items", "requester"])
@pytest.mark.parametrize("version", ["v5", "v6", "v7"])
def test_the_new_fields_need_v8(version, member):
    case = ACCEPTED[WHOLE]
    statement = {"type": "seam:commitment", "commitment_digest": "00" * 32}
    if version != "v5":
        statement["commitment_digest_domain"] = f"seam-commitment-digest:{version}"
    root = _proof(case, statement=statement)
    del root["items" if member == "requester" else "requester"]
    assert member in root
    with pytest.raises(CommitmentProofRefused) as e:
        _verify(root)
    assert e.value.rule == "public_field_needs_v8"


def test_a_doubled_member_is_refused_and_an_unknown_one_ignored():
    root = _proof(ACCEPTED[WHOLE], tct_jti(DECISION, SEALED_AT_MS))
    root["items"]["added_later"] = 1
    text = json.dumps(root)
    assert _verify(text).answer
    doubled = text.replace('"added_later": 1', '"added_later": 1, "added_later": 1')
    assert doubled != text
    with pytest.raises(CommitmentProofRefused):
        _verify(doubled)


# ── the client helpers ─────────────────────────────────────────────────────


def _message(root):
    """The case as a served ``Commitment``: items (16) and requester (17) as the stubs carry them."""
    c = pb.Commitment(signed_artifact=bytes(root["signed_artifact"]))
    if "items" in root:
        c.items.digest = bytes(root["items"]["digest"])
        c.items.critical_types.extend(root["items"]["critical_types"])
        if "raw" in root["items"]:
            c.items.raw = bytes(root["items"]["raw"])
    if "requester" in root:
        c.requester.digest = bytes(root["requester"]["digest"])
        if "raw" in root["requester"]:
            c.requester.raw = bytes(root["requester"]["raw"])
    for k in ("explanation_digest", "governing_doc_sha256"):
        if k in root:
            setattr(c, k, bytes(root[k]))
    for k in (
        "id",
        "action",
        "authority",
        "auth_method",
        "trust_basis",
        "supersedes",
        "committer",
        "env",
    ):
        if root.get(k) is not None:
            setattr(c, k, root[k])
    if "gate_v2" in root:
        c.gate_v2.body = bytes(root["gate_v2"])
    return SimpleNamespace(issuer_aid=ISSUER, commitment=c)


def _ask(proof, client):
    if client is SeamClient:
        c = client.connect("127.0.0.1:1")
        c.get_commitment_proof = lambda _id, **_kw: proof
        return c.verify_decision(DECISION, ISSUER)

    async def run():
        c = client.connect("127.0.0.1:1")

        async def get_proof(_id, **_kw):
            return proof

        c.get_commitment_proof = get_proof
        try:
            return await c.verify_decision(DECISION, ISSUER)
        finally:
            await c.close()

    return asyncio.run(run())


@pytest.mark.parametrize("client", [SeamClient, aio.SeamClient])
def test_verify_decision_reads_the_served_items_and_requester(client, monkeypatch):
    """The served items (16) and requester (17) reach the reader, shown or not: verify_decision answers as
    verify_commitment_proof does on the same record, a yes only when the content is complete. Dropping them
    on the way would make every record that has them a no, and one shown whole is a yes."""
    monkeypatch.setattr(crypto.time, "time", lambda: float(IAT))
    jti = tct_jti(DECISION, SEALED_AT_MS)
    seen = set()
    for name, case in ACCEPTED.items():
        root = _proof(case, jti)
        if name in REFUSED_HERE or root.get("explanation") or "selection" in root:
            continue  # `_message` leaves these out
        yes = _verify(root).answer
        assert _ask(_message(root), client) is yes, name
        new = [k for k in ("items", "requester") if k in root]
        seen.update(f"{k}:{yes}" for k in new or ["neither"])
    assert {"items:True", "items:False", "requester:True", "neither:True"} <= seen, seen


@pytest.mark.parametrize("client", [SeamClient, aio.SeamClient])
def test_verify_commitment_sends_the_items_and_requester_as_given(client):
    """The runtime is asked about the commitment the caller holds, fields 16 and 17 included."""
    root = _proof(ACCEPTED[WHOLE], tct_jti(DECISION, SEALED_AT_MS))
    given = _message(root).commitment
    assert given.HasField("items") and given.HasField("requester")
    sent = []

    def answer(request, timeout=None):
        sent.append(request)
        return pb.VerifyResponse(valid=True)

    async def answer_async(request, timeout=None):
        return answer(request, timeout)

    async def run():
        c = client.connect("127.0.0.1:1")
        c._trust = SimpleNamespace(VerifyCommitment=answer_async)
        try:
            return await c.verify_commitment(given, b"artifact")
        finally:
            await c.close()

    if client is SeamClient:
        c = client.connect("127.0.0.1:1")
        c._trust = SimpleNamespace(VerifyCommitment=answer)
        assert c.verify_commitment(given, b"artifact") is True
    else:
        assert asyncio.run(run()) is True
    assert sent[0].commitment == given
    assert sent[0].commitment.items.raw == bytes(root["items"]["raw"])
    assert sent[0].commitment.requester.raw == bytes(root["requester"]["raw"])


# ── the final refusals of the door ─────────────────────────────────────────


def _door_error(row):
    code = grpc.StatusCode[row["grpc"]]
    if row["reason_code"] is None:
        details = [error_info("QUOTA_EXCEEDED"), retry_info(1)]
    else:
        details = [error_info(row["reason"], reason_code=row["reason_code"])]
    cls = {
        "INVALID_ARGUMENT": errors.InvalidArgumentError,
        "FAILED_PRECONDITION": errors.FailedPreconditionError,
        "RESOURCE_EXHAUSTED": errors.ResourceExhaustedError,
    }[row["grpc"]]
    return cls(code, "refused", ((DETAILS_KEY, status(code.value[0], *details)),))


def test_errors_has_seven_cases():
    assert len(VEC["errors"]) == 7
    codes = {r["reason_code"] for r in VEC["errors"]} - {None}
    assert codes == {r.value for r in errors.ContentRefusal}


@pytest.mark.parametrize("row", VEC["errors"], ids=lambda r: r["reason_code"] or "busy")
def test_a_final_refusal_is_never_retried(row):
    exc = _door_error(row)
    final = not row["client_may_retry"]
    kind = errors.content_refusal(exc)
    assert (kind and str(kind)) == row["reason_code"]
    assert not row["means_seam_is_away"]
    assert not isinstance(exc, errors.UnavailableError)
    assert not errors.is_retryable(exc)
    assert resend.is_overloaded(exc) is not final
    for classify in (
        retry.load_shed_retry_classifier,
        retry.stage_b_retry_classifier(
            gate=True, fallback=retry.load_shed_retry_classifier
        ),
    ):
        calls = []

        def call():
            calls.append(1)
            if len(calls) == 1:
                raise exc
            return "sent again"

        def run():
            return retry.with_session_retry(
                call, classifier=classify, sleep=lambda _: None
            )

        if final:
            with pytest.raises(type(exc)):
                run()
            assert len(calls) == 1
        else:
            assert run() == "sent again"


def test_a_content_refusal_needs_its_own_status_reason_and_code():
    row = next(r for r in VEC["errors"] if r["reason_code"] == "no_content_store")
    for change in (
        {"reason_code": "entry_too_large"},
        {"reason_code": "added_later"},
        {"reason": "TOO_LARGE"},
        {"grpc": "INVALID_ARGUMENT"},
    ):
        assert errors.content_refusal(_door_error({**row, **change})) is None
    bare = errors.InvalidArgumentError(grpc.StatusCode.INVALID_ARGUMENT, "refused", ())
    assert errors.content_refusal(bare) is None
