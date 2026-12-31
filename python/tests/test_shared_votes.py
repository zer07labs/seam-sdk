"""The shared examples of ``conformance/votes/vectors.json``: enrolments, votes, a person's decisions and
whole records, signed with Ed25519 and with P-256 keys.

The Rust, Go, TypeScript, Java and Kotlin readers replay the same file, so one example has one answer in
all of them. A reason this reader has no word for fails the test; nothing is skipped.
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from seam_sdk import (
    GateCase,
    GateUnit,
    selection_block_digest,
    verify_commitment_voters,
    verify_selection,
    vote_content_digest,
    vote_statement_digest,
)
from seam_sdk._gen.seam.api.v1 import seam_pb2 as pb
from seam_sdk.crypto import _commitment_voters_failure, verify_enroll_pop
from seam_sdk.selection import SelectionDecodeError, decode_selection_trailer

VOTES = json.loads(
    (
        Path(__file__).resolve().parents[2] / "conformance" / "votes" / "vectors.json"
    ).read_text(encoding="utf-8")
)

FAILURE = {
    "verifies": None,
    "signature_not_low_s": "BadSignature",
    "signature_not_64_bytes": "BadSignature",
    "signature_does_not_verify": "BadSignature",
    "outside_its_time": "Malformed",
    "session_is_not_the_decisions": "WrongDecision",
    "addressed_elsewhere": "WrongIssuer",
    "one_key_two_spellings": "KeyInTwoSpellings",
    "one_key_two_participants": "KeyOfTwoParticipants",
}


def _record(case: dict, address: dict, entry: dict, decision: tuple[str, str]):
    vv = {
        "method": "pop",
        "principal": case["pop"]["voter_aid"],
        "content_digest": bytes.fromhex(case["content_digest_hex"]),
        "issued_at_ms": case["pop"]["issued_at_ms"],
        "expires_at_ms": case["pop"]["expires_at_ms"],
        "signature": bytes.fromhex(case["signature_hex"]),
        "signer_certificate": b"",
        "accepted_at_ms": case["now_ms"],
        **address,
    }
    entries = [{**entry, "voter_verification": vv}]
    return case["because"], entries, address["issuer"], decision


def _cases() -> dict:
    out = {}
    for c in VOTES["votes"] + VOTES["votes_v2"]:
        t = c["target"]
        out[f"vote:{c['name']}"] = _record(
            c, t, c["entry"], (t["tenant"], t["session_id"])
        )
    for c in VOTES["person_decisions"]:
        k = c["content"]
        address = {**c["address"], "tenant": k["tenant"], "namespace": k["namespace"]}
        entry = {
            "kind": "person_decision",
            "participant": c["participant"],
            "proposal_id": "",
            "value": k["action"],
            "reason": c["decision_reason"],
        }
        session = k["decision_id"].rsplit(":", 1)[1]
        out[f"person:{c['name']}"] = _record(c, address, entry, (k["tenant"], session))
    for c in VOTES["records"]:
        entries = []
        for e in c["entries"]:
            vv = dict(e["voter_verification"])
            for f in ("content_digest", "signature", "signer_certificate"):
                vv[f] = bytes.fromhex(vv.pop(f + "_hex"))
            entries.append({**e, "voter_verification": vv})
        out[f"record:{c['name']}"] = (
            c["because"],
            entries,
            c["issuer"],
            (c["tenant"], c["session_id"]),
        )
    return out


CASES = _cases()


def test_a_bad_signature_comes_before_the_spelling_and_a_short_spelling_alone_is_good():
    _, (long, short), issuer, decision = CASES[
        "record:one-key-two-spellings-two-people"
    ]
    vv = {**short["voter_verification"]}
    vv["signature"] = long["voter_verification"]["signature"]
    forged = {**short, "voter_verification": vv}
    assert (
        _commitment_voters_failure([long, forged], issuer, decision, True)
        == "BadSignature"
    )
    assert _commitment_voters_failure([short], issuer, decision, True) is None


@pytest.mark.parametrize("name", CASES)
def test_every_example_gets_its_answer(name):
    because, entries, issuer, decision = CASES[name]
    assert (
        _commitment_voters_failure(entries, issuer, decision, True) == FAILURE[because]
    )
    assert verify_commitment_voters(entries, issuer, decision, person_reader=True) is (
        because == "verifies"
    )


def _stated(k: dict) -> dict:
    case = k.get("gate_case")
    return {
        "gate_case": case and (case["domain"], bytes.fromhex(case["case_json_hex"])),
        "unit": k.get("unit"),
    }


@pytest.mark.parametrize(
    "c", VOTES["votes"] + VOTES["votes_v2"], ids=lambda c: c["name"]
)
def test_what_a_vote_is_about_is_rebuilt(c):
    k = c["content"]
    got = vote_content_digest(
        k["mode"],
        k["proposal_id"],
        k["content"],
        k["participants"],
        k["on_behalf_of"],
        k["context"],
        features=k["features"],
        policy=k["policy"],
        **_stated(k),
    )
    assert got.hex() == c["content_digest_hex"]


@pytest.mark.parametrize("c", VOTES["enrolments"], ids=lambda c: c["name"])
def test_every_enrolment_gets_its_answer(c):
    # `verify_enroll_pop` checks who signed what; how old a proof may be is the runtime's to say.
    want = c["because"] in ("verifies", "outside_its_time")
    assert (
        verify_enroll_pop(
            c["subject_aid"],
            c["tenant"],
            c["namespace"],
            c["issued_at_ms"],
            c["nonce"],
            bytes.fromhex(c["signature_hex"]),
            c["participant_id"],
        )
        is want
    )


@pytest.mark.parametrize("c", VOTES["statements"], ids=lambda c: c["name"])
def test_every_statement_gets_its_answer(c):
    if c["because"] == "nothing_stated":
        with pytest.raises(ValueError, match="neither"):
            vote_statement_digest(**_stated(c))
        return
    same = vote_statement_digest(**_stated(c)).hex() == c["statement_digest_hex"]
    assert same is (c["answer"] == "good")


def test_a_later_call_states_the_same_exactly_when_the_digest_is_the_same():
    # Where the open stated nothing, the answer hangs on the votes that are there: the runtime's to say.
    seen = 0
    for c in VOTES["sessions"]:
        opened, later = _stated(c["open"]), _stated(c["later_call"])
        if opened == {"gate_case": None, "unit": None}:
            continue
        seen += 1
        same = any(later.values()) and (
            vote_statement_digest(**opened) == vote_statement_digest(**later)
        )
        assert same is (c["answer"] == "good"), c["name"]
    assert seen


def test_the_checked_helpers_and_the_messages_state_the_same():
    case, unit = GateCase("refunds", {"amount": 120}), GateUnit.business_event("r-17")
    want = vote_statement_digest(
        ("refunds", case.case_json), {"business_event_id": "r-17"}
    )
    assert vote_statement_digest(case, unit) == want
    assert vote_statement_digest(case.to_pb(), unit.to_pb()) == want
    for none in (pb.GateUnit(), {}):
        with pytest.raises(ValueError, match="exactly one"):
            vote_statement_digest(case, none)


@pytest.mark.parametrize("c", VOTES["selections"], ids=lambda c: c["name"])
def test_every_selection_gets_its_answer(c):
    trailer = b"\x04" + bytes.fromhex(c["trailer_body_hex"])
    refused = {
        "layout-1-with-a-statement-digest": "trailing_bytes",
        "layout-2-without-a-statement-digest": "truncated",
        "statement-digest-of-31-bytes": "statement_digest_not_32",
        "statement-digest-empty": "statement_digest_not_32",
        "statement-of-nothing": "statement_of_nothing",
    }.get(c["name"])
    b = c["block"]
    block = {k: v for k, v in b.items() if not k.endswith("_hex")}
    block["rules_digest"] = b["rules_digest_hex"]
    statement = b["statement_digest_hex"]
    block["statement_digest"] = None if statement is None else bytes.fromhex(statement)
    if refused:
        assert c["answer"] == "bad"
        with pytest.raises(SelectionDecodeError) as e:
            decode_selection_trailer(trailer)
        assert e.value.reason == refused
        if refused.startswith("statement"):
            with pytest.raises(SelectionDecodeError, match=refused):
                selection_block_digest(block)
        return
    read = decode_selection_trailer(trailer)
    entries = []
    for e in c["entries"]:
        vv = e["voter_verification"]
        if vv:
            vv = {k.removesuffix("_hex"): v for k, v in vv.items()}
        entries.append({**e, "voter_verification": vv})
    want = {
        "verifies": (True, "verified"),
        "selection_digest_does_not_match": (False, "verified"),
        "vote_is_for_another_content": (True, "selection_content_link_mismatch"),
    }[c["because"]]
    served = pb.SelectionRecord(
        **{**block, "rules_digest": bytes.fromhex(b["rules_digest_hex"])}
    )
    for blk in (read, block, SimpleNamespace(**block), served):
        digest = selection_block_digest(blk).hex()
        result = verify_selection(blk, entries, "Release the held payment").result
        assert (digest == c["selection_digest_hex"], result) == want


def test_a_served_statement_digest_counts_when_it_is_there():
    b = next(c for c in VOTES["selections"] if c["name"] == "statement-digest-empty")
    block = {k: v for k, v in b["block"].items() if not k.endswith("_hex")}
    block["rules_digest"] = bytes.fromhex(b["block"]["rules_digest_hex"])
    selection_block_digest(pb.SelectionRecord(**block))
    with pytest.raises(SelectionDecodeError, match="statement_digest_not_32"):
        selection_block_digest(pb.SelectionRecord(**block, statement_digest=b""))
