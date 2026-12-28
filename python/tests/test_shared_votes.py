"""The shared examples of ``conformance/votes/vectors.json``: enrolments, votes, a person's decisions and
whole records, signed with Ed25519 and with P-256 keys.

The Rust, Go, TypeScript, Java and Kotlin readers replay the same file, so one example has one answer in
all of them. A reason this reader has no word for fails the test; nothing is skipped.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from seam_sdk import verify_commitment_voters, vote_content_digest
from seam_sdk.crypto import _commitment_voters_failure, verify_enroll_pop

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
    for c in VOTES["votes"]:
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


@pytest.mark.parametrize("c", VOTES["votes"], ids=lambda c: c["name"])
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
