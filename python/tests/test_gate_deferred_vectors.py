"""``conformance/gate_deferred_v1_vectors.json`` (decision-api bundle ``decision_api_gate_deferred_v1``, a byte
copy; draft, not pinned) replayed against ``seam_sdk._gate_deferred``. Every case in the bundle is replayed, and
a case of a shape this file does not know fails the suite, so a regenerated bundle cannot pass unread."""

from __future__ import annotations

import base64
import hashlib
import json
import pathlib

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from seam_sdk import (
    GATE_DEFERRED_ACK_KEYS,
    GATE_DEFERRED_FALLBACKS,
    GATE_DEFERRED_FORMAT,
    GATE_DEFERRED_KIND,
    GATE_DEFERRED_MAX_WINDOW_MS,
    GATE_DEFERRED_MESSAGE_LEN,
    GATE_DEFERRED_MIN_WINDOW_MS,
    GATE_DEFERRED_MODE,
    GateDeferredRefused,
    GateDeferredRequestRefused,
    check_decided_link,
    check_deferred_ack,
    check_deferred_request,
    deferred_signing_message,
    verify_deferred_ack,
)

PATH = (
    pathlib.Path(__file__).parents[2] / "conformance" / "gate_deferred_v1_vectors.json"
)
RAW = PATH.read_bytes()
BUNDLE = json.loads(RAW)
CASES: dict = BUNDLE["cases"]
C = CASES["constants"]

# decision-api's published test key 1: seed = SHA-256("decision-api-gate-response.v1 TEST KEY 1"). A test key,
# not a secret; the vectors are signed with it.
_SEED = hashlib.sha256(b"decision-api-gate-response.v1 TEST KEY 1").digest()
_SK = Ed25519PrivateKey.from_private_bytes(_SEED)
_PK = _SK.public_key().public_bytes(
    serialization.Encoding.Raw, serialization.PublicFormat.Raw
)
KEY_ID = "ed25519:" + hashlib.sha256(_PK).hexdigest()[:16]
KEYS = {KEY_ID: _PK}


def _kind(name: str, case: dict) -> str:
    if name == "constants":
        return "constants"
    if name.startswith("link_"):
        return "link"
    if name.startswith("request_"):
        return "request"
    if "envelope" in case:
        return "ack"
    raise AssertionError(f"case {name!r} has a shape this test does not replay")


def test_bundle_identity() -> None:
    assert BUNDLE["bundle"] == "decision_api_gate_deferred_v1"
    assert BUNDLE["bundle_version"] == 1
    assert RAW.endswith(b"\n")
    assert len(CASES) == 36
    assert {_kind(n, c) for n, c in CASES.items()} == {
        "constants",
        "link",
        "request",
        "ack",
    }


def test_constants() -> None:
    assert C["format"] == GATE_DEFERRED_FORMAT
    assert C["mode"] == GATE_DEFERRED_MODE
    assert C["kind"] == GATE_DEFERRED_KIND
    assert C["message_len"] == GATE_DEFERRED_MESSAGE_LEN == 70
    assert C["min_decide_window_ms"] == GATE_DEFERRED_MIN_WINDOW_MS
    assert C["max_decide_window_ms"] == GATE_DEFERRED_MAX_WINDOW_MS
    assert tuple(C["fallbacks"]) == GATE_DEFERRED_FALLBACKS
    assert tuple(C["ack_keys"]) == GATE_DEFERRED_ACK_KEYS
    assert C["trusted_test_key"] == KEY_ID


def _decided(case: dict) -> dict:
    """The bundle's decided answers still say version 2. The link is only read with an answer v4 now, so they
    are given its name; a bundle that already has it is left as it is."""
    a = case["decided_answer"]
    if a["format"] == "decision-api-gate-response.v2":
        return {**a, "format": "decision-api-gate-response.v4"}
    return a


def test_a_decided_answer_v2_never_links() -> None:
    case = CASES["link_decided"]
    old = {**_decided(case), "format": "decision-api-gate-response.v2"}
    with pytest.raises(GateDeferredRefused) as e:
        check_decided_link(check_deferred_ack(case["ack"]), old)
    assert e.value.rule == "binding"


def _replay(name: str, case: dict) -> None:
    kind, expect = _kind(name, case), case.get("expect")
    if kind == "constants":
        return
    if kind == "request":
        if expect["result"] == "ok":
            check_deferred_request(case["request"])
        else:
            with pytest.raises(GateDeferredRequestRefused) as e:
                check_deferred_request(case["request"])
            assert (e.value.status, e.value.code) == (expect["status"], expect["code"])
        return
    if kind == "ack":
        if expect["result"] == "ok":
            v = verify_deferred_ack(case["envelope"], KEYS)
            assert v.ack == check_deferred_ack(case["ack"])
            assert v.ack_jcs == case["envelope"]["ack_jcs"]
            check_deferred_request(case["request"])
            # The request and the acknowledgement name one decision (spec §4 step 3's identity half).
            r = case["request"]
            for k in ("tenant", "env", "flow_id", "domain", "attempt_id", "ask_id"):
                assert getattr(v.ack, k) == r[k]
            assert v.ack.policy_digest == r["expected_policy"]["digest"]
        else:
            with pytest.raises(GateDeferredRefused) as e:
                verify_deferred_ack(case["envelope"], KEYS)
            assert e.value.rule == expect["check"], str(e.value)
        return
    ack = check_deferred_ack(case["ack"])
    if expect["result"] == "ok":
        check_decided_link(ack, _decided(case))
    else:
        with pytest.raises(GateDeferredRefused) as e:
            check_decided_link(ack, _decided(case))
        assert e.value.rule == expect["check"], str(e.value)
    if "decided_full" in case:
        # The full form's signed line is the answer the link reads.
        assert json.loads(case["decided_full"]["answer_jcs"]) == case["decided_answer"]


@pytest.mark.parametrize("name", sorted(CASES))
def test_vector(name: str) -> None:
    _replay(name, CASES[name])


def test_every_case_is_replayed() -> None:
    replayed = [n for n in CASES if _kind(n, CASES[n]) != "constants"]
    assert len(replayed) == 35


def test_a_v2_prefixed_signature_never_verifies_as_an_ack() -> None:
    # The vector's own case: the acknowledgement's leaf signed under v2's 71-byte message.
    with pytest.raises(GateDeferredRefused) as e:
        verify_deferred_ack(CASES["signed_under_v2_prefix"]["envelope"], KEYS)
    assert e.value.rule == "signature"

    # And built here: a valid acknowledgement, re-signed under v2's prefix (format ‖ 0x0A ‖ root ‖ count ‖
    # be64(signed_at_ms), 71 bytes) with the trusted key, never verifies; the same key over the 70-byte
    # message does.
    good = CASES["requested_certified"]["envelope"]
    leaf = hashlib.sha256(good["ack_jcs"].encode("utf-8")).digest()
    at = good["signature"]["signed_at_ms"]
    v2_msg = b"decision-api-gate-response.v2\n" + leaf + b"\x01" + at.to_bytes(8, "big")
    assert len(v2_msg) == 71

    def signed(msg: bytes) -> dict:
        sig = base64.urlsafe_b64encode(_SK.sign(msg)).rstrip(b"=").decode()
        return {
            "ack_jcs": good["ack_jcs"],
            "signature": {**good["signature"], "sig": sig},
        }

    with pytest.raises(GateDeferredRefused) as e:
        verify_deferred_ack(signed(v2_msg), KEYS)
    assert e.value.rule == "signature"
    ours = deferred_signing_message(leaf, at)
    assert len(ours) == 70
    assert signed(ours)["signature"]["sig"] == good["signature"]["sig"]
    verify_deferred_ack(signed(ours), KEYS)


def test_envelope_text_and_bytes_verify_alike() -> None:
    e = CASES["requested_settling_explore"]["envelope"]
    text = json.dumps(e)
    assert verify_deferred_ack(text, KEYS) == verify_deferred_ack(e, KEYS)
    assert verify_deferred_ack(text.encode(), KEYS) == verify_deferred_ack(e, KEYS)


def test_a_repeated_key_in_ack_jcs_is_not_i_json() -> None:
    # Signed correctly, so only the I-JSON rule can refuse it (class binding).
    good = CASES["requested_certified"]["envelope"]
    line = good["ack_jcs"][:-1] + ',"kind":"requested"}'
    leaf = hashlib.sha256(line.encode()).digest()
    at = good["signature"]["signed_at_ms"]
    sig = (
        base64.urlsafe_b64encode(_SK.sign(deferred_signing_message(leaf, at)))
        .rstrip(b"=")
        .decode()
    )
    env = {
        "ack_jcs": line,
        "signature": {
            "leaf_sha256": "sha256:" + leaf.hex(),
            "signed_at_ms": at,
            "key_id": KEY_ID,
            "sig": sig,
        },
    }
    with pytest.raises(GateDeferredRefused) as e:
        verify_deferred_ack(env, KEYS)
    assert e.value.rule == "binding"
