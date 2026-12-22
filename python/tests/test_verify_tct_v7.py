"""``verify_tct`` and both clients' ``verify_decision`` over v7 records: every runtime-minted record in
``conformance/v7/person_decision_records.json`` gets the verdict the runtime's own verifier gives it."""

from __future__ import annotations

import asyncio
import copy
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

import seam_sdk.crypto as crypto
from seam_sdk import SeamClient, verify_tct
from seam_sdk import aio
from seam_sdk._commitment_proof import _commitment_of
from seam_sdk._gen.seam.api.v1 import seam_pb2 as pb

RECORDS = json.loads(
    (
        Path(__file__).resolve().parents[2]
        / "conformance"
        / "v7"
        / "person_decision_records.json"
    ).read_text()
)
CASES = {c["name"]: c for c in RECORDS["cases"]}
ISSUER = RECORDS["issuer_aid"]
DECISION = RECORDS["decision_id"]
OTHER = RECORDS["other_decision_id"]
SEAL_MS = RECORDS["seal_ms"]
NOW_S = SEAL_MS // 1000
CASE = pytest.mark.parametrize("name", sorted(CASES))


def _tct(proof, commitment=None, **kw):
    kw.setdefault("decision_id", DECISION)
    kw.setdefault("sealed_at_ms", SEAL_MS)
    c = _commitment_of(proof) if commitment is None else commitment
    return verify_tct(ISSUER, bytes(proof["signed_artifact"]).decode(), c, NOW_S, **kw)


@CASE
def test_every_record_verifies_as_the_runtime_reads_it(name):
    assert _tct(CASES[name]["proof"]) is CASES[name]["expect"]["verified"]


def test_a_person_decision_needs_the_decision_it_is_read_for():
    proof = CASES["valid"]["proof"]
    assert _tct(proof) is True  # each refusal below differs from this in one argument
    assert _tct(proof, decision_id=None, sealed_at_ms=None) is False
    assert _tct(proof, decision_id=OTHER) is False
    assert _tct(proof, sealed_at_ms=SEAL_MS + 1) is False
    assert _tct(proof, decision=("other", "session")) is False


@pytest.mark.parametrize(
    "edit",
    [
        {"action": "tampered"},
        {"gate_v2": None},
        {"env": None},
        {"env": "sandbox2"},
        {"explanation": None},
        {"explanation": []},
        {"gate_body": b"\x01"},
        {"trailers": b"\x0a\x01x"},
    ],
    ids=lambda e: "-".join(f"{k}={v!r}" for k, v in e.items()),
)
def test_an_edited_record_is_refused(edit):
    whole = copy.deepcopy(_commitment_of(CASES["valid"]["proof"]))
    assert _tct(CASES["valid"]["proof"], whole) is True
    c = {**whole, **edit}
    assert _tct(CASES["valid"]["proof"], c) is False


def _proto(name):
    """The case as the ``Commitment`` message ``GetCommitmentProof`` serves."""
    return _proto_of(CASES[name]["proof"])


def _proto_of(root):
    v = _commitment_of(root)
    c = pb.Commitment(
        signed_artifact=bytes(root["signed_artifact"]),
        gate_v2=pb.GateRecord(body=v["gate_v2"]),
        explanation_digest=v["explanation_digest"],
    )
    for k in ("id", "action", "authority", "auth_method", "trust_basis", "committer"):
        setattr(c, k, v[k])
    for k in ("supersedes", "env", "governing_doc_sha256"):
        if v.get(k) is not None:
            setattr(c, k, v[k])
    for e in v["explanation"]:
        entry = c.explanation.add(
            kind=pb.ExplanationKind.Value("EXPLANATION_KIND_" + e["kind"].upper()),
            participant=e["participant"],
            proposal_id=e["proposal_id"],
            value=e["value"],
            reason=e["reason"],
        )
        for k in ("confidence", "rationale_ref"):
            if e.get(k) is not None:
                setattr(entry, k, e[k])
        for k, x in (e.get("voter_verification") or {}).items():
            if k == "method":
                x = {
                    "pop": pb.VOTER_VERIFICATION_POP,
                    "cp_signed": pb.VOTER_VERIFICATION_CP_SIGNED,
                }[x]
            if x is not None:
                setattr(entry.voter_verification, k, x)
    return SimpleNamespace(issuer_aid=ISSUER, commitment=c)


def _sync(proof, decision_id, **kw):
    client = SeamClient.connect("127.0.0.1:1")
    client.get_commitment_proof = lambda _id, **_kw: proof
    return client.verify_decision(decision_id, ISSUER, **kw)


def _async(proof, decision_id, **kw):
    async def run():
        client = aio.SeamClient.connect("127.0.0.1:1")

        async def get_proof(_id, **_kw):
            return proof

        client.get_commitment_proof = get_proof
        try:
            return await client.verify_decision(decision_id, ISSUER, **kw)
        finally:
            await client.close()

    return asyncio.run(run())


@pytest.fixture
def at_the_seal(monkeypatch):
    monkeypatch.setattr(crypto.time, "time", lambda: float(NOW_S))


@CASE
@pytest.mark.parametrize("ask", [_sync, _async])
@pytest.mark.parametrize("kw", [{}, {"sealed_at_ms": SEAL_MS}], ids=["plain", "sealed"])
def test_verify_decision_reads_every_record(at_the_seal, ask, name, kw):
    want = CASES[name]["expect"]["verified"]
    assert ask(_proto(name), DECISION, **kw) is want


@pytest.mark.parametrize("ask", [_sync, _async])
@pytest.mark.parametrize("name", ["valid", "gate_disagrees_route_null"])
def test_verify_decision_refuses_another_decisions_record(at_the_seal, ask, name):
    assert ask(_proto(name), DECISION) is True
    assert ask(_proto(name), OTHER) is False
    assert ask(_proto(name), OTHER, sealed_at_ms=SEAL_MS) is False


@pytest.mark.parametrize("ask", [_sync, _async])
@pytest.mark.parametrize("extra", ["items", "requester"])
def test_a_v7_record_served_with_v8_items_or_a_requester_is_refused(
    at_the_seal, ask, extra
):
    """Items and a requester are v8 fields: a v7 record that carries one is refused, as the proof reader does."""
    proof = _proto("valid")
    assert ask(proof, DECISION, sealed_at_ms=SEAL_MS) is True
    if extra == "items":
        proof.commitment.items.digest = bytes(32)
    else:
        proof.commitment.requester.digest = bytes(32)
    assert ask(proof, DECISION, sealed_at_ms=SEAL_MS) is False


# ── the env and selection rules, through every entry point ───────────────────────────────────────────

SHARED = json.loads(
    (
        Path(__file__).resolve().parents[2]
        / "conformance"
        / "v7"
        / "commitment_proof_cases.json"
    ).read_text()
)


def _shared(name):
    """One shared case as ``(proof, decision id)``: its record with the case's members and token."""
    c = next(c for c in SHARED["cases"] if c["name"] == name)
    proof = {**copy.deepcopy(CASES[c["record"]]["proof"]), **c.get("set", {})}
    proof["signed_artifact"] = list(c["token"].encode())
    return proof, c.get("decision_id", SHARED["defaults"]["decision_id"])


@pytest.mark.parametrize(
    "name, want",
    [("env_sandbox_sandbox_id", True), ("env_live_sandbox_id", False)],
)
def test_the_env_is_the_placements_in_every_entry_point(at_the_seal, name, want):
    proof, decision_id = _shared(name)
    assert _tct(proof, decision_id=decision_id) is want
    for ask in (_sync, _async):
        message = _proto_of(proof)
        assert ask(message, decision_id) is want
        assert ask(message, decision_id, sealed_at_ms=SEAL_MS) is want


def test_a_selection_digest_without_its_block_is_refused():
    proof, decision_id = _shared("selection_object")
    c = _commitment_of(proof)
    assert _tct(proof, c, decision_id=decision_id) is True
    digest = crypto.selection_digest(crypto.selection_body(crypto._selection_block(c)))
    assert (
        _tct(proof, {**c, "selection_digest": digest}, decision_id=decision_id) is True
    )
    alone = {**c, "selection": None, "selection_digest": digest}
    assert _tct(proof, alone, decision_id=decision_id) is False
    assert _tct(proof, alone, decision_id=None, sealed_at_ms=None) is False
