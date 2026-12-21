"""``seam-commitment-digest:v7``: ``conformance/v7/commitment_digest_v7_vector.json`` row by row, the readable
part of ``commitment_digest_v7_signed_vector.json``, and the v7 reading of a served commitment.

v7 is v6's thirteen fields with four changed (field 0's domain, field 4's binary supersedes, field 6's
stored trust basis, field 10 over a whole Gate body v2/v3 under ``seam-gate-digest:v2``, field 12 the
chain's env). The signed vector's records are the runtime's binary ``record_v7`` (no Python reader): this
file checks each token's envelope, statement selection and ``jti`` binding to its decision and seal time.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from seam_sdk import (
    COMMITMENT_DIGEST_V7_DOMAIN,
    CommitmentRefused,
    commitment_digest_v7,
    gate_seal_digest,
    select_commitment_version,
    tct_jti,
)
from seam_sdk.crypto import (
    COMMITMENT_EXT_KEY,
    _select_statement_version,
    _tct_commitment_digest,
    _tct_envelope,
    v7_field_4,
    v7_field_6,
)

V7 = Path(__file__).resolve().parents[2] / "conformance" / "v7"
# After every vector's `iat`: a token from the future is refused.
NOW = 1_800_000_000
VEC = json.loads((V7 / "commitment_digest_v7_vector.json").read_text())
SIGNED = json.loads((V7 / "commitment_digest_v7_signed_vector.json").read_text())


def _commitment(case: dict) -> dict:
    c = dict(case["commitment"])
    c["explanation_digest"] = case["explanation_digest"]
    for k in ("selection_digest", "governing_doc_sha256", "env"):
        c[k] = case[k]
    if case.get("gate_body"):
        c["gate_v2"] = case["gate_body"]
    else:
        c["gate_digest_v2"] = case.get("gate_digest_v2")
    return c


def test_the_vector_is_the_one_this_reader_knows():
    assert VEC["commitment_digest_domain"] == COMMITMENT_DIGEST_V7_DOMAIN
    assert VEC["gate_digest_domain"] == "seam-gate-digest:v2"
    assert len(VEC["cases"]) == 9 and len(VEC["negatives"]) == 4
    assert len(VEC["statement_selection"]) == 5


@pytest.mark.parametrize("case", VEC["cases"], ids=lambda c: c["name"])
def test_every_case_recomputes(case):
    c = _commitment(case)
    assert v7_field_4(c.get("supersedes")).hex() == case["field_4"]
    assert (
        v7_field_6(c["trust_basis"], c.get("committer") or "").hex() == case["field_6"]
    )
    if case.get("gate_body"):
        assert (
            gate_seal_digest(bytes.fromhex(case["gate_body"])).hex()
            == case["gate_digest_v2"]
        )
    assert commitment_digest_v7(c) == case["commitment_digest"]


@pytest.mark.parametrize("case", VEC["cases"], ids=lambda c: c["name"])
def test_the_gate_digest_alone_is_the_same_field(case):
    """Field 10 from ``gate_digest_v2`` (digest only) equals field 10 from the body it digests."""
    if not case.get("gate_body"):
        pytest.skip("no gate body")
    c = _commitment(case)
    del c["gate_v2"]
    c["gate_digest_v2"] = case["gate_digest_v2"]
    assert commitment_digest_v7(c) == case["commitment_digest"]


@pytest.mark.parametrize("row", VEC["negatives"], ids=lambda r: r["name"])
def test_every_negative_names_its_rule(row):
    c = dict(row["commitment"])
    c["governing_doc_sha256"] = row["governing_doc_sha256"]
    c["env"] = row["env"]
    with pytest.raises(CommitmentRefused) as e:
        commitment_digest_v7(c)
    assert e.value.rule == row["rule"]


@pytest.mark.parametrize("row", VEC["statement_selection"], ids=lambda r: r["name"])
def test_statement_selection(row):
    def select():
        if "ext" in row:
            return select_commitment_version(row["ext"])
        return _select_statement_version(json.loads(row["statement"]))

    # Written when v8 was the example of an unknown domain; it now names the next digest.
    if row["name"] == "domain_v8":
        assert select() == "v8"
        return

    if row["expect"] == "refused":
        with pytest.raises(CommitmentRefused) as e:
            select()
        assert e.value.rule == row["rule"]
    else:
        assert select() == row["expect"]


def test_a_gate_body_v1_is_refused_in_field_10():
    case = next(c for c in VEC["cases"] if c.get("gate_body"))
    c = _commitment(case)
    c["gate_v2"] = "01" + case["gate_body"][2:]
    with pytest.raises(CommitmentRefused) as e:
        commitment_digest_v7(c)
    assert e.value.rule == "v7_refuses_gate_body_v1"


# ── the v7 reading of a served commitment (project_commitment) ───────────────────────────────────────


GATED = next(c for c in VEC["cases"] if c.get("gate_body") and c.get("env"))


@pytest.mark.parametrize(
    "edit,rule",
    [
        (dict(gate_v2=None), "v7_gate_v2_missing"),
        (dict(gate_body=b"\x01"), "gate_v1_and_v2"),
        (dict(gate_v2=None, gate_body=b"\x01"), "v7_refuses_gate_body_v1"),
        (dict(env=None), "v7_env_missing"),
        (dict(env="prod"), "env_not_sandbox_or_live"),
        (dict(gate_v2="04" + "00" * 30), "gate_seal_body_unknown_version"),
    ],
    ids=["no_gate_v2", "v1_beside_v2", "v1_only", "no_env", "bad_env", "gate_v4"],
)
def test_the_v7_projection_refuses(edit, rule):
    c = {**_commitment(GATED), **edit}
    with pytest.raises(CommitmentRefused) as e:
        _tct_commitment_digest("v7", c)
    assert e.value.rule == rule


def test_the_v7_projection_reads_the_gated_case():
    assert (
        _tct_commitment_digest("v7", _commitment(GATED)) == GATED["commitment_digest"]
    )


def test_a_gate_v2_outside_v7_is_refused():
    for version in ("v5", "v6"):
        with pytest.raises(CommitmentRefused) as e:
            _tct_commitment_digest(version, _commitment(GATED))
        assert e.value.rule == "gate_body_v2_outside_v7"


def test_a_person_decided_seal_is_refused_without_the_reader_rule():
    rec = json.loads((V7 / "person_decision_records.json").read_text())
    proof = next(c for c in rec["cases"] if c["name"] == "valid")["proof"]
    c = {**_commitment(GATED), "gate_v2": bytes(proof["gate_v2"])}
    with pytest.raises(CommitmentRefused) as e:
        _tct_commitment_digest("v7", c)
    assert e.value.rule == "seal_person_decided_unchecked"


# ── the signed vector: envelope, selection and binding ───────────────────────────────────────────────


@pytest.mark.parametrize("case", SIGNED["v7_signed"], ids=lambda c: c["name"])
def test_every_signed_v7_token_verifies_and_names_its_decision(case):
    payload = _tct_envelope(SIGNED["issuer_aid"], case["signed_artifact"], NOW)
    stmt = payload["ext"][COMMITMENT_EXT_KEY]
    assert _select_statement_version(stmt) == case["expect"] == "v7"
    assert payload["iat"] == case["seal_ms"] // 1000
    assert payload["jti"] == tct_jti(case["decision_id"], case["seal_ms"])
    # The record carries its signed token, hence the statement's digest, verbatim.
    assert stmt["commitment_digest"].encode() in bytes.fromhex(case["record_v7"])


@pytest.mark.parametrize("case", SIGNED["v6_reexpressed"], ids=lambda c: c["name"])
def test_a_v6_token_reexpressed_still_selects_v6(case):
    payload = _tct_envelope(SIGNED["issuer_aid"], case["signed_artifact"], NOW)
    assert _select_statement_version(payload["ext"][COMMITMENT_EXT_KEY]) == "v6"


def test_another_issuer_refuses_the_envelope():
    case = SIGNED["v7_signed"][0]
    with pytest.raises(CommitmentRefused) as e:
        _tct_envelope(
            "aid:pubkey:wFDFY3pE-oYp__PMzOIwDLNipj2Z2V_FQUUmb0MyRFo",
            case["signed_artifact"],
            NOW,
        )
    assert e.value.rule == "seal_key_cert_unverified"


# ── the envelope reader agrees with verify_tct ───────────────────────────────────────────────────────
#
# `_tct_envelope` (verify_commitment_proof's envelope, naming its rule) restates verify_tct's envelope
# checks; verify_tct is left byte-unchanged because docs cite its lines. Every row of the shared exp
# vector varies the envelope alone, so the two must agree on each.

EXP = json.loads(
    (
        Path(__file__).resolve().parents[2] / "conformance" / "tct_exp_extended.json"
    ).read_text()
)


@pytest.mark.parametrize("case", EXP["cases"], ids=lambda c: c["name"])
def test_the_envelope_agrees_with_verify_tct(case):
    from seam_sdk import verify_tct

    whole = verify_tct(EXP["issuer_aid"], case["jws"], EXP["commitment"], case["now_s"])
    try:
        _tct_envelope(EXP["issuer_aid"], case["jws"], case["now_s"])
        envelope = True
    except Exception:
        envelope = False
    assert whole is envelope is case["expect"]
