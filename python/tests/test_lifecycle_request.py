"""L1-sdk-req P2 — the request half of the decision lifecycle (L0.5c, dark): ``prepare_decision`` and the Gate
parameters on ``run_decision`` / ``submit_commit``, in both clients.

Oracles: seam-runtime ``seam.proto`` (``RunDecisionRequest`` 10-14, ``CommitRequest`` 6-10, ``GateCase``,
``GateUnit``, ``GateAnswer``, ``PrepareDecisionRequest``), ``docs/specs/decision-lifecycle-api.v1.md`` (the
typed-case grammar, the contract-only refusal) and ``decision-lifecycle-rules.v1.md`` §2 check 3 (``decision_id``
travels with ``prepare_id``). No network: the shared recorder harness of ``test_credential_refresh``.
"""

from __future__ import annotations

import types

import grpc
import pytest

from seam_sdk import (
    Agent,
    GateAnswer,
    GateCase,
    GateRetryClass,
    GateUnit,
    InvalidGateRequestError,
    gate_refusal_field,
    gate_retry_class,
    is_lifecycle_not_built,
)
from seam_sdk._gen.seam.api.v1 import seam_pb2 as pb
from seam_sdk.client import _vote_messages
from seam_sdk.errors import InvalidArgumentError
from seam_sdk.ids import _v7_refusal

from _sids import sid
from test_credential_refresh import _Harness, _seed, _Wire
from test_credential_wiring import CRED_SEED
from test_refusals import _err

U = grpc.StatusCode
SEED = bytes(range(32))
CASE = GateCase("payments.refund", {"amount_band": "high", "amount": 120, "vip": True})
TENANT = "acme"
DID = f"dec:{TENANT}:refunds:l:0193a5b2-7c4e-7d10-8f00-000000000001"
DID2 = f"dec:{TENANT}:refunds:l:0193a5b2-7c4e-7d10-8f00-000000000002"
PREP = "0193a5b2-7c4e-7d10-8f00-0000000000aa"
ASK = "0193a5b2-7c4e-7d10-8f00-0000000000bb"
COMPACT = b"\xd2\x04" + b"\x00" * 8
LIFECYCLE_RUN = ("gate_case", "unit", "prepare_id", "prepared_answer", "decision_id")


@pytest.fixture(params=["sync", "aio"])
def h(request):
    harness = _Harness(request.param == "aio")
    yield harness
    harness.close()


def _client(h: _Harness, wire: _Wire):
    c = h.client(wire)
    if h.aio:

        async def fake(agent, timeout=None):
            return pb.PinnedPresentation()

        c._presentation = fake
    else:
        c._presentation = lambda agent, timeout=None: pb.PinnedPresentation()
    _seed(c, Agent(CRED_SEED))
    return c


def _run(h, c, **kw):
    return h.run(
        c.run_decision(Agent(SEED), sid("s1"), ["a"], [("a", "APPROVE")], **kw)
    )


def _commit(h, c, **kw):
    return h.run(
        c.submit_commit("s1", "c1", "approve", credential=Agent(CRED_SEED), **kw)
    )


def _prepare(h, c, gate_case=CASE, **kw):
    return h.run(
        c.prepare_decision(sid("s1"), gate_case, credential=Agent(CRED_SEED), **kw)
    )


# ── (a) absent parameters keep the bytes ──────────────────────────────────────────────────────────


def test_run_decision_without_gate_arguments_sends_todays_bytes(h):
    wire = _Wire()
    _run(h, _client(h, wire))
    ((_, req, _),) = wire.of("RunDecision")
    want = pb.RunDecisionRequest(
        session_id=sid("s1"),
        participants=["a"],
        votes=_vote_messages([("a", "APPROVE")]),
        presentation=pb.PinnedPresentation(),
    )
    assert req.SerializeToString() == want.SerializeToString()
    assert not any(req.HasField(f) for f in LIFECYCLE_RUN)


def test_submit_commit_without_gate_arguments_sends_todays_bytes(h):
    wire = _Wire()
    _commit(h, _client(h, wire))
    ((_, req, _),) = wire.of("SubmitCommit")
    want = pb.CommitRequest(session_id="s1", commitment_id="c1", action="approve")
    assert req.SerializeToString() == want.SerializeToString()
    assert not any(req.HasField(f) for f in LIFECYCLE_RUN)


# ── (b) each argument sets exactly its field ──────────────────────────────────────────────────────


FULL = dict(
    gate_case=CASE,
    unit=GateUnit.business_event("order-42"),
    prepare_id=PREP,
    prepared_answer=GateAnswer(compact=COMPACT),
    decision_id=DID,
)


@pytest.mark.parametrize("verb", ["RunDecision", "SubmitCommit"])
def test_every_gate_argument_lands_in_its_field(h, verb):
    wire = _Wire()
    c = _client(h, wire)
    (_run if verb == "RunDecision" else _commit)(h, c, **FULL)
    ((_, req, _),) = wire.of(verb)
    assert req.gate_case.domain == "payments.refund"
    assert req.gate_case.case_json == CASE.case_json
    assert req.unit.WhichOneof("unit") == "business_event_id"
    assert req.unit.business_event_id == "order-42"
    assert req.prepare_id == PREP
    assert req.prepared_answer.compact == COMPACT
    assert req.decision_id == DID


@pytest.mark.parametrize("field", ["gate_case", "unit"])
def test_one_gate_argument_sets_only_its_own_field(h, field):
    wire = _Wire()
    _commit(h, _client(h, wire), **{field: FULL[field]})
    ((_, req, _),) = wire.of("SubmitCommit")
    assert [f for f in LIFECYCLE_RUN if req.HasField(f)] == [field]


def test_a_unit_ref_unit_and_a_full_json_answer(h):
    wire = _Wire()
    raw = b'{"answer_jcs":"x","anchor":"y","signature":"z"}'
    _commit(
        h,
        _client(h, wire),
        unit=GateUnit.first_decision(DID2),
        prepare_id=PREP,
        decision_id=DID,
        prepared_answer=pb.GateAnswer(
            full_json=raw
        ),  # the raw message is accepted and re-checked
    )
    ((_, req, _),) = wire.of("SubmitCommit")
    assert req.unit.WhichOneof("unit") == "unit_ref" and req.unit.unit_ref == DID2
    assert req.prepared_answer.WhichOneof("form") == "full_json"
    assert req.prepared_answer.full_json == raw


# ── (c) prepare_decision: the call, the ask ───────────────────────────────────────────────────────


def test_prepare_decision_mints_a_fresh_uuidv7_ask_per_call(h):
    wire = _Wire()
    c = _client(h, wire)
    _prepare(h, c)
    _prepare(h, c)
    reqs = [r for _, r, _ in wire.of("PrepareDecision")]
    assert len(reqs) == 2
    for r in reqs:
        assert _v7_refusal(r.ask_id) is None
        assert r.session_id == sid("s1")
        assert r.gate_case.case_json == CASE.case_json
        assert not r.HasField("unit") and not r.HasField("decision_id")
        assert not r.HasField("expected_flow")
    assert reqs[0].ask_id != reqs[1].ask_id


def test_prepare_decision_carries_a_given_ask_unit_and_decision_id(h):
    wire = _Wire()
    _prepare(
        h,
        _client(h, wire),
        unit=GateUnit.first_decision(DID2),
        decision_id=DID,
        ask_id=ASK,
    )
    ((_, r, _),) = wire.of("PrepareDecision")
    assert (r.ask_id, r.decision_id, r.unit.unit_ref) == (ASK, DID, DID2)
    assert not r.HasField("waiting_case_id"), "not given is not sent"


def test_prepare_decision_names_the_waiting_case(h):
    wire = _Wire()
    _prepare(h, _client(h, wire), waiting_case_id=DID2)
    ((_, r, _),) = wire.of("PrepareDecision")
    assert r.waiting_case_id == DID2 and not r.HasField("decision_id")


def test_the_resend_after_a_refused_ticket_is_the_same_ask(h):
    wire = _Wire()
    wire.reject["PrepareDecision"] = 1
    _prepare(h, _client(h, wire))
    sent = wire.of("PrepareDecision")
    assert len(sent) == 2 and wire.admits == 1
    first, second = (r for _, r, _ in sent)
    assert first.SerializeToString() == second.SerializeToString()
    assert first.ask_id == second.ask_id
    tickets = [dict(md)["x-seam-ticket-bin"] for _, _, md in sent]
    assert tickets[0] != tickets[1], "re-signed under the new ticket"


def test_prepare_decision_without_a_signer_sends_unsigned_like_submit_commit(h):
    wire = _Wire()
    c = h.client(wire)
    h.run(c.prepare_decision(sid("s1"), CASE))
    ((_, _, md),) = wire.of("PrepareDecision")
    assert md is None


def test_prepare_decision_returns_the_runtimes_response(h):
    wire = _Wire()
    served = pb.PrepareDecisionResponse(
        decision_id=DID, prepare_id=PREP, execute_by_ms=1_700_000_000_000
    )
    wire.serve["PrepareDecision"] = served
    assert _prepare(h, _client(h, wire)) == served


# ── (d) every refusal happens before any RPC ──────────────────────────────────────────────────────


REFUSED_COMMIT = {
    "prepare_id_without_decision_id": dict(prepare_id=PREP),
    "decision_id_without_prepare_id": dict(decision_id=DID),
    "answer_without_prepare_id": dict(prepared_answer=GateAnswer(compact=COMPACT)),
    "uppercase_prepare_id": dict(prepare_id=PREP.upper(), decision_id=DID),
    "v4_prepare_id": dict(
        prepare_id="0193a5b2-7c4e-4d10-8f00-0000000000aa", decision_id=DID
    ),
    "v1_decision_id": dict(prepare_id=PREP, decision_id=f"dec:{TENANT}:{sid('s1')}"),
    "over_cap_decision_id": dict(
        prepare_id=PREP,
        decision_id=f"dec:{'t' * 40}:{'f' * 45}:l:0193a5b2-7c4e-7d10-8f00-000000000001",
    ),
    "answer_with_no_form": dict(
        prepare_id=PREP, decision_id=DID, prepared_answer=pb.GateAnswer()
    ),
}


@pytest.mark.parametrize("verb", ["RunDecision", "SubmitCommit"])
@pytest.mark.parametrize("args", REFUSED_COMMIT.values(), ids=list(REFUSED_COMMIT))
def test_a_bad_gate_argument_is_refused_before_any_rpc(h, verb, args):
    wire = _Wire()
    c = _client(h, wire)
    with pytest.raises(InvalidGateRequestError):
        (_run if verb == "RunDecision" else _commit)(h, c, **args)
    assert wire.calls == [], "nothing reached the wire: no challenge, no admit, no call"


def test_a_refused_gate_argument_spends_no_admission_nonce(h):
    """The order in run_decision: the session id, the votes, the Gate arguments, and only then the
    presentation (which spends a challenge). A refused Gate argument never reaches the handshake."""
    wire = _Wire()
    c = _client(h, wire)
    presented: list = []
    if h.aio:

        async def fake(agent, timeout=None):
            presented.append(agent)
            return pb.PinnedPresentation()

        c._presentation = fake
    else:

        def fake_sync(agent, timeout=None):
            presented.append(agent)
            return pb.PinnedPresentation()

        c._presentation = fake_sync
    with pytest.raises(InvalidGateRequestError):
        _run(h, c, prepare_id=PREP)
    assert presented == [] and wire.calls == []
    _run(h, c, gate_case=CASE)
    assert len(presented) == 1, "the same client presents once the arguments are good"


@pytest.mark.parametrize(
    "args",
    [
        dict(gate_case={"amount": 1}),
        dict(unit="order-42"),
        dict(prepare_id=7, decision_id=DID),
    ],
    ids=["case_dict", "unit_str", "prepare_id_int"],
)
def test_a_wrong_type_is_a_type_error_before_any_rpc(h, args):
    wire = _Wire()
    with pytest.raises(TypeError):
        _commit(h, _client(h, wire), **args)
    assert wire.calls == []


@pytest.mark.parametrize(
    ("args", "exc"),
    [
        (dict(ask_id="not-a-uuid"), InvalidGateRequestError),
        (dict(ask_id=PREP.upper()), InvalidGateRequestError),
        (dict(decision_id=f"dec:{TENANT}:{sid('s1')}"), InvalidGateRequestError),
        (dict(waiting_case_id=f"dec:{TENANT}:{sid('s1')}"), InvalidGateRequestError),
        (dict(unit=GateUnit), TypeError),
        (dict(gate_case=("d", {})), TypeError),
    ],
    ids=[
        "ask_shape",
        "ask_upper",
        "v1_decision_id",
        "v1_waiting_case_id",
        "unit_class",
        "case_tuple",
    ],
)
def test_prepare_decision_refuses_before_any_rpc(h, args, exc):
    wire = _Wire()
    c = _client(h, wire)
    args = dict(args)  # the parametrized dict is shared by the sync and aio runs
    gate_case = args.pop("gate_case", CASE)
    with pytest.raises(exc):
        _prepare(h, c, gate_case=gate_case, **args)
    assert wire.calls == []


def test_prepare_decision_refuses_a_bad_session_id_before_any_rpc(h):
    from seam_sdk import InvalidSessionIdError

    wire = _Wire()
    c = _client(h, wire)
    with pytest.raises(InvalidSessionIdError):
        h.run(c.prepare_decision("s1", CASE, credential=Agent(CRED_SEED)))
    assert wire.calls == []


# ── (e) the runtime's contract-only refusal, mapped ───────────────────────────────────────────────


def _not_built(**metadata) -> InvalidArgumentError:
    err = _err(
        U.INVALID_ARGUMENT,
        "GATE_LIFECYCLE_NOT_BUILT",
        retry_class="upgrade",
        **metadata,
    )
    assert isinstance(err, InvalidArgumentError)
    return err


def test_a_not_built_run_decision_names_its_field(h):
    wire = _Wire()
    wire.errors["RunDecision"] = _not_built(field="unit")
    with pytest.raises(InvalidArgumentError) as e:
        _run(h, _client(h, wire), unit=GateUnit.business_event("order-42"))
    assert is_lifecycle_not_built(e.value)
    assert gate_retry_class(e.value) is GateRetryClass.UPGRADE
    assert gate_refusal_field(e.value) == "unit"


def test_a_not_built_commit_names_its_field(h):
    wire = _Wire()
    wire.errors["SubmitCommit"] = _not_built(field="gate_case")
    with pytest.raises(InvalidArgumentError) as e:
        _commit(h, _client(h, wire), gate_case=CASE)
    assert is_lifecycle_not_built(e.value)
    assert gate_retry_class(e.value) is GateRetryClass.UPGRADE
    assert gate_refusal_field(e.value) == "gate_case"


def test_the_not_built_prepare_verb_has_no_field(h):
    wire = _Wire()
    wire.errors["PrepareDecision"] = _not_built()
    with pytest.raises(InvalidArgumentError) as e:
        _prepare(h, _client(h, wire))
    assert is_lifecycle_not_built(e.value)
    assert gate_retry_class(e.value) is GateRetryClass.UPGRADE
    assert gate_refusal_field(e.value) is None
    assert len(wire.of("PrepareDecision")) == 1, "an INVALID_ARGUMENT is never resent"


# ── the typed-case grammar (decision-lifecycle-api.v1.md :28; gate-response v2 §4) ─────────────────


@pytest.mark.parametrize(
    "case",
    [
        {},
        {"a": 1.0},
        {"a": (1 << 53) - 1},
        {"a": -((1 << 53) - 1)},
        {"a": 9007199254740991.4},
        {"a": True, "b": False},
        {"k" * 64: "v"},
        {"A_9": "é ✓"},
        types.MappingProxyType({"a": "x"}),
    ],
    ids=[
        "empty",
        "float",
        "max_int",
        "min_int",
        "max_float",
        "bools",
        "key64",
        "unicode",
        "proxy",
    ],
)
def test_the_case_grammar_accepts(case):
    gc = GateCase("d", case)
    assert gc.to_pb().case_json == gc.case_json


@pytest.mark.parametrize(
    "case",
    [
        {"k" * 65: "v"},
        {"": "v"},
        {"a-b": "v"},
        {"é": "v"},
        {1: "v"},
        {"a": 1 << 53},
        {"a": -(1 << 53)},
        {"a": 9007199254740992.0},
        {"a": float("nan")},
        {"a": float("inf")},
        {"a": ""},
        {"a": None},
        {"a": {"b": 1}},
        {"a": [1]},
        {"a": "\ud800"},
        {"a": b"x"},
        {"\ud800": "x"},
    ],
    ids=[
        "key65",
        "key_empty",
        "key_dash",
        "key_unicode",
        "key_int",
        "int_2_53",
        "neg_2_53",
        "float_2_53",
        "nan",
        "inf",
        "empty_str",
        "null",
        "nested",
        "list",
        "lone_surrogate",
        "bytes_value",
        "key_lone_surrogate",
    ],
)
def test_the_case_grammar_refuses_a_mapping(case):
    with pytest.raises(InvalidGateRequestError):
        GateCase("d", case)


@pytest.mark.parametrize(
    "raw",
    [
        b'{"a":1,"a":2}',
        b'{"a":NaN}',
        b'{"a":Infinity}',
        b'{"a":1e400}',
        b"[1]",
        b'"x"',
        b"\xff",
        b'{"a":"\\ud800"}',
        b'{"\\ud800":"x"}',
        b'{"a":',
        b'{"a":{"b":1}}',
        b'{"a":' + b"9" * 5000 + b"}",
        b"[" * 100_000,
    ],
    ids=[
        "duplicate",
        "nan",
        "infinity",
        "overflow",
        "array",
        "string",
        "not_utf8",
        "escaped_surrogate_value",
        "escaped_surrogate_key",
        "truncated",
        "nested",
        "int_past_digit_limit",
        "deep_nesting",
    ],
)
def test_the_case_grammar_refuses_bytes(raw):
    with pytest.raises(InvalidGateRequestError):
        GateCase("d", raw)


def test_case_bytes_are_sent_exactly_as_given():
    raw = b'{ "b" : 2 ,"a":"x" }'
    assert GateCase("d", raw).case_json == raw
    assert GateCase("d", bytearray(raw)).case_json == raw
    numbers = b'{"a":1.0,"b":-0.0,"c":1e15}'
    assert GateCase("d", numbers).case_json == numbers


def test_a_case_is_a_private_copy_equal_by_what_it_sends():
    source = {"a": "x"}
    gc = GateCase("d", source)
    source["a"] = "changed"
    source["b"] = 1
    assert gc.case_json == b'{"a":"x"}' and dict(gc.case) == {"a": "x"}
    gc.case["a"] = "y"  # type: ignore[index]
    assert gc.case_json == b'{"a":"x"}', (
        "the bytes sent are fixed when the case is built"
    )
    buf = bytearray(b'{"a":"x"}')
    from_bytes = GateCase("d", buf)
    buf[0:1] = b" "
    assert from_bytes.case_json == b'{"a":"x"}'
    assert gc == from_bytes and hash(gc) == hash(from_bytes)
    assert gc != GateCase("e", {"a": "x"})
    assert hash(GateAnswer(compact=bytearray(COMPACT))) == hash(
        GateAnswer(compact=COMPACT)
    )


def test_a_case_copies_pickles_and_converts_like_any_dataclass():
    import copy
    import dataclasses
    import pickle

    for gc in (GateCase("d", {"a": "x", "n": 1}), GateCase("d", b'{"a":"x"}')):
        for clone in (copy.copy(gc), copy.deepcopy(gc), pickle.loads(pickle.dumps(gc))):
            assert clone == gc and clone.case_json == gc.case_json
        assert dataclasses.asdict(gc)["domain"] == "d"
    for a in (GateAnswer(compact=COMPACT), GateAnswer(full_json=b"{}")):
        assert pickle.loads(pickle.dumps(a)) == a == copy.deepcopy(a)


def test_a_mapping_case_is_compact_utf8_json():
    assert GateCase("d", {"a": "é", "n": 1}).case_json == '{"a":"é","n":1}'.encode()


@pytest.mark.parametrize("domain", ["", "a b", "x" * 129, "d/1", "é"])
def test_the_domain_grammar_refuses(domain):
    with pytest.raises(InvalidGateRequestError):
        GateCase(domain, {})


def test_the_domain_grammar_accepts_its_whole_alphabet():
    GateCase("Az09._:-" + "x" * 120, {})


def test_a_non_mapping_case_is_a_type_error():
    with pytest.raises(TypeError):
        GateCase("d", "{}")  # type: ignore[arg-type]


# ── GateUnit / GateAnswer shapes ──────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "build",
    [
        lambda: GateUnit(),
        lambda: GateUnit(business_event_id="x", unit_ref=DID),
        lambda: GateUnit.business_event(""),
        lambda: GateUnit.business_event("é" * 129),  # 258 bytes
        lambda: GateUnit.business_event("\ud800"),
        lambda: GateUnit.first_decision(f"dec:{TENANT}:{sid('s1')}"),
        lambda: GateUnit.first_decision("dec:nope"),
    ],
    ids=["none", "both", "empty", "over_256_bytes", "surrogate", "v1_ref", "bad_ref"],
)
def test_a_bad_unit_is_refused(build):
    with pytest.raises(InvalidGateRequestError):
        build()


def test_a_business_event_id_is_bytes_counted_and_used_as_given():
    assert GateUnit.business_event("x" * 256).to_pb().business_event_id == "x" * 256
    assert GateUnit.business_event("é" * 128).to_pb().business_event_id == "é" * 128


@pytest.mark.parametrize(
    "build",
    [
        lambda: GateAnswer(),
        lambda: GateAnswer(full_json=b"{}", compact=COMPACT),
        lambda: GateAnswer(full_json=b""),
        lambda: GateAnswer(compact=b"\xd2\x02rest"),
        lambda: GateAnswer.from_pb(pb.GateAnswer()),
    ],
    ids=["none", "both", "empty", "bad_magic", "pb_no_form"],
)
def test_a_bad_answer_is_refused(build):
    with pytest.raises(InvalidGateRequestError):
        build()


def test_an_answer_round_trips_through_its_message():
    for a in (GateAnswer(compact=COMPACT), GateAnswer(full_json=b'{"x":1}')):
        assert GateAnswer.from_pb(a.to_pb()) == a


# ── (h) the seams: the call signature, a prepared answer carried into the commit, the public shape ──


def test_the_commit_signature_covers_the_gate_fields_on_both_attempts(h):
    """The Gate fields are set before the request is signed, so the call signature's body digest covers
    them, and the resend after a refused ticket re-signs the identical bytes."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from seam_sdk.crypto import request_sig_payload, tool_input_digest

    wire = _Wire()
    wire.reject["SubmitCommit"] = 1
    _commit(
        h,
        _client(h, wire),
        gate_case=CASE,
        unit=GateUnit.business_event("evt-1"),
        prepare_id=PREP,
        prepared_answer=GateAnswer(compact=COMPACT),
        decision_id=DID,
    )
    sent = wire.of("SubmitCommit")
    assert len(sent) == 2
    pub = Ed25519PrivateKey.from_private_bytes(Agent(CRED_SEED).seed).public_key()
    for _, req, md in sent:
        assert (req.prepare_id, req.decision_id, req.prepared_answer.compact) == (
            PREP,
            DID,
            COMPACT,
        )
        md = dict(md)
        pub.verify(
            md["x-seam-call-sig-bin"],
            request_sig_payload(
                md["x-seam-ticket-bin"],
                "/seam.api.v1.SeamCoordination/SubmitCommit",
                "",
                tool_input_digest(req.SerializeToString()),
            ),
        )
    assert sent[0][1].SerializeToString() == sent[1][1].SerializeToString()


def test_a_prepared_answer_flows_from_prepare_decision_into_the_commit(h):
    wire = _Wire()
    wire.serve["PrepareDecision"] = pb.PrepareDecisionResponse(
        decision_id=DID, prepare_id=PREP, answer=pb.GateAnswer(compact=COMPACT)
    )
    c = _client(h, wire)
    prepared = _prepare(h, c, decision_id=DID)
    _commit(
        h,
        c,
        gate_case=CASE,
        prepare_id=prepared.prepare_id,
        decision_id=prepared.decision_id,
        prepared_answer=GateAnswer.from_pb(prepared.answer),
    )
    ((_, req, _),) = wire.of("SubmitCommit")
    assert (req.prepare_id, req.decision_id) == (PREP, DID)
    assert req.prepared_answer == prepared.answer
    assert req.gate_case == CASE.to_pb()


def test_the_unit_and_answer_take_keywords_only_and_the_retry_class_prints_its_wire_word():
    with pytest.raises(TypeError):
        GateAnswer(COMPACT)  # positional would silently pick full_json
    with pytest.raises(TypeError):
        GateUnit("evt-1")
    from seam_sdk import GateRetryClass

    for c in GateRetryClass:
        assert str(c) == c.value and f"{c}" == c.value and format(c) == c.value
