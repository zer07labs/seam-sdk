"""`client.py` / `aio.py` wiring for the per-request credential (`seam-request-call-v1`, #508).

`request_sig_payload`/`request_sig` themselves are pinned against the runtime's conformance vector
in ``test_request_sig_payload.py``; this file is the layer above — that each of the 19 target verbs,
in BOTH clients, attaches (or omits) the right gRPC metadata for the right RPC/resource/body.

No network: ``_coord``/``_authz``/``_context`` are swapped for a recorder that captures the exact request object
and keyword arguments a wrapper method passed on, and a ticket is pre-seeded into the per-AID cache
so ``credential=`` never needs a real ``Admit``. The signature check recomputes the expected payload
from the RECORDED (i.e. actually-sent) request via the independent, already-tested
``request_sig_payload`` primitive and verifies it with the credential's own Ed25519 public key — a
client that signed a stale, wrong, or missing body would fail this, not merely a client that never
sent metadata at all.
"""

from __future__ import annotations

import asyncio
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature
import pytest

from seam_sdk import Agent, GateCase, SeamClient
from seam_sdk._authorize import TicketCache
from seam_sdk._gen.seam.api.v1 import seam_pb2 as pb
from seam_sdk.aio import SeamClient as AioSeamClient
from seam_sdk.crypto import request_sig_payload, tool_input_digest
from _sids import sid

SEED = bytes(range(32))
CRED_SEED = bytes(range(32, 64))
OTHER_CRED_SEED = bytes(range(64, 96))
TICKET = b"\x01\x02\x03fake-ticket"


def _now_ms() -> int:
    return int(time.time() * 1000)


def _seed_ticket(tickets: dict, aid: str) -> None:
    cache = TicketCache()
    cache.store(TICKET, _now_ms() + 60_000, _now_ms())
    tickets[aid] = cache


def _response_for(name: str):
    """The canned answer for a recorded RPC: its own response type where the wrapper reads a field
    off it (``ReportOutcome``'s ``.recorded``, the context verbs' ``.content_ref``/``.bindings``),
    else a generic ``SessionStep`` the other wrappers never inspect."""
    if name == "ReportOutcome":
        return pb.ReportOutcomeResponse(recorded=True)
    if name == "RegisterContext":
        return pb.ContextRef(content_ref="sha256:" + "0" * 64)
    if name == "ResolveContext":
        return pb.ResolveContextResponse()
    if name == "PrepareDecision":
        return pb.PrepareDecisionResponse()
    return pb.SessionStep(state="Open")


class _Recorder:
    """Stands in for ``_coord``/``_authz``. Every RPC-shaped attribute records ``(req, kwargs)``
    and returns a generic ``SessionStep`` (``ReportOutcome`` gets its own response type, because its
    wrapper reads ``.recorded``). None of the other wrapper methods below inspect the response."""

    def __init__(self, seen: dict):
        self._seen = seen

    def __getattr__(self, name):
        def record(req, **kw):
            self._seen[name] = (req, kw)
            return _response_for(name)

        return record


class _AioRecorder:
    def __init__(self, seen: dict):
        self._seen = seen

    def __getattr__(self, name):
        async def record(req, **kw):
            self._seen[name] = (req, kw)
            return _response_for(name)

        return record


# Every target verb: the RPC's full name (exactly as the client signs it), whether it is a bodyless
# read (resource_id carries the id, no body) or a bodied verb (resource_id="", the whole request is
# the body), and how to invoke it — a lambda over (client, credential) shared verbatim between the
# sync and async clients, since the two wrappers are argument-for-argument identical.
CALLS = {
    "OpenSession": {
        "rpc": "/seam.api.v1.SeamCoordination/OpenSession",
        "bodyless": False,
        "invoke": lambda c, cred: c.open_session(
            Agent(SEED), sid("s1"), ["a", "b"], credential=cred
        ),
    },
    "SubmitProposal": {
        "rpc": "/seam.api.v1.SeamCoordination/SubmitProposal",
        "bodyless": False,
        "invoke": lambda c, cred: c.submit_proposal(
            "s1", "a", "p1", "opt", credential=cred
        ),
    },
    "SubmitVote": {
        "rpc": "/seam.api.v1.SeamCoordination/SubmitVote",
        "bodyless": False,
        "invoke": lambda c, cred: c.submit_vote(
            "s1", "a", "p1", "yes", credential=cred
        ),
    },
    "SubmitEvaluation": {
        "rpc": "/seam.api.v1.SeamCoordination/SubmitEvaluation",
        "bodyless": False,
        "invoke": lambda c, cred: c.submit_evaluation(
            "s1", "a", "p1", "APPROVE", credential=cred
        ),
    },
    "SubmitObjection": {
        "rpc": "/seam.api.v1.SeamCoordination/SubmitObjection",
        "bodyless": False,
        "invoke": lambda c, cred: c.submit_objection(
            "s1", "a", "p1", "reason", credential=cred
        ),
    },
    "SubmitCommit": {
        "rpc": "/seam.api.v1.SeamCoordination/SubmitCommit",
        "bodyless": False,
        "invoke": lambda c, cred: c.submit_commit(
            "s1", "c1", "approve", credential=cred
        ),
    },
    "SubmitApprovalRequest": {
        "rpc": "/seam.api.v1.SeamCoordination/SubmitApprovalRequest",
        "bodyless": False,
        "invoke": lambda c, cred: c.submit_approval_request(
            "s1", "a", "r1", "approve", 2, credential=cred
        ),
    },
    "SubmitBallot": {
        "rpc": "/seam.api.v1.SeamCoordination/SubmitBallot",
        "bodyless": False,
        "invoke": lambda c, cred: c.submit_ballot(
            "s1", "a", "r1", pb.BALLOT_CHOICE_APPROVE, credential=cred
        ),
    },
    # L0.5c (dark): a credentialed, replay-guarded write, bodied like SubmitCommit (resource_id "", the
    # whole request — ask_id included — is the body).
    "PrepareDecision": {
        "rpc": "/seam.api.v1.SeamCoordination/PrepareDecision",
        "bodyless": False,
        "invoke": lambda c, cred: c.prepare_decision(
            sid("s1"),
            GateCase("payments.refund", {"amount_band": "high"}),
            credential=cred,
        ),
    },
    "ReportOutcome": {
        "rpc": "/seam.api.v1.SeamCoordination/ReportOutcome",
        "bodyless": False,
        "invoke": lambda c, cred: c.report_outcome(
            "d1", True, idempotency_key="review-77", credential=cred
        ),
    },
    "CancelSession": {
        "rpc": "/seam.api.v1.SeamCoordination/CancelSession",
        "bodyless": False,
        "invoke": lambda c, cred: c.cancel_session("s1", credential=cred),
    },
    "ExpireSession": {
        "rpc": "/seam.api.v1.SeamCoordination/ExpireSession",
        "bodyless": False,
        "invoke": lambda c, cred: c.expire_session("s1", credential=cred),
    },
    "SessionStatus": {
        "rpc": "/seam.api.v1.SeamCoordination/SessionStatus",
        "bodyless": True,
        "resource_id": "s1",
        "invoke": lambda c, cred: c.session_status("s1", credential=cred),
    },
    "GetDecision": {
        "rpc": "/seam.api.v1.SeamCoordination/GetDecision",
        "bodyless": True,
        "resource_id": "d1",
        "invoke": lambda c, cred: c.get_decision("d1", credential=cred),
    },
    "ReplayDecision": {
        "rpc": "/seam.api.v1.SeamCoordination/ReplayDecision",
        "bodyless": True,
        "resource_id": "d1",
        "invoke": lambda c, cred: c.replay_decision("d1", credential=cred),
    },
    "GetEscalation": {
        "rpc": "/seam.api.v1.SeamAuthorization/GetEscalation",
        "bodyless": True,
        "resource_id": "az-1",
        "invoke": lambda c, cred: c.get_escalation("az-1", credential=cred),
    },
    "GetAuthorizeRecord": {
        "rpc": "/seam.api.v1.SeamAuthorization/GetAuthorizeRecord",
        "bodyless": True,
        "resource_id": "az-2",
        "invoke": lambda c, cred: c.get_authorize_record("az-2", credential=cred),
    },
    "GetCommitmentProof": {
        "rpc": "/seam.api.v1.SeamCoordination/GetCommitmentProof",
        "bodyless": True,
        "resource_id": "d1",
        "invoke": lambda c, cred: c.get_commitment_proof("d1", credential=cred),
    },
    # B1 Phase 2 (runtime 0.72.0): the context verbs serve only a proven subject. Both are BODIED on
    # gRPC — empty resource id, digest over the whole request message.
    "RegisterContext": {
        "rpc": "/seam.api.v1.SeamContext/RegisterContext",
        "bodyless": False,
        "invoke": lambda c, cred: c.register_context(
            b"ctx-bytes", "Digest", ["sha256:" + "a" * 64], credential=cred
        ),
    },
    "ResolveContext": {
        "rpc": "/seam.api.v1.SeamContext/ResolveContext",
        "bodyless": False,
        "invoke": lambda c, cred: c.resolve_context(
            ["sha256:" + "b" * 64, "acdp://reg/x"], credential=cred
        ),
    },
}


def _assert_no_credential_sent(seen: dict, verb: str) -> None:
    req, kw = seen[verb]
    assert kw.get("metadata") is None, (
        f"{verb}: metadata was sent despite credential=None (the default must be unaffected)"
    )


def _assert_credential_sent_and_verifies(
    seen: dict, verb: str, spec: dict, credential: Agent
) -> None:
    req, kw = seen[verb]
    md = kw.get("metadata")
    assert md is not None, f"{verb}: no metadata despite credential="
    md = dict(md)
    assert set(md) == {"x-seam-ticket-bin", "x-seam-call-sig-bin"}, (
        f"{verb}: unexpected metadata keys {set(md)}"
    )
    assert md["x-seam-ticket-bin"] == TICKET, f"{verb}: wrong ticket on the wire"

    resource_id = spec.get("resource_id", "")
    body_digest = "" if spec["bodyless"] else tool_input_digest(req.SerializeToString())
    expected_payload = request_sig_payload(
        TICKET, spec["rpc"], resource_id, body_digest
    )
    pubkey = Ed25519PrivateKey.from_private_bytes(credential.seed).public_key()
    pubkey.verify(
        md["x-seam-call-sig-bin"], expected_payload
    )  # raises InvalidSignature if wrong


def test_sync_credential_wiring_every_verb() -> None:
    credential = Agent(CRED_SEED)
    for verb, spec in CALLS.items():
        seen: dict = {}
        client = SeamClient.connect("127.0.0.1:1")  # lazy channel, never dialed
        client._coord = _Recorder(seen)
        client._authz = _Recorder(seen)
        client._context = _Recorder(seen)
        client._presentation = lambda agent, timeout=None: pb.PinnedPresentation()  # type: ignore
        _seed_ticket(client._tickets, credential.aid)

        spec["invoke"](client, None)
        _assert_no_credential_sent(seen, verb)

        spec["invoke"](client, credential)
        _assert_credential_sent_and_verifies(seen, verb, spec, credential)


def test_async_credential_wiring_every_verb() -> None:
    credential = Agent(CRED_SEED)

    async def scenario() -> None:
        for verb, spec in CALLS.items():
            seen: dict = {}
            client = AioSeamClient.connect("127.0.0.1:1")  # lazy channel, never dialed
            client._coord = _AioRecorder(seen)
            client._authz = _AioRecorder(seen)
            client._context = _AioRecorder(seen)

            async def _fake_presentation(agent, timeout=None):
                return pb.PinnedPresentation()

            client._presentation = _fake_presentation  # type: ignore[method-assign]
            _seed_ticket(client._tickets, credential.aid)

            await spec["invoke"](client, None)
            _assert_no_credential_sent(seen, verb)

            await spec["invoke"](client, credential)
            _assert_credential_sent_and_verifies(seen, verb, spec, credential)
            await client.close()

    asyncio.run(scenario())


@pytest.mark.parametrize("verb", ["SubmitVote", "GetDecision"])
def test_a_different_credential_produces_a_signature_that_does_not_verify(
    verb: str,
) -> None:
    """Confirms the signature is actually keyed on ``credential.seed`` — not a value that happens to
    be constant across agents, which the same-body check above cannot distinguish on its own."""
    spec = CALLS[verb]
    cred_a = Agent(CRED_SEED)
    cred_b = Agent(OTHER_CRED_SEED)
    seen: dict = {}
    client = SeamClient.connect("127.0.0.1:1")
    client._coord = _Recorder(seen)
    client._authz = _Recorder(seen)
    client._context = _Recorder(seen)
    _seed_ticket(client._tickets, cred_a.aid)
    _seed_ticket(client._tickets, cred_b.aid)

    spec["invoke"](client, cred_a)
    _, kw_a = seen[verb]
    sig_a = dict(kw_a["metadata"])["x-seam-call-sig-bin"]

    resource_id = spec.get("resource_id", "")
    body_digest = (
        "" if spec["bodyless"] else tool_input_digest(seen[verb][0].SerializeToString())
    )
    payload = request_sig_payload(TICKET, spec["rpc"], resource_id, body_digest)

    wrong_pubkey = Ed25519PrivateKey.from_private_bytes(cred_b.seed).public_key()
    with pytest.raises(InvalidSignature):
        wrong_pubkey.verify(sig_a, payload)


@pytest.mark.parametrize("aio", [False, True], ids=["sync", "aio"])
def test_submit_vote_carries_the_reason(aio: bool) -> None:
    """#207: the vote reason (#804) reaches the request, and omitting it sends the empty default."""
    seen: dict = {}
    if aio:
        client = object.__new__(AioSeamClient)
        client._coord = _AioRecorder(seen)
        run = lambda **kw: asyncio.run(client.submit_vote("s1", "a", "p1", "no", **kw))  # noqa: E731
    else:
        client = object.__new__(SeamClient)
        client._coord = _Recorder(seen)
        run = lambda **kw: client.submit_vote("s1", "a", "p1", "no", **kw)  # noqa: E731
    run(reason="exceeds the approved budget")
    assert seen["SubmitVote"][0].reason == "exceeds the approved budget"
    run()
    assert seen["SubmitVote"][0].reason == ""


@pytest.mark.parametrize("aio", [False, True], ids=["sync", "aio"])
def test_run_decision_carries_per_vote_reasons(aio: bool) -> None:
    """seam-aegis#119: `Vote.reason` (#804/#851) on the one-shot path. Pairs and triples mix; a pair
    and an empty reason both send the proto default, byte-identical to a vote without one."""
    seen: dict = {}
    agent = Agent(CRED_SEED)
    if aio:
        client = object.__new__(AioSeamClient)
        client._coord = _AioRecorder(seen)

        async def _pres(agent, timeout=None):
            return pb.PinnedPresentation()

        client._presentation = _pres

        def run(votes):
            return asyncio.run(
                client.run_decision(agent, sid("s"), ["a", "b", "c"], votes)
            )
    else:
        client = object.__new__(SeamClient)
        client._coord = _Recorder(seen)
        client._presentation = lambda agent, timeout=None: pb.PinnedPresentation()

        def run(votes):
            return client.run_decision(agent, sid("s"), ["a", "b", "c"], votes)

    run(
        [
            ("a", "APPROVE", "within the approved budget"),
            ("b", "REJECT"),
            ["c", "ABSTAIN", ""],
        ]
    )
    votes = seen["RunDecision"][0].votes
    assert [(v.agent, v.value, v.reason) for v in votes] == [
        ("a", "APPROVE", "within the approved budget"),
        ("b", "REJECT", ""),
        ("c", "ABSTAIN", ""),
    ]
    # Pairs only: the bytes are exactly what the pre-reason helper sent.
    run([("a", "APPROVE"), ("b", "REJECT")])
    assert (
        seen["RunDecision"][0].votes[0].SerializeToString()
        == pb.Vote(agent="a", value="APPROVE").SerializeToString()
    )


@pytest.mark.parametrize("aio", [False, True], ids=["sync", "aio"])
@pytest.mark.parametrize(
    "bad",
    [("a",), ("a", "v", "r", "x"), "av", b"av"],
    ids=["one", "four", "str", "bytes"],
)
def test_run_decision_refuses_a_malformed_vote_before_any_rpc(bad, aio: bool) -> None:
    """Shape only, and before the handshake: neither the presentation nor RunDecision is reached."""
    seen: dict = {}
    reached = []
    if aio:
        client = object.__new__(AioSeamClient)
        client._coord = _AioRecorder(seen)

        async def _apres(agent, timeout=None):
            reached.append("presentation")
            return pb.PinnedPresentation()

        client._presentation = _apres

        def call():
            return asyncio.run(
                client.run_decision(
                    Agent(CRED_SEED), sid("s"), ["a"], [("a", "y"), bad]
                )
            )
    else:
        client = object.__new__(SeamClient)
        client._coord = _Recorder(seen)

        def _pres(agent, timeout=None):
            reached.append("presentation")
            return pb.PinnedPresentation()

        client._presentation = _pres

        def call():
            return client.run_decision(
                Agent(CRED_SEED), sid("s"), ["a"], [("a", "y"), bad]
            )

    with pytest.raises(TypeError, match=r"votes\[1\]"):
        call()
    assert seen == {} and reached == []


def test_run_decision_accepts_any_non_string_sequence_as_a_vote() -> None:
    """A pair-like sequence that is neither tuple nor list (it worked before triples existed)."""
    from collections import UserList

    seen: dict = {}
    client = object.__new__(SeamClient)
    client._coord = _Recorder(seen)
    client._presentation = lambda agent, timeout=None: pb.PinnedPresentation()
    client.run_decision(
        Agent(CRED_SEED),
        sid("s"),
        ["a"],
        [UserList(["a", "y"]), UserList(["b", "n", "r"])],
    )
    assert [(v.agent, v.value, v.reason) for v in seen["RunDecision"][0].votes] == [
        ("a", "y", ""),
        ("b", "n", "r"),
    ]


# ── A client bound to an Agent (seam-sdk#202) ───────────────────────────────────────────────────
# Bound: every target verb attaches the bound agent's credential with no ``credential=`` at all,
# and an explicit ``credential=`` still wins. The unbound default is pinned by the two tests above.


def _bound_sync(seen: dict, bound: Agent, explicit: Agent) -> SeamClient:
    client = SeamClient.connect("127.0.0.1:1", agent=bound)
    client._coord = _Recorder(seen)
    client._authz = _Recorder(seen)
    client._context = _Recorder(seen)
    client._presentation = lambda agent, timeout=None: pb.PinnedPresentation()  # type: ignore
    _seed_ticket(client._tickets, bound.aid)
    _seed_ticket(client._tickets, explicit.aid)
    return client


def test_sync_bound_agent_is_the_default_credential_on_every_verb() -> None:
    bound, explicit = Agent(CRED_SEED), Agent(OTHER_CRED_SEED)
    for verb, spec in CALLS.items():
        seen: dict = {}
        client = _bound_sync(seen, bound, explicit)

        spec["invoke"](client, None)
        _assert_credential_sent_and_verifies(seen, verb, spec, bound)

        spec["invoke"](client, explicit)
        _assert_credential_sent_and_verifies(seen, verb, spec, explicit)
        client.close()


def test_async_bound_agent_is_the_default_credential_on_every_verb() -> None:
    bound, explicit = Agent(CRED_SEED), Agent(OTHER_CRED_SEED)

    async def scenario() -> None:
        for verb, spec in CALLS.items():
            seen: dict = {}
            client = AioSeamClient.connect("127.0.0.1:1", agent=bound)
            client._coord = _AioRecorder(seen)
            client._authz = _AioRecorder(seen)
            client._context = _AioRecorder(seen)

            async def _fake_presentation(agent, timeout=None):
                return pb.PinnedPresentation()

            client._presentation = _fake_presentation  # type: ignore[method-assign]
            _seed_ticket(client._tickets, bound.aid)
            _seed_ticket(client._tickets, explicit.aid)

            await spec["invoke"](client, None)
            _assert_credential_sent_and_verifies(seen, verb, spec, bound)

            await spec["invoke"](client, explicit)
            _assert_credential_sent_and_verifies(seen, verb, spec, explicit)
            await client.close()

    asyncio.run(scenario())


def test_an_explicit_credential_overrides_the_bound_one_not_merely_adds_to_it() -> None:
    bound, explicit = Agent(CRED_SEED), Agent(OTHER_CRED_SEED)
    seen: dict = {}
    client = _bound_sync(seen, bound, explicit)
    client.get_decision("d1", credential=explicit)
    sig = dict(seen["GetDecision"][1]["metadata"])["x-seam-call-sig-bin"]
    payload = request_sig_payload(TICKET, CALLS["GetDecision"]["rpc"], "d1", "")
    with pytest.raises(InvalidSignature):
        Ed25519PrivateKey.from_private_bytes(bound.seed).public_key().verify(
            sig, payload
        )
    client.close()


def test_the_constructor_binds_too() -> None:
    import grpc

    bound = Agent(CRED_SEED)
    client = SeamClient(grpc.insecure_channel("127.0.0.1:1"), agent=bound)
    seen: dict = {}
    client._coord = _Recorder(seen)
    _seed_ticket(client._tickets, bound.aid)
    client.get_commitment_proof("d1")
    _assert_credential_sent_and_verifies(
        seen, "GetCommitmentProof", CALLS["GetCommitmentProof"], bound
    )
    client.close()


@pytest.mark.parametrize("aio", [False, True], ids=["sync", "aio"])
def test_verify_decision_passes_its_credential_to_the_proof_fetch(aio: bool) -> None:
    """A credential-only partner calling verify_decision directly needs the proof read signed."""
    credential = Agent(CRED_SEED)
    seen: dict = {}
    if aio:

        async def run() -> None:
            client = AioSeamClient.connect("127.0.0.1:1")
            client._coord = _AioRecorder(seen)
            _seed_ticket(client._tickets, credential.aid)
            with pytest.raises(Exception):
                await client.verify_decision("d1", "aid:x", credential=credential)
            await client.close()

        asyncio.run(run())
    else:
        client = SeamClient.connect("127.0.0.1:1")
        client._coord = _Recorder(seen)
        _seed_ticket(client._tickets, credential.aid)
        with pytest.raises(Exception):
            client.verify_decision("d1", "aid:x", credential=credential)
        client.close()
    _assert_credential_sent_and_verifies(
        seen, "GetCommitmentProof", CALLS["GetCommitmentProof"], credential
    )


@pytest.mark.parametrize("aio", [False, True], ids=["sync", "aio"])
@pytest.mark.parametrize("verb", ["RegisterContext", "ResolveContext"])
def test_context_verbs_sign_the_bodied_framing(verb: str, aio: bool) -> None:
    """B1 Phase 2 (runtime 0.72.0): both context calls carry ``x-seam-ticket-bin`` +
    ``x-seam-call-sig-bin``, and the signature verifies over the BODIED gRPC framing for
    ``/seam.api.v1.SeamContext/<verb>`` — empty resource id, ``sha256:`` digest of the whole serialized
    request (the runtime's ``Binding::WriteWholeMessage``). It must NOT verify over the bodyless
    framing (empty digest): a client that signed the verb alone would be refused by the runtime."""
    spec = CALLS[verb]
    credential = Agent(CRED_SEED)
    seen: dict = {}
    if aio:

        async def run() -> None:
            client = AioSeamClient.connect("127.0.0.1:1")
            client._context = _AioRecorder(seen)
            _seed_ticket(client._tickets, credential.aid)
            await spec["invoke"](client, credential)
            await client.close()

        asyncio.run(run())
    else:
        client = SeamClient.connect("127.0.0.1:1")
        client._context = _Recorder(seen)
        _seed_ticket(client._tickets, credential.aid)
        spec["invoke"](client, credential)
        client.close()

    req, kw = seen[verb]
    md = dict(kw["metadata"])
    assert set(md) == {"x-seam-ticket-bin", "x-seam-call-sig-bin"}
    assert md["x-seam-ticket-bin"] == TICKET
    pub = Ed25519PrivateKey.from_private_bytes(credential.seed).public_key()
    digest = tool_input_digest(req.SerializeToString())
    assert digest.startswith("sha256:")
    pub.verify(
        md["x-seam-call-sig-bin"],
        request_sig_payload(TICKET, f"/seam.api.v1.SeamContext/{verb}", "", digest),
    )
    with pytest.raises(InvalidSignature):
        pub.verify(
            md["x-seam-call-sig-bin"],
            request_sig_payload(TICKET, f"/seam.api.v1.SeamContext/{verb}", "", ""),
        )


def test_register_context_is_replay_guarded_and_resolve_context_is_not() -> None:
    """The runtime burns a ``RegisterContext`` proof at admission (its metadata upsert is a write) and
    exempts ``ResolveContext`` (a read in effect). The set is built from a ``SeamCoordination`` prefix,
    so the context verb must be unioned in as a full path."""
    from seam_sdk import aio
    from seam_sdk.client import _REPLAY_GUARDED

    assert "/seam.api.v1.SeamContext/RegisterContext" in _REPLAY_GUARDED
    assert "/seam.api.v1.SeamContext/ResolveContext" not in _REPLAY_GUARDED
    assert "/seam.api.v1.SeamCoordination/RegisterContext" not in _REPLAY_GUARDED
    assert "/seam.api.v1.SeamCoordination/SubmitVote" in _REPLAY_GUARDED
    assert "/seam.api.v1.SeamCoordination/ReportOutcome" not in _REPLAY_GUARDED
    # L0.5c: the runtime guards PrepareDecision (grpc_credential.rs), so a burned proof's ticket is dropped.
    assert "/seam.api.v1.SeamCoordination/PrepareDecision" in _REPLAY_GUARDED
    assert aio._REPLAY_GUARDED is _REPLAY_GUARDED


@pytest.mark.parametrize("aio", [False, True], ids=["sync", "aio"])
@pytest.mark.parametrize("verb", ["open_session", "run_decision"])
@pytest.mark.parametrize(
    "bad",
    ["8f14e45f-ceea-467a-9575-6c2b2a1f8d3e", "abc-DEF_0123456789xyzQ", "s"],
    ids=["uuid4", "token", "short"],
)
def test_a_non_v7_session_id_is_refused_before_the_challenge(bad, verb, aio) -> None:
    """Stage B D2: the id is checked before the presentation is built, so a refused id spends no
    admission challenge and sends no RPC."""
    from seam_sdk import InvalidSessionIdError

    seen: dict = {}
    reached = []
    args = (
        (Agent(CRED_SEED), bad, ["a"])
        if verb == "open_session"
        else (Agent(CRED_SEED), bad, ["a"], [("a", "y")])
    )
    if aio:
        client = object.__new__(AioSeamClient)
        client._coord = _AioRecorder(seen)

        async def _apres(agent, timeout=None):
            reached.append("presentation")
            return pb.PinnedPresentation()

        client._presentation = _apres

        def call():
            return asyncio.run(getattr(client, verb)(*args))
    else:
        client = object.__new__(SeamClient)
        client._coord = _Recorder(seen)

        def _pres(agent, timeout=None):
            reached.append("presentation")
            return pb.PinnedPresentation()

        client._presentation = _pres

        def call():
            return getattr(client, verb)(*args)

    with pytest.raises(InvalidSessionIdError):
        call()
    assert seen == {} and reached == []
