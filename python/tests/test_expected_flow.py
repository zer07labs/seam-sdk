"""``expected_flow`` and ``credential`` on the one-shot decision, in both clients: what is signed and sent. That a
runtime accepts the signature and refuses another flow is in ``test_integration.py``."""

from __future__ import annotations

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from seam_sdk import Agent, ExpectedFlow, ResendWhenFull, new_session_id
from seam_sdk._gen.seam.api.v1 import seam_pb2 as pb
from seam_sdk.crypto import request_sig_payload, tool_input_digest
from test_credential_refresh import _Harness
from test_credential_wiring import SEED
from test_resend_when_full import Clock, _FullWire, overloaded

RPC = "/seam.api.v1.SeamCoordination/RunDecision"
FLOW = ExpectedFlow("fraud", "live")


@pytest.fixture(params=["sync", "aio"])
def h(request):
    harness = _Harness(request.param == "aio")
    yield harness
    harness.close()


def _check_signed(agent: Agent, req, metadata) -> None:
    md = dict(metadata)
    payload = request_sig_payload(
        md["x-seam-ticket-bin"], RPC, "", tool_input_digest(req.SerializeToString())
    )
    key = Ed25519PrivateKey.from_private_bytes(agent.seed).public_key()
    key.verify(md["x-seam-call-sig-bin"], payload)


def test_each_attempt_is_signed_over_its_own_bytes_under_one_ticket(h):
    clock = Clock()
    wire = _FullWire(clock)
    wire.refuse["RunDecision"] = [overloaded()]
    client, agent = h.client(wire), Agent(SEED)
    signed = []
    handle = wire.handle

    def record(name, req, kw):
        if name == "RunDecision":
            signed.append((req, kw["metadata"]))
        return handle(name, req, kw)

    wire.handle = record
    policy = ResendWhenFull(
        clock=clock, sleep=clock.asleep if h.aio else clock.sleep, rng=lambda: 1.0
    )
    h.run(
        client.run_decision_resending(
            agent,
            new_session_id(),
            ["a"],
            [("a", "APPROVE")],
            deadline_s=30,
            resend=policy,
            expected_flow=FLOW,
        )
    )
    assert len(signed) == 2 and wire.admits == 1
    assert signed[0][0].SerializeToString() != signed[1][0].SerializeToString()
    for req, metadata in signed:
        assert req.expected_flow == pb.FlowAssertion(flow_id="fraud", env="live")
        _check_signed(agent, req, metadata)


def test_a_call_with_neither_is_not_signed_even_on_a_bound_client(h):
    agent = Agent(SEED)
    wire = _FullWire(Clock())
    client = h.client(wire, agent=agent)
    h.run(client.run_decision(agent, new_session_id(), ["a"], [("a", "APPROVE")]))
    ((_, req, metadata),) = wire.of("RunDecision")
    assert metadata is None and wire.admits == 0
    assert not req.HasField("expected_flow")


@pytest.mark.parametrize("env", ["", "prod", "Live", None])
def test_another_env_is_refused_before_anything_is_sent(env):
    with pytest.raises(ValueError):
        ExpectedFlow("fraud", env)
