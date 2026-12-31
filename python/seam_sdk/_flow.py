"""Flows A7 (S4): ``flow_ref``, read presence-aware, from an event or a record; and :class:`ExpectedFlow`,
the flow a caller asserts on a one-shot decision.

A Flows event carries the ``FlowRef {flow_id, rev, env}`` its session was opened under. The stamp is
**attributed, not sealed**: it sits outside record digest v4 and outside every commitment digest, so it
says which flow the runtime attributed the event to and proves nothing. Evidence is the sealed record
(the v6 env in field 12, the chain genesis), never this field. A consumer must not treat it as evidence.

**Absence is normal** (ruling 6): an event with no ``flow_ref`` is a non-Flows session, an ungoverned
seal, or a namespace that maps to no (flow, env). It is never an error and never a refusal.

It reads ``seam.event.v1`` ``SeamEvent.flow_ref`` (tag 28) and, since runtime 0.112.0, the same
``FlowRef`` on ``seam.api.v1`` ``DecisionRecordView`` (14), ``SessionStep`` (9) and ``WhoAmIResponse`` (5).
The runtime has no writer for any of them yet, so every one reads ``None`` until it does.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Optional, Union

from seam_sdk._gen.seam.api.v1 import seam_pb2 as _pb
from seam_sdk._gen.seam.event.v1 import seam_event_pb2 as _ev

from .crypto import FLOW_ENVS
from .ids import validate_flow_id

if TYPE_CHECKING:
    from .client import Agent

#: Every message that carries ``flow_ref``. A message outside this set raises ``TypeError``: a caller
#: passing the wrong object must not read "no flow".
FlowRefCarrier = Union[
    _ev.SeamEvent, _pb.DecisionRecordView, _pb.SessionStep, _pb.WhoAmIResponse
]
_CARRIERS = (_ev.SeamEvent, _pb.DecisionRecordView, _pb.SessionStep, _pb.WhoAmIResponse)


def flow_ref_of(event: FlowRefCarrier) -> Optional[_ev.FlowRef]:
    """The ``FlowRef`` an event, decision record, session step or WhoAmI answer carries, or ``None``.

    Attributed, UNSEALED: outside every digest, so it names the flow the runtime attributed the event to
    and is not evidence of it. Absence is normal (a non-Flows session, or an unmapped namespace) and is
    never an error. Read with ``HasField``, so an absent message is ``None``, never a default-valued
    ``FlowRef`` that would read as ``flow_id=""``.
    """
    if not isinstance(event, _CARRIERS):
        raise TypeError(
            f"flow_ref_of takes {', '.join(c.__name__ for c in _CARRIERS)}, not {type(event).__name__}"
        )
    return event.flow_ref if event.HasField("flow_ref") else None


@dataclass(frozen=True)
class ExpectedFlow:
    """The flow a one-shot decision must run in (``run_decision(expected_flow=...)``): its id and its
    environment, exactly ``"sandbox"`` or ``"live"``. It never selects a flow; the runtime refuses the decision when
    the caller's namespace is of another one. Any other ``env`` raises ``ValueError`` here, and an id a
    caller may not name :class:`~seam_sdk.InvalidFlowIdError`, so neither is ever sent."""

    flow_id: str
    env: str

    def __post_init__(self) -> None:
        validate_flow_id(self.flow_id)
        if self.env not in FLOW_ENVS:
            raise ValueError("env must be exactly 'sandbox' or 'live'")

    def to_pb(self) -> _pb.FlowAssertion:
        return _pb.FlowAssertion(flow_id=self.flow_id, env=self.env)


def _decision_signer(
    agent: "Agent",
    expected_flow: Optional[ExpectedFlow],
    credential: Optional["Agent"],
) -> Optional["Agent"]:
    """Who signs a one-shot decision: ``credential``, else ``agent`` when a flow is asserted (the runtime
    takes the assertion only from the agent that decides), else nobody. Runs before any RPC."""
    if expected_flow is not None and not isinstance(expected_flow, ExpectedFlow):
        raise TypeError("expected_flow must be a seam_sdk.ExpectedFlow")
    if credential is not None:
        return credential
    return agent if expected_flow is not None else None
