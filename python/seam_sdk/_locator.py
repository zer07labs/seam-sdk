"""Stage B (SB-F1) log positions: the ``ChainLocator`` and a step's server-assigned position.

A sealed Record entry has one Stage B position: a chain ``(tenant, flow_id, env, version, stripe)`` and
the entry's 0-based ``flow_seq`` in it. The runtime reports it on ``seam.api.v1.SessionStep.locator``
(10; the seal ack only) and on ``seam.event.v1.SeamEvent.chain_locator`` (34). Like ``flow_ref`` it is
**unsealed**: it says where the runtime put the entry, and is not evidence of it.

The chain part obeys ``seam_types::ChainKey::new`` — the proto calls that the complete rule set, and
from SB-F3 (its first writer) a reader refuses a malformed locator. :func:`locator_of` mirrors it check
for check and raises :class:`MalformedLocatorError` naming the ``ChainKeyError`` variant (or ``Env``,
checked first, for an env string the runtime does not parse), rather than returning a value no runtime would emit.

A step also reports ``step_no`` (11; the 1-based transcript position this call appended) and
``last_step_held`` (12; the highest step held durably). 0 means "not reported" on both, and every step
reads 0 until SB-F6, so :func:`step_position` maps 0 to ``None`` — a 0 is never a step number.

No writer exists for any of these at runtime 0.162.0, so every one reads ``None`` until SB-F3 / SB-F6.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import NamedTuple, Optional, Union

from seam_sdk._gen.seam.api.v1 import seam_pb2 as _pb
from seam_sdk._gen.seam.event.v1 import seam_event_pb2 as _ev

from .ids import CONTROL_FLOW_ID, DEFAULT_FLOW_ID, _ID_GRAMMAR

__all__ = [
    "ChainLocator",
    "MalformedLocatorError",
    "StepPosition",
    "chain_key_refusal",
    "locator_of",
    "step_position",
]

#: The messages that carry a ``ChainLocator``. Anything else raises ``TypeError``: the wrong object must
#: not read as "no locator".
LocatorCarrier = Union[_pb.SessionStep, _ev.SeamEvent]

_ENVS = ("sandbox", "live", "")


class MalformedLocatorError(ValueError):
    """A locator whose chain part ``ChainKey::new`` refuses. ``error`` is the variant name."""

    def __init__(self, error: str) -> None:
        # The value is not echoed (the runtime's ChainKeyError carries no part of it either).
        super().__init__(f"malformed chain locator: {error}")
        #: ``Tenant``, ``FlowId``, ``ReservedFlowId``, ``Env``, ``ControlEnv``, ``SandboxVersionZero``,
        #: ``LiveVersionNonZero``, ``ControlVersion``, ``DefaultEnv`` or ``ReservedStripe``.
        self.error = error


@dataclass(frozen=True)
class ChainLocator:
    """A validated Stage B log position. ``env`` is ``"sandbox"``, ``"live"`` or ``""`` (the
    ``_control`` chain). ``flow_seq`` orders two locators only when their chains are equal."""

    tenant: str
    flow_id: str
    env: str
    version: int
    stripe: int
    flow_seq: int

    @property
    def chain(self) -> tuple[str, str, str, int, int]:
        """The chain key ``(tenant, flow_id, env, version, stripe)``."""
        return (self.tenant, self.flow_id, self.env, self.version, self.stripe)


class StepPosition(NamedTuple):
    """A step's server-assigned position. Each part is ``None`` when the runtime did not report it."""

    step_no: Optional[int]
    last_step_held: Optional[int]


def chain_key_refusal(
    tenant: str, flow_id: str, env: str, version: int, stripe: int
) -> Optional[str]:
    """The ``ChainKeyError`` variant ``ChainKey::new`` would refuse this chain with, or ``None``.

    The checks run in the runtime's order (the env string is parsed first, then ``ChainKey::new``), so
    the first refusal named is the runtime's.
    """
    # A runtime reader parses the env string before it calls ChainKey::new, so Env is refused first.
    if env not in _ENVS:
        return "Env"
    if not isinstance(tenant, str) or not _ID_GRAMMAR.fullmatch(tenant):
        return "Tenant"
    if not isinstance(flow_id, str) or not _ID_GRAMMAR.fullmatch(flow_id):
        return "FlowId"
    control = flow_id == CONTROL_FLOW_ID
    default = flow_id == DEFAULT_FLOW_ID
    if flow_id.startswith("_") and not control and not default:
        return "ReservedFlowId"
    if control != (env == ""):
        return "ControlEnv"
    if env == "sandbox" and version == 0:
        return "SandboxVersionZero"
    if env == "live" and version != 0:
        return "LiveVersionNonZero"
    if env == "" and version != 0:
        return "ControlVersion"
    if default and env != "live":
        return "DefaultEnv"
    if (control or default) and stripe != 0:
        return "ReservedStripe"
    return None


def locator_of(message: LocatorCarrier) -> Optional[ChainLocator]:
    """The validated :class:`ChainLocator` a session step (``locator``) or event (``chain_locator``)
    carries, or ``None`` when absent.

    Absence is normal: only the seal ack carries one, and nothing writes one until SB-F3. A present but
    malformed locator raises :class:`MalformedLocatorError`. Read with ``HasField``, so an absent
    message is ``None``, never a default-valued locator.
    """
    if isinstance(message, _pb.SessionStep):
        field = "locator"
    elif isinstance(message, _ev.SeamEvent):
        field = "chain_locator"
    else:
        raise TypeError(
            f"locator_of takes SessionStep or SeamEvent, not {type(message).__name__}"
        )
    if not message.HasField(field):
        return None
    loc = getattr(message, field)
    error = chain_key_refusal(loc.tenant, loc.flow_id, loc.env, loc.version, loc.stripe)
    if error is not None:
        raise MalformedLocatorError(error)
    return ChainLocator(
        loc.tenant, loc.flow_id, loc.env, loc.version, loc.stripe, loc.flow_seq
    )


def step_position(step: _pb.SessionStep) -> StepPosition:
    """``(step_no, last_step_held)`` of a session step, each ``None`` when 0 ("not reported")."""
    if not isinstance(step, _pb.SessionStep):
        raise TypeError(f"step_position takes SessionStep, not {type(step).__name__}")
    return StepPosition(step.step_no or None, step.last_step_held or None)
