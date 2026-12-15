"""The old-engine fields are gone from the public contract (task old-engine-gone/sdk-removal).

A Raft cell orders every record by its chain position, `(chain, flow_seq)`: `chain_locator`, tag 34.
The global outbox numbering it replaced, and everything that read it, are deleted from the contract
rather than left unread:

- `seam.event.v1.SeamEvent`: `seq` (3), `tenant_seq` (25) and `chain` (29, the `ChainRef` message);
- `seam.event.v1.EventRedriven`: `original_seq` (3);
- `seam.api.v1`: the `from_seq` stream cursor and the outbox drain's `ack`, the `from_seq` /
  `to_seq` redrive range, the per-seq redrive outcome numbers, `ReportEventsConsumed` with its
  request, and `GetEscalationDelivery` with its `EscalationDeliveryView` (its answer was computed
  from `ReportEventsConsumed` witnesses, so it would freeze and lie once that verb went).

Each removed tag is `reserved` (number and name), so no later field can reuse it with another meaning.
This reads the GENERATED stubs' descriptors (what every language is built from) and the committed
contract manifests, so a regenerate from an older proto, or a manifest that still names a removed
field, fails here.
"""

from __future__ import annotations

import pathlib

import pytest

REPO = pathlib.Path(__file__).parents[2]

ev_pb2 = pytest.importorskip("seam_sdk._gen.seam.event.v1.seam_event_pb2")
api_pb2 = pytest.importorskip("seam_sdk._gen.seam.api.v1.seam_pb2")

# message -> {removed tag: removed name}
REMOVED_EVENT = {
    "SeamEvent": {3: "seq", 25: "tenant_seq", 29: "chain"},
    "EventRedriven": {3: "original_seq"},
}
REMOVED_API = {
    "StreamEventsRequest": {1: "from_seq", 2: "ack"},
    "RedriveEventsRequest": {2: "from_seq", 3: "to_seq"},
    "RedriveOutcome": {1: "seq", 4: "redrive_seq"},
}
REMOVED_MESSAGES = [
    (ev_pb2, "ChainRef"),
    (api_pb2, "ReportConsumedRequest"),
    (api_pb2, "EscalationDeliveryView"),
]


def _reserved(desc_proto):
    numbers = set()
    for r in desc_proto.reserved_range:
        numbers.update(range(r.start, r.end))  # end is exclusive in the descriptor
    return numbers, set(desc_proto.reserved_name)


def _message_proto(module, name):
    from google.protobuf import descriptor_pb2

    fdp = descriptor_pb2.FileDescriptorProto()
    module.DESCRIPTOR.CopyToProto(fdp)
    for m in fdp.message_type:
        if m.name == name:
            return m
    raise AssertionError(f"{fdp.package}.{name} is missing from the generated stubs")


@pytest.mark.parametrize(
    ("module", "message", "removed"),
    [(ev_pb2, m, r) for m, r in REMOVED_EVENT.items()]
    + [(api_pb2, m, r) for m, r in REMOVED_API.items()],
    ids=[*REMOVED_EVENT, *REMOVED_API],
)
def test_removed_fields_are_reserved(module, message, removed):
    proto = _message_proto(module, message)
    live = {f.number: f.name for f in proto.field}
    numbers, names = _reserved(proto)
    for tag, name in removed.items():
        assert tag not in live, f"{message} still declares tag {tag} ({live[tag]})"
        assert name not in live.values(), (
            f"{message} still declares a field named {name}"
        )
        assert tag in numbers, f"{message} tag {tag} is not reserved"
        assert name in names, f"{message} name {name!r} is not reserved"


@pytest.mark.parametrize(
    ("module", "message"), REMOVED_MESSAGES, ids=[n for _, n in REMOVED_MESSAGES]
)
def test_removed_messages_are_gone(module, message):
    assert message not in module.DESCRIPTOR.message_types_by_name


def test_report_events_consumed_rpc_is_gone():
    methods = set(api_pb2.DESCRIPTOR.services_by_name["SeamEvents"].methods_by_name)
    assert "ReportEventsConsumed" not in methods
    assert {"StreamEvents", "RedriveEvents"} <= methods


def test_get_escalation_delivery_rpc_is_gone():
    methods = set(
        api_pb2.DESCRIPTOR.services_by_name["SeamAuthorization"].methods_by_name
    )
    assert "GetEscalationDelivery" not in methods
    assert "GetEscalation" in methods


@pytest.mark.parametrize(
    "manifest",
    [
        "contract/event-field-manifest.txt",
        "contract/field-manifest.txt",
        "contract/rpc-manifest.txt",
    ],
)
def test_manifests_name_no_removed_field(manifest):
    entries = {
        line.strip()
        for line in (REPO / manifest).read_text().splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    }
    gone = {
        f"{m}/{n}"
        for m, r in {**REMOVED_EVENT, **REMOVED_API}.items()
        for n in r.values()
    }
    gone |= {
        e
        for e in entries
        if e.startswith(
            ("ChainRef/", "ReportConsumedRequest/", "EscalationDeliveryView/")
        )
    }
    gone |= {
        "SeamEvents/ReportEventsConsumed",
        "SeamAuthorization/GetEscalationDelivery",
    }
    assert not entries & gone, f"{manifest} still names {sorted(entries & gone)}"
