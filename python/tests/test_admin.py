"""Management-plane tests — server-free wrapper shapes, plus live erasure preview→confirm→erase + bearer auth.

The admin surface (`SeamAdmin`) is served on a SEPARATE management listener (`SEAM_GRPC_MGMT_LISTEN`) from
the data plane. The unit section runs an in-process recording servicer (no binary needed); the live tests
spawn a `seam-grpc` binary with BOTH planes up and exercise the erasure flow against the enrolled demo
tenant. The live tests are env-gated exactly like `test_integration.py`:
  * ``SEAM_GRPC_BIN`` — path to a ``seam-grpc`` binary the test spawns (both planes on distinct ports), or
  * skipped otherwise (a running server can't be assumed to have the mgmt plane bound).
"""

import re
from concurrent import futures

import grpc
import pytest

from governing_root import STREAM_ID
from live_server import spawn_server

from demo_voters import DemoVotingClient
from seam_sdk import (
    Agent,
    SeamAdminClient,
    SeamRpcError,
    UnauthenticatedError,
)
from seam_sdk._gen.seam.api.v1 import seam_pb2 as pb
from seam_sdk._gen.seam.api.v1 import seam_pb2_grpc as rpc
from seam_sdk._gen.seam.event.v1 import seam_event_pb2 as ev
from _sids import sid

TENANT = "design-partner"  # the demo tenant SEAM_DEV_INSECURE enrolls the [42;32] agent under

# ── Unit: the party/grant wrapper shapes, server-free ────────────────────────────────────────────


class RecordingAdmin(rpc.SeamAdminServicer):
    """Records each governance request; answers the minimal well-formed response."""

    def __init__(self):
        self.removed: pb.RemovePartyRequest | None = None
        self.placed: pb.PlaceGrantRequest | None = None
        self.revoked: pb.RevokeGrantRequest | None = None
        self.revoked_tenant: pb.RevokeTenantRequest | None = None
        self.grants: list[pb.GrantView] = []
        self.erase_requests: list[pb.ErasureRequest] = []
        # (verb, decision_id, invocation metadata as a list of (key, value)) per legal-hold call.
        self.legal_hold_calls: list[tuple[str, str, list[tuple[str, str]]]] = []
        self.cancels: list[pb.AdminCancelRequest] = []

    def CancelSession(self, request, context):  # noqa: N802
        self.cancels.append(request)
        return pb.AdminCancelResponse(
            decision_id="d-1", state="Cancelled", already_terminal=False
        )

    def RemoveParty(self, request, context):  # noqa: N802
        self.removed = request
        return pb.Empty()

    def RevokeTenant(self, request, context):  # noqa: N802
        self.revoked_tenant = request
        return pb.Empty()

    def PlaceGrant(self, request, context):  # noqa: N802
        self.placed = request
        return pb.Empty()

    def RevokeGrant(self, request, context):  # noqa: N802
        self.revoked = request
        return pb.Empty()

    def ListGrants(self, request, context):  # noqa: N802
        return pb.ListGrantsResponse(grants=self.grants)

    def PreviewErasure(self, request, context):  # noqa: N802
        return pb.ErasurePreview()

    def EraseSubject(self, request, context):  # noqa: N802
        self.erase_requests.append(request)
        return ev.ErasureCertificate(subject=request.subject)

    def PlaceLegalHold(self, request, context):  # noqa: N802
        self.legal_hold_calls.append(
            ("place", request.decision_id, list(context.invocation_metadata()))
        )
        return pb.Empty()

    def ReleaseLegalHold(self, request, context):  # noqa: N802
        self.legal_hold_calls.append(
            ("release", request.decision_id, list(context.invocation_metadata()))
        )
        return pb.Empty()


@pytest.fixture
def recording_admin():
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=4))
    servicer = RecordingAdmin()
    rpc.add_SeamAdminServicer_to_server(servicer, server)
    port = server.add_insecure_port("127.0.0.1:0")
    server.start()
    yield servicer, f"127.0.0.1:{port}"
    server.stop(None)


def test_admin_cancel_session_sends_one_request_and_returns_the_response(
    recording_admin,
):
    """The tenant stop (runtime 0.102.0): SeamAdmin.CancelSession, one call, never retried."""
    servicer, addr = recording_admin
    with SeamAdminClient.connect(addr) as admin:
        r = admin.cancel_session(
            "s-1", "operator stop", tenant="acme", namespace="payments"
        )
    assert [
        (c.session_id, c.reason, c.tenant, c.namespace) for c in servicer.cancels
    ] == [("s-1", "operator stop", "acme", "payments")]
    assert (r.decision_id, r.state, r.already_terminal) == ("d-1", "Cancelled", False)


def test_admin_cancel_session_leaves_the_scope_empty_when_not_given(recording_admin):
    servicer, addr = recording_admin
    with SeamAdminClient.connect(addr) as admin:
        admin.cancel_session("s-1", "operator stop")
    (req,) = servicer.cancels
    assert (req.tenant, req.namespace) == ("", "")


def test_remove_party_sends_the_party_id_and_returns_none(recording_admin):
    servicer, addr = recording_admin
    with SeamAdminClient.connect(addr) as admin:
        assert admin.remove_party("bank-A") is None
    assert servicer.removed.party_id == "bank-A"


def test_revoke_tenant_sends_the_subject_aid_and_returns_none(recording_admin):
    servicer, addr = recording_admin
    with SeamAdminClient.connect(addr) as admin:
        assert admin.revoke_tenant("aid:x") is None
    assert servicer.revoked_tenant.subject_aid == "aid:x"


def test_place_grant_sends_every_field_and_returns_none(recording_admin):
    servicer, addr = recording_admin
    with SeamAdminClient.connect(addr) as admin:
        assert (
            admin.place_grant("acme", "ns-a", "ns-b", "op@acme", 4102444800000) is None
        )
    assert servicer.placed.tenant == "acme"
    assert servicer.placed.from_ns == "ns-a"
    assert servicer.placed.to_ns == "ns-b"
    assert servicer.placed.grantor == "op@acme"
    assert servicer.placed.expires_at == 4102444800000


def test_revoke_grant_sends_every_field_and_returns_none(recording_admin):
    servicer, addr = recording_admin
    with SeamAdminClient.connect(addr) as admin:
        assert admin.revoke_grant("acme", "ns-a", "ns-b", "op@acme") is None
    assert servicer.revoked.tenant == "acme"
    assert servicer.revoked.from_ns == "ns-a"
    assert servicer.revoked.to_ns == "ns-b"
    assert servicer.revoked.revoker == "op@acme"


def test_list_grants_returns_the_stored_views_as_a_list(recording_admin):
    servicer, addr = recording_admin
    servicer.grants = [
        pb.GrantView(
            tenant="acme",
            from_ns="ns-a",
            to_ns="ns-b",
            grantor="op@acme",
            expires_at=4102444800000,
        )
    ]
    with SeamAdminClient.connect(addr) as admin:
        grants = admin.list_grants()
    assert isinstance(grants, list)
    assert len(grants) == 1
    assert grants[0].tenant == "acme" and grants[0].to_ns == "ns-b"


def test_list_grants_empty_is_an_empty_list(recording_admin):
    _, addr = recording_admin
    with SeamAdminClient.connect(addr) as admin:
        assert admin.list_grants() == []


def _tenant_headers(md):
    return [v for k, v in md if k == "x-seam-tenant"]


def test_legal_hold_tenant_omitted_sends_no_x_seam_tenant(recording_admin):
    """runtime #1037: an omitted tenant is the pre-#1037 request — no ``x-seam-tenant`` metadata."""
    servicer, addr = recording_admin
    with SeamAdminClient.connect(addr) as admin:
        assert admin.place_legal_hold("dec:1") is None
        assert admin.release_legal_hold("dec:1") is None
    assert [(verb, d) for verb, d, _ in servicer.legal_hold_calls] == [
        ("place", "dec:1"),
        ("release", "dec:1"),
    ]
    for _, _, md in servicer.legal_hold_calls:
        assert _tenant_headers(md) == []


def test_legal_hold_tenant_given_sends_x_seam_tenant(recording_admin):
    servicer, addr = recording_admin
    with SeamAdminClient.connect(addr) as admin:
        admin.place_legal_hold("dec:pre", tenant="acme")
        admin.release_legal_hold("dec:pre", tenant="acme")
    assert [(verb, d) for verb, d, _ in servicer.legal_hold_calls] == [
        ("place", "dec:pre"),
        ("release", "dec:pre"),
    ]
    for _, _, md in servicer.legal_hold_calls:
        assert _tenant_headers(md) == ["acme"]


def test_legal_hold_tenant_rides_alongside_the_bearer_token(recording_admin):
    """The bearer interceptor appends to the call's metadata; it must not drop the tenant, nor the
    tenant the token."""
    servicer, addr = recording_admin
    with SeamAdminClient.connect(addr, token="tok") as admin:
        admin.place_legal_hold("dec:pre", tenant="acme")
    ((_, _, md),) = servicer.legal_hold_calls
    assert _tenant_headers(md) == ["acme"]
    assert ("authorization", "Bearer tok") in md


def test_legal_hold_empty_tenant_is_sent_not_dropped(recording_admin):
    """Presence, not truthiness: ``tenant=""`` is sent so the runtime refuses it as present-but-empty,
    rather than silently degrading to an un-named hold."""
    servicer, addr = recording_admin
    with SeamAdminClient.connect(addr) as admin:
        admin.place_legal_hold("dec:pre", tenant="")
    ((_, _, md),) = servicer.legal_hold_calls
    assert _tenant_headers(md) == [""]


@pytest.mark.parametrize(
    "call",
    [
        lambda admin: admin.erase_subject("acme", "cust-1", 0, now_millis=1),
        lambda admin: admin.erase_subject_confirmed("acme", "cust-1", now_millis=1),
        lambda admin: admin.enforce_retention(1, 2, 3, now_millis=1),
    ],
    ids=["erase_subject", "erase_subject_confirmed", "enforce_retention"],
)
def test_now_millis_is_no_longer_accepted(recording_admin, call):
    """Runtime 0.67.0 removed ``now_millis`` from ``ErasureRequest`` / ``RetentionRequest``
    (seam-sdk#315). A caller still passing it fails locally and loudly, before any call is made,
    rather than having a time override silently ignored by the server."""
    servicer, addr = recording_admin
    with SeamAdminClient.connect(addr) as admin:
        with pytest.raises(TypeError, match="now_millis"):
            call(admin)
    assert servicer.erase_requests == []


def test_erase_subject_sends_no_run_time(recording_admin):
    servicer, addr = recording_admin
    with SeamAdminClient.connect(addr) as admin:
        admin.erase_subject("acme", "cust-1", 0)
    req = servicer.erase_requests[-1]
    assert "now_millis" not in req.DESCRIPTOR.fields_by_name
    assert (req.tenant, req.subject, req.confirm_count) == ("acme", "cust-1", 0)


# ── Live: erasure preview→confirm→erase + bearer auth (env-gated) ────────────────────────────────


def _spawn(log_dir):
    """Both planes up. The management plane is unlocked only for operator tokens signed by a key in
    the signed root's `operator_keys` (seam-runtime #1156: no root, or no `operator_keys`, LOCKS it —
    there is no dev-open plane any more, even under SEAM_DEV_INSECURE). `spawn_server` hands every
    spawn the default root (`governing_root.py`), which carries this repo's golden operator keys.
    """
    return spawn_server(mgmt=True, log_dir=log_dir)


def _admin(mgmt_addr: str, *scopes: str) -> SeamAdminClient:
    """An admin client holding a fresh operator token for ``scopes``. Fresh per call: a destructive
    verb burns the token's jti, so a second destructive request needs a new client."""
    from operator_token import mint_operator_token

    return SeamAdminClient.connect(mgmt_addr, token=mint_operator_token(list(scopes)))


def _erased_ids(cert) -> list[str]:
    """The decision ids a certificate records as erased, whatever its version. A v1 certificate lists them in
    `erased` (tag 2); v2 and v3 leave tag 2 empty and carry `erased_items` (tag 10) instead (runtime
    SB-P6.5: "a v3 certificate ... leaves 2, 3, 5 and 9 empty"). Reading both keeps this test honest against
    any runtime the integration job lifts."""
    return list(cert.erased) + [item.decision_id for item in cert.erased_items]


def _seal_one(data_addr: str) -> tuple[str, str]:
    """Seal a decision as the demo agent; return (agent_aid, decision_id)."""
    client = DemoVotingClient.connect(data_addr)
    agent = Agent(bytes([42] * 32))
    dec = client.run_decision(
        agent,
        sid("admin-seal"),
        ["fraud-v3", "risk-v2"],
        [("fraud-v3", "APPROVE"), ("risk-v2", "APPROVE")],
    )
    assert dec.outcome == "Resolved"
    return agent.aid, dec.decision_id


def test_erasure_preview_confirm_erase(tmp_path):
    with _spawn(tmp_path) as srv:
        data_port, mgmt_port = srv.data_port, srv.mgmt_port
        subject, decision_id = _seal_one(f"127.0.0.1:{data_port}")
        mgmt = f"127.0.0.1:{mgmt_port}"

        # Preview is non-destructive and lists the sealed record under would_erase.
        preview = _admin(mgmt, "erasure:preview").preview_erasure(TENANT, subject)
        assert decision_id in preview.would_erase
        assert decision_id not in preview.already_erased

        # An empty tenant scope is refused (audit P0.1: erasure never crosses tenants). The error is a
        # typed SeamRpcError — and, being non-breaking, still a grpc.RpcError.
        with pytest.raises(SeamRpcError) as ei:
            _admin(mgmt, "erasure:execute").erase_subject(
                "", subject, len(preview.would_erase)
            )
        assert isinstance(ei.value, grpc.RpcError)

        # The wrong confirm_count is refused (must equal the preview's would_erase count).
        with pytest.raises(SeamRpcError):
            _admin(mgmt, "erasure:execute").erase_subject(
                TENANT, subject, len(preview.would_erase) + 1
            )

        # The right count returns a populated, signed certificate.
        cert = _admin(mgmt, "erasure:execute").erase_subject(
            TENANT, subject, len(preview.would_erase)
        )
        # The certificate names the subject by its tenant-keyed commitment, never the raw subject
        # (runtime 0.122.0, SEC2-1): `hmac-sha256:<8-hex kid>:<64-hex mac>`, as
        # `emitted_commitment` renders it and AUTHORIZE_EVALUATED.subject_digests carries it.
        assert re.fullmatch(r"hmac-sha256:[0-9a-f]{8}:[0-9a-f]{64}", cert.subject), (
            cert.subject
        )
        assert subject not in cert.subject
        assert decision_id in _erased_ids(cert)
        assert cert.signature  # signed, chain-anchored
        assert cert.issuer_aid

        # A second preview now shows it already erased — no new destruction.
        after = _admin(mgmt, "erasure:preview").preview_erasure(TENANT, subject)
        assert decision_id in after.already_erased
        assert decision_id not in after.would_erase


def test_erase_subject_confirmed_convenience(tmp_path):
    with _spawn(tmp_path) as srv:
        data_port, mgmt_port = srv.data_port, srv.mgmt_port
        subject, decision_id = _seal_one(f"127.0.0.1:{data_port}")
        admin = _admin(f"127.0.0.1:{mgmt_port}", "erasure:preview", "erasure:execute")
        cert = admin.erase_subject_confirmed(TENANT, subject)
        assert decision_id in _erased_ids(cert)


def test_management_operator_token_auth(tmp_path):
    """The management plane authenticates compact-JWS operator tokens against the installed `operator_keys`
    root (rt-D / CP-18d; the shared `SEAM_MGMT_TOKEN` bearer was removed in seam-runtime #175). A missing,
    malformed, or tampered token is refused; a valid one passes. Designed to hold against BOTH pre- and
    post-#175 runtimes — the operator-token path is already live, and an operator-keys-only plane closes the
    old fallback."""
    # Sibling module (pytest prepends the test dir to sys.path) — NOT `tests.operator_token`, which only
    # resolves under `python -m pytest` (cwd on path), not the CI's bare `pytest`.
    from operator_token import mint_operator_token, tamper_signature

    with _spawn(tmp_path) as srv:
        mgmt_addr = srv.mgmt_addr
        # preview_erasure requires the `erasure:preview` scope (non-destructive → no jti needed).
        token = mint_operator_token(["erasure:preview"])
        subject = (
            "aid:pubkey:ed25519:zzz"  # any subject — this pins AUTH, not the erase flow
        )

        # No token → UNAUTHENTICATED, surfaced as the typed UnauthenticatedError (still exposing .code()).
        anon = SeamAdminClient.connect(mgmt_addr)
        with pytest.raises(UnauthenticatedError) as ei:
            anon.preview_erasure(TENANT, subject)
        assert ei.value.code() == grpc.StatusCode.UNAUTHENTICATED

        # A non-JWS bearer → UNAUTHENTICATED (the operator-keys-only plane refuses the old shared-bearer shape).
        wrong = SeamAdminClient.connect(mgmt_addr, token="nope")
        with pytest.raises(UnauthenticatedError):
            wrong.preview_erasure(TENANT, subject)

        # A JWS-shaped token with a corrupted signature → UNAUTHENTICATED (a hard verification failure, never
        # a downgrade to an accepted request).
        tampered = SeamAdminClient.connect(mgmt_addr, token=tamper_signature(token))
        with pytest.raises(UnauthenticatedError):
            tampered.preview_erasure(TENANT, subject)

        # A valid operator token → succeeds.
        ok = SeamAdminClient.connect(mgmt_addr, token=token)
        preview = ok.preview_erasure(TENANT, subject)
        assert isinstance(list(preview.would_erase), list)


def test_stream_events_drains_decision_sealed(tmp_path):
    """Sealing a decision emits a DECISION_SEALED event to the seam-event.v1 outbox; drain mode
    (follow=False) streams the current backlog and closes."""
    with _spawn(tmp_path) as srv:
        data_port, mgmt_port = srv.data_port, srv.mgmt_port
        _, decision_id = _seal_one(f"127.0.0.1:{data_port}")
        admin = _admin(f"127.0.0.1:{mgmt_port}", "audit:read")

        events = list(
            admin.stream_events(stream_id=STREAM_ID, from_seq=0, follow=False)
        )
        assert events, "expected at least the DECISION_SEALED event"
        sealed = [e for e in events if e.kind == "DECISION_SEALED"]
        assert sealed, f"kinds seen: {[e.kind for e in events]}"
        assert any(e.decision_id == decision_id for e in sealed)
        assert sealed[0].HasField("payload")
