"""``get_authorize_record`` (``SeamAuthorization/GetAuthorizeRecord``, runtime 0.153.0, seam-runtime R5b).

The credential wiring is pinned with every other subject-scoped verb in ``test_credential_wiring.py``;
this file pins the typed results: the view decodes whole, every ``NOT_FOUND`` is ONE
:class:`AuthorizeRecordNotFoundError` whatever its message, and every ``UNAVAILABLE`` is the
bounded-retryable :class:`AuthorizeRecordUnavailableError` — while a refresh ``Admit``'s own
``CHALLENGE_REFUSED`` keeps its class. No network: ``_authz`` is a fake raising real gRPC errors through
the SDK's mapping layer.

The runtime ships no record-view fixture (seam-runtime 4ee4d273a), so the decode test pins the wire
bytes of a view built from the generated message here, field by field.
"""

from __future__ import annotations

import asyncio

import grpc
import pytest

from seam_sdk import (
    WIRE_FEATURE_AUTHORIZE_RECORDS,
    AuthorizeRecordNotFoundError,
    AuthorizeRecordUnavailableError,
    NotFoundError,
    UnavailableError,
    SeamClient,
    is_authorize_record_unavailable,
    is_retryable,
    with_session_retry,
)
from seam_sdk._gen.seam.api.v1 import seam_pb2 as pb
from seam_sdk.aio import SeamClient as AioSeamClient
from seam_sdk.aio import _AioMappedStub
from seam_sdk.errors import _MappedStub, map_rpc_error

ID = "01JDZ8N0K3AUTHZREC0000000A"


def _view() -> pb.AuthorizeRecordView:
    return pb.AuthorizeRecordView(
        authorize_id=ID,
        tenant="acme",
        namespace="payments",
        verdict=pb.ALLOW,
        outcome="refund.approved",
        data=b'\x00\x01{"amount":42}\xff',
        flow_id="flow-7",
        occurred_at=1_764_400_000_000,
        proof=pb.PROOF_NONE,
    )


class _Raw(grpc.RpcError):
    """A raw server error, as the grpc channel raises it."""

    def __init__(self, code: grpc.StatusCode, details: str):
        self._c, self._d = code, details

    def code(self):
        return self._c

    def details(self):
        return self._d

    def trailing_metadata(self):
        return ()


class _Stub:
    def __init__(self, result):
        self.result = result
        self.calls = 0

    def GetAuthorizeRecord(self, req, **kw):  # noqa: N802 (gRPC method name)
        self.calls += 1
        assert req.authorize_id == ID
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


class _AioStub(_Stub):
    async def GetAuthorizeRecord(self, req, **kw):  # noqa: N802
        return super().GetAuthorizeRecord(req, **kw)


def _client(result) -> tuple[SeamClient, _Stub]:
    c = SeamClient.connect("127.0.0.1:1")  # lazy channel, never dialed
    stub = _Stub(result)
    c._authz = _MappedStub(stub)
    return c, stub


def test_the_view_decodes_whole_and_is_never_evidence() -> None:
    c, _ = _client(_view())
    got = c.get_authorize_record(ID)
    assert got == _view()
    assert got.proof == pb.PROOF_NONE
    assert got.HasField("flow_id")
    # Round-trip through the wire bytes: every field survives, `data` byte for byte.
    back = pb.AuthorizeRecordView.FromString(got.SerializeToString())
    assert back.data == b'\x00\x01{"amount":42}\xff'
    assert back.occurred_at == 1_764_400_000_000
    assert back.verdict == pb.ALLOW


def test_the_view_field_numbers_match_the_contract() -> None:
    # Pinned so a renumbered field on a regenerated contract is caught here, not on a partner's wire.
    fields = {f.name: f.number for f in pb.AuthorizeRecordView.DESCRIPTOR.fields}
    assert fields == {
        "authorize_id": 1,
        "tenant": 2,
        "namespace": 3,
        "verdict": 4,
        "outcome": 5,
        "data": 6,
        "flow_id": 7,
        "occurred_at": 8,
        "proof": 9,
    }
    assert pb.Proof.Value("PROOF_NONE") == 1


def test_an_absent_flow_id_decodes_as_absent() -> None:
    v = _view()
    v.ClearField("flow_id")
    c, _ = _client(v)
    assert not c.get_authorize_record(ID).HasField("flow_id")


@pytest.mark.parametrize(
    "message",
    ["no such authorize record", "", "something the runtime might say one day"],
)
def test_every_not_found_is_one_typed_miss_whatever_the_message(message: str) -> None:
    c, stub = _client(_Raw(grpc.StatusCode.NOT_FOUND, message))
    with pytest.raises(AuthorizeRecordNotFoundError) as ei:
        c.get_authorize_record(ID)
    assert isinstance(
        ei.value, NotFoundError
    )  # an existing `except NotFoundError` still catches it
    assert not is_retryable(ei.value)
    assert stub.calls == 1


def test_unavailable_is_the_bounded_retryable_class() -> None:
    c, stub = _client(_Raw(grpc.StatusCode.UNAVAILABLE, "key access denied"))
    with pytest.raises(AuthorizeRecordUnavailableError) as ei:
        c.get_authorize_record(ID)
    assert isinstance(ei.value, UnavailableError)
    assert is_authorize_record_unavailable(ei.value)
    assert is_retryable(ei.value)
    assert stub.calls == 1  # the SDK itself never retries


def test_retry_of_an_unavailable_read_stops_at_the_attempt_cap() -> None:
    # A key that stays revoked answers this refusal forever: the opt-in loop must give up.
    c, stub = _client(_Raw(grpc.StatusCode.UNAVAILABLE, "key access denied"))
    with pytest.raises(AuthorizeRecordUnavailableError):
        with_session_retry(
            lambda: c.get_authorize_record(ID), max_attempts=3, sleep=lambda _s: None
        )
    assert stub.calls == 3


def test_retry_of_an_unavailable_read_returns_once_it_clears() -> None:
    c, stub = _client(_Raw(grpc.StatusCode.UNAVAILABLE, "key access denied"))
    real = stub.GetAuthorizeRecord

    def flaky(req, **kw):
        if stub.calls >= 1:
            stub.result = _view()
        return real(req, **kw)

    stub.GetAuthorizeRecord = flaky  # type: ignore[method-assign]
    got = with_session_retry(lambda: c.get_authorize_record(ID), sleep=lambda _s: None)
    assert got == _view() and stub.calls == 2


def test_a_plain_unavailable_elsewhere_is_still_not_retryable() -> None:
    # The new class is scoped to this read: a generic UNAVAILABLE keeps its old classification.
    e = map_rpc_error(_Raw(grpc.StatusCode.UNAVAILABLE, "down"))
    assert type(e) is UnavailableError and not is_retryable(e)


def test_other_statuses_keep_their_class() -> None:
    c, _ = _client(_Raw(grpc.StatusCode.PERMISSION_DENIED, "confined"))
    with pytest.raises(Exception) as ei:
        c.get_authorize_record(ID)
    assert type(ei.value).__name__ == "PermissionDeniedError"


def test_the_typed_error_chains_the_mapped_one() -> None:
    c, _ = _client(_Raw(grpc.StatusCode.NOT_FOUND, "no such authorize record"))
    with pytest.raises(AuthorizeRecordNotFoundError) as ei:
        c.get_authorize_record(ID)
    assert isinstance(ei.value.__cause__, NotFoundError)
    assert ei.value.code() == grpc.StatusCode.NOT_FOUND


def test_async_twin_has_the_same_typed_results() -> None:
    async def scenario() -> None:
        for result, expect in [
            (_view(), None),
            (_Raw(grpc.StatusCode.NOT_FOUND, "x"), AuthorizeRecordNotFoundError),
            (_Raw(grpc.StatusCode.UNAVAILABLE, "x"), AuthorizeRecordUnavailableError),
        ]:
            c = AioSeamClient.connect("127.0.0.1:1")
            c._authz = _AioMappedStub(_AioStub(result))
            try:
                if expect is None:
                    assert await c.get_authorize_record(ID) == _view()
                else:
                    with pytest.raises(expect):
                        await c.get_authorize_record(ID)
            finally:
                await c.close()

    asyncio.run(scenario())


def test_the_advert_name_is_the_runtime_registry_name() -> None:
    assert WIRE_FEATURE_AUTHORIZE_RECORDS == "feature_flag.authorize_records"


def test_a_refresh_admit_refusal_keeps_its_own_class() -> None:
    # The read is refused UNAUTHENTICATED, the credential's one refresh hits a full nonce store: that is
    # CHALLENGE_REFUSED on the Admit, not a record outage, and must not become the retryable record class.
    import time

    from seam_sdk import Agent
    from seam_sdk._authorize import TicketCache

    cred = Agent(bytes(range(32, 64)))
    c, _ = _client(_Raw(grpc.StatusCode.UNAUTHENTICATED, "ticket"))
    now = int(time.time() * 1000)
    cache = TicketCache()
    cache.store(b"t", now + 60_000, now)
    c._tickets[cred.aid] = cache

    def refused(*_a, **_k):
        raise map_rpc_error(_Raw(grpc.StatusCode.UNAVAILABLE, "CHALLENGE_REFUSED"))

    c._refresh_ticket = refused  # type: ignore[method-assign]
    with pytest.raises(UnavailableError) as ei:
        c.get_authorize_record(ID, credential=cred)
    assert type(ei.value) is UnavailableError
