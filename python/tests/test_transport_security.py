"""TLS by default (security-q1 P1): plaintext only to a loopback target or on explicit opt-in.

Before this, every ``connect`` opened ``grpc.insecure_channel`` whenever ``credentials`` was ``None``,
for any target — and the admin client then sent its operator bearer token in the clear.
"""

from __future__ import annotations

import asyncio

import grpc
import grpc.aio
import pytest

from seam_sdk import SeamAdminClient, SeamClient
from seam_sdk import aio as seam_aio
from seam_sdk._transport import channel_credentials, is_loopback_target

LOOPBACK = [
    "localhost",
    "localhost:8090",
    "LOCALHOST:8090",
    "127.0.0.1:8090",
    "127.0.0.2:1",
    "127.255.255.254:1",
    "[::1]:8090",
    "[::1]",
    "::1",
    "dns:///localhost:8090",
    "dns:///127.0.0.1:8090",
    "dns:localhost:8090",
    "ipv4:127.0.0.1:8090",
    "ipv6:[::1]:8090",
    "unix:///tmp/seam.sock",
    "unix:seam.sock",
    "unix-abstract:seam",
]

REMOTE = [
    "seam.example.com:443",
    "seam-runtime:8090",
    "x.railway.internal:8090",
    "10.0.0.1:8090",
    "0.0.0.0:8090",
    "[2001:db8::1]:443",
    "127.0.0.1.evil.com:443",
    "localhost.evil.com:443",
    "dns:///seam.example.com:443",
    "dns://[::1]/evil.com:443",
    "dns://[::1]:53/evil.com:443",
    "dns://127.0.0.1/localhost:1",
    "dns://8.8.8.8/127.0.0.1:1",
    "ipv4:127.0.0.1:1,10.0.0.1:1",
    "ipv6:[::1]:8090,[2001:db8::1]:443",
    "ipv6:[::1]:8090%2C[2001:db8::1]:443",
    "ipv6:[::1]:8090%252C[2001:db8::1]:443",
    "ipv4:127.0.0.1:1%25252525252C10.0.0.1:1",
    "foo:///localhost:1",
    "2130706433:1",
    "",
]


@pytest.mark.parametrize("target", LOOPBACK)
def test_loopback_targets_are_local(target):
    assert is_loopback_target(target)


@pytest.mark.parametrize("target", REMOTE)
def test_remote_targets_are_not_local(target):
    assert not is_loopback_target(target)


def test_given_credentials_are_used_verbatim():
    creds = grpc.ssl_channel_credentials()
    assert channel_credentials("127.0.0.1:1", creds, False) is creds
    assert channel_credentials("seam.example.com:443", creds, False) is creds


def test_credentials_with_allow_insecure_is_a_conflict():
    with pytest.raises(ValueError, match="allow_insecure"):
        channel_credentials(
            "seam.example.com:443", grpc.ssl_channel_credentials(), True
        )


def test_remote_without_credentials_gets_system_tls():
    assert isinstance(
        channel_credentials("seam.example.com:443", None, False),
        grpc.ChannelCredentials,
    )


def test_loopback_or_opt_in_is_plaintext():
    assert channel_credentials("127.0.0.1:8090", None, False) is None
    assert channel_credentials("seam.example.com:443", None, True) is None


# ── each connect() actually opens the channel the rule picks ─────────────────────────────────────


class _Recorder:
    def __init__(self):
        self.calls: list[tuple[str, object]] = []


@pytest.fixture
def sync_channels(monkeypatch):
    rec = _Recorder()
    real_secure, real_insecure = grpc.secure_channel, grpc.insecure_channel

    def secure(target, creds, *a, **kw):
        rec.calls.append(("secure", creds))
        return real_secure(target, creds, *a, **kw)

    def insecure(target, *a, **kw):
        rec.calls.append(("insecure", None))
        return real_insecure(target, *a, **kw)

    monkeypatch.setattr(grpc, "secure_channel", secure)
    monkeypatch.setattr(grpc, "insecure_channel", insecure)
    return rec


@pytest.fixture
def aio_channels(monkeypatch):
    rec = _Recorder()
    real_secure, real_insecure = grpc.aio.secure_channel, grpc.aio.insecure_channel

    def secure(target, creds, *a, **kw):
        rec.calls.append(("secure", creds))
        return real_secure(target, creds, *a, **kw)

    def insecure(target, *a, **kw):
        rec.calls.append(("insecure", None))
        return real_insecure(target, *a, **kw)

    monkeypatch.setattr(grpc.aio, "secure_channel", secure)
    monkeypatch.setattr(grpc.aio, "insecure_channel", insecure)
    return rec


def _sync_connects():
    return [
        ("client", lambda t, **kw: SeamClient.connect(t, **kw)),
        ("client+tenant", lambda t, **kw: SeamClient.connect(t, tenant="acme", **kw)),
        ("admin", lambda t, **kw: SeamAdminClient.connect(t, **kw)),
        (
            "admin+token",
            lambda t, **kw: SeamAdminClient.connect(
                t, token="opaque-operator-token", **kw
            ),
        ),
    ]


@pytest.mark.parametrize("name,connect", _sync_connects())
def test_sync_connect_remote_without_credentials_is_tls(sync_channels, name, connect):
    c = connect("seam.example.com:443")
    try:
        assert [k for k, _ in sync_channels.calls] == ["secure"], name
        assert isinstance(sync_channels.calls[0][1], grpc.ChannelCredentials)
    finally:
        c.close()


@pytest.mark.parametrize("name,connect", _sync_connects())
def test_sync_connect_loopback_is_plaintext(sync_channels, name, connect):
    c = connect("127.0.0.1:1")
    try:
        assert [k for k, _ in sync_channels.calls] == ["insecure"], name
    finally:
        c.close()


@pytest.mark.parametrize("name,connect", _sync_connects())
def test_sync_connect_allow_insecure_opts_in(sync_channels, name, connect):
    c = connect("seam.example.com:443", allow_insecure=True)
    try:
        assert [k for k, _ in sync_channels.calls] == ["insecure"], name
    finally:
        c.close()


@pytest.mark.parametrize("name,connect", _sync_connects())
def test_sync_connect_conflict_opens_nothing(sync_channels, name, connect):
    with pytest.raises(ValueError, match="allow_insecure"):
        connect(
            "seam.example.com:443",
            credentials=grpc.ssl_channel_credentials(),
            allow_insecure=True,
        )
    assert sync_channels.calls == [], name


@pytest.mark.parametrize(
    "target,kw,expect",
    [
        ("seam.example.com:443", {}, "secure"),
        ("[::1]:1", {}, "insecure"),
        ("seam.example.com:443", {"allow_insecure": True}, "insecure"),
    ],
)
def test_aio_connect_channel_choice(aio_channels, target, kw, expect):
    async def run():
        c = seam_aio.SeamClient.connect(target, tenant="acme", **kw)
        await c.close()

    asyncio.run(run())
    assert [k for k, _ in aio_channels.calls] == [expect]


def test_aio_connect_conflict_opens_nothing(aio_channels):
    with pytest.raises(ValueError, match="allow_insecure"):
        seam_aio.SeamClient.connect(
            "seam.example.com:443",
            credentials=grpc.ssl_channel_credentials(),
            allow_insecure=True,
        )
    assert aio_channels.calls == []
