"""Transport security for the ``connect`` factories — TLS unless the target is local or opted out.

Every ``connect`` (:class:`seam_sdk.SeamClient`, :class:`seam_sdk.aio.SeamClient`,
:class:`seam_sdk.SeamAdminClient`) asks :func:`channel_credentials` which channel to open, so the three
cannot drift apart:

* ``credentials`` given → a secure channel with exactly those credentials;
* no credentials, and the target is loopback (or a unix socket) **or** the caller passed
  ``allow_insecure=True`` → a plaintext channel;
* otherwise → a secure channel with :func:`grpc.ssl_channel_credentials` (verified TLS, system roots).

Before this, ``credentials=None`` meant plaintext to **any** target, and the admin client then sent its
operator bearer token in the clear. A plaintext server reached by mistake now fails at the TLS handshake
instead of receiving the token.

The loopback rule is the one seam-adapters ships (``seam_agent_core/transport_grpc.py``,
``_is_local_endpoint``), ported rather than imported — the SDK depends on nothing of Seam's. Hostnames
are never resolved: ``localhost`` counts as a literal name only, so ``127.0.0.1.evil.com`` and
``localhost.evil.com`` are remote. Any address list (``a,b``, including ``%2C`` / ``%252C`` encodings,
which gRPC decodes) is remote, because gRPC may dial any element of it.
"""

from __future__ import annotations

import ipaddress
import urllib.parse
from typing import Any

#: Literal names treated as loopback. Resolution is deliberately not done (DNS is attacker-influenceable).
_LOOPBACK_NAMES = frozenset({"localhost"})


def _target_host(target: str) -> str:
    """The host part of a gRPC target, for the loopback check only.

    Handles ``host:port``, a bracketed IPv6 ``[::1]:8090``, a bare IPv6 ``::1``, a bare host, and gRPC's
    resolver prefixes (``dns:///host:port``, ``ipv4:host:port``, ``ipv6:[::1]:port``). Any other prefix is
    kept, fails the IP parse, and is therefore remote — the safe direction.
    """
    rest = target
    if "://" in rest:
        rest = rest.split("://", 1)[1].lstrip("/")
    else:
        for scheme in ("ipv4:", "ipv6:", "dns:"):
            if rest.startswith(scheme):
                rest = rest[len(scheme) :].lstrip("/")
                break
    if rest.startswith("[") and "]" in rest:  # [::1] or [::1]:8090
        return rest[1 : rest.index("]")]
    if rest.count(":") > 1:  # a bare IPv6 literal, no port (ports need brackets)
        return rest
    return rest.rsplit(":", 1)[0] if ":" in rest else rest


def _has_address_list(target: str) -> bool:
    """True iff ``target`` names more than one address, literally or percent-encoded.

    Decodes to a bounded fixpoint: one check for ``,`` is defeated by ``%2C``, one ``unquote`` by ``%252C``.
    Still decoding after four rounds is treated as a list (refused) so hostile input cannot spin here.
    """
    seen = target
    for _ in range(4):
        if "," in seen:
            return True
        decoded = urllib.parse.unquote(seen)
        if decoded == seen:
            return False
        seen = decoded
    return True


def is_loopback_target(target: str) -> bool:
    """True iff a plaintext channel to ``target`` does not cross a network.

    A ``unix:`` / ``unix-abstract:`` socket is local by construction. Otherwise the host must be the
    literal name ``localhost`` or a loopback IP literal (all of ``127.0.0.0/8``, and ``::1``).
    """
    if target.startswith(("unix:", "unix-abstract:")):
        return True
    if "://" in target and not target.startswith("dns:///"):
        # An unknown resolver scheme: never guess what it dials. ``dns://<authority>/<host>`` is refused
        # too — the authority names only the DNS server, never the host dialled, so ``dns://[::1]/evil.com``
        # would otherwise classify as loopback. Only the empty-authority ``dns:///host`` form qualifies.
        return False
    if _has_address_list(target):
        return False
    host = _target_host(target)
    if host.lower() in _LOOPBACK_NAMES:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False  # a real hostname — not resolved on purpose


def channel_credentials(
    target: str, credentials: Any | None, allow_insecure: bool
) -> Any | None:
    """The credentials to open ``target`` with, or ``None`` for a plaintext channel.

    Raises :class:`ValueError` when ``credentials`` and ``allow_insecure=True`` are both given: the
    two ask for opposite channels and neither silently wins.
    """
    if credentials is not None:
        if allow_insecure:
            raise ValueError(
                "connect() was given both credentials= and allow_insecure=True; they ask for opposite "
                "channels (TLS with those credentials vs. plaintext). Pass one or the other."
            )
        return credentials
    if allow_insecure or is_loopback_target(target):
        return None
    import grpc  # deferred: keep this module importable without grpc for the classifier tests

    return grpc.ssl_channel_credentials()
