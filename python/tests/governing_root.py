"""Test-only governing config (seam-runtime #1156): a signed root + one tenant document over ``file://``.

A #1156 runtime refuses to boot without ``SEAM_CONFIG_ROOT_URL``, and the old single registry snapshot
(``SEAM_REGISTRY_SNAPSHOT`` / ``_SIG`` / ``SEAM_SNAPSHOT_PUBKEY``) is a retired variable that refuses boot
when set at all. ``SEAM_DEV_INSECURE`` still enrols the public demo identity (``[42] * 32``) into
``design-partner/fraud``, but it installs NO governance: with no root, the management plane is locked
and the data plane denies every decision. So every live spawn here is handed a root.

The default documents mirror the runtime's own demo governance (``crates/seamd/src/governing/demo.rs``)
— the same tenant, namespace, policy id, permissive body and agent roster — with one deliberate
difference: the root's ``operator_keys`` are this repo's two golden operator keys (the ones
``operator_token.mint_operator_token`` signs with), so the management plane is unlocked for the tokens
the suites already mint.

Signatures are Ed25519 over a domain prefix plus the EXACT file bytes (multi-tenant-config.md §3):

    root:   "seam-config-root.v1\\n" || bytes
    tenant: "seam-config-tenant.v1\\n" || tenant_id || "\\n" || bytes

Run as a script (``python governing_root.py <dir>``) it writes the default documents and prints the
three env assignments, one per line, for a CI step to append to ``$GITHUB_ENV`` (the TS suites inherit
them through ``...process.env``).
"""

from __future__ import annotations

import copy
import hashlib
import json
import pathlib
import sys
import time
from typing import Any, Mapping, Optional

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

# Public constants — the runtime's demo root and tenant-document seeds. Nothing here is secret.
ROOT_SEED = bytes([0xD0] * 32)
TENANT_SEED = bytes([0xD1] * 32)
#: The control plane's published-index signer (seam-runtime SB-F3 P5b, W8-88/W8-90): a root-only key role, disjoint
#: from the root pin, the operator keys and every tenant signer. A ``file://`` root serves no signed index, so the
#: key is carried only so the root has the shape a 0.171.0 runtime governs from (``seam-ops`` init writes the same).
INDEX_SEED = bytes([0xD2] * 32)

#: S, the admission staleness bound (``seam_config_root::freshness::CONFIG_STALENESS_MS``). The root must carry
#: exactly ``{"s_ms": 900000}``: a 0.171.0 runtime refuses to govern from a root without it, installs no
#: operator keys, and so answers MGMT_PLANE_LOCKED and "namespace is not governed".
CONFIG_STALENESS_MS = 900_000

#: H1 (seam-runtime #2337 / #2335, 0.178.0): a root must carry ``cp_keys`` and its signer must be listed there as a
#: live ``doc`` key, or the runtime refuses the root, installs no governance, and answers "namespace is not
#: governed". Mirrors the runtime harness (``integration/src/config_docs.rs`` ``root_cp_keys``): ROOT_SEED's public
#: half as the one current ``doc`` key, ``kid = hex(sha256(pub)[:8])``, ``not_after`` null (no end).

DEMO_TENANT = "design-partner"
DEMO_NAMESPACE = "design-partner/fraud"
DEMO_POLICY = "pol-2026-06"
DEMO_AGENTS = [
    "lead",
    "peer",
    "a",
    "b",
    "c",
    "fraud-v3",
    "risk-v2",
    "compliance-v4",
    "proposer",
    "voter",
    "alice",
    "bob",
]
DECISION_MODE = "macp.mode.decision.v1"
DEMO_MODES = [
    DECISION_MODE,
    "macp.mode.proposal.v1",
    "macp.mode.task.v1",
    "macp.mode.handoff.v1",
    "macp.mode.quorum.v1",
]

# The golden operator keys (public halves), read from conformance/registry_snapshot_operator_keys.json:
# a byte copy of seam-control-plane's fixtures/registry_snapshot_operator_keys_golden.json (the same
# bytes seam-runtime pins), so a key rotation there reaches these suites through the re-sync alone.
_OPERATOR_KEYS_GOLDEN = (
    pathlib.Path(__file__).resolve().parents[2]
    / "conformance"
    / "registry_snapshot_operator_keys.json"
)
OPERATOR_KEYS = [
    k["public_key_hex"]
    for k in json.loads(_OPERATOR_KEYS_GOLDEN.read_text())["operator_keys"]
]

#: Every root and tenant document carries a signed ``not_after_ms`` that the runtime judges on every
#: fetch (seam-runtime SX-R2, #2230: enforcement is unconditional from runtime 0.162.0): it must satisfy
#: ``0 < not_after_ms - generated_at <= 24 h``, ``generated_at`` no more than 5 min ahead of the
#: runtime clock, and the document is refused more than 5 min past ``not_after_ms``. So both are
#: wall-clock milliseconds, stamped the way the runtime's own ``governing::demo::fresh_at`` does: a
#: process-stable base 12 h in the past and a 24 h lifetime, so a document written now stays admissible
#: for the next 12 h of a test run. A runtime older than SX-R ignores the field.
LIFETIME_MS = 24 * 60 * 60 * 1000
GENERATED_AT = int(time.time() * 1000) - LIFETIME_MS // 2
NOT_AFTER_MS = GENERATED_AT + LIFETIME_MS


def _pub(seed: bytes) -> str:
    return (
        Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw().hex()
    )


def _jcs(v: Any) -> bytes:
    # RFC 8785 for the shapes used here (ASCII strings, small ints, bools, nested objects).
    return json.dumps(
        v, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode()


def policy_entry(
    policy_id: str,
    rules: Mapping[str, Any],
    *,
    mode: str = DECISION_MODE,
    description: str = "seam-sdk test permissive policy (voting none)",
) -> dict:
    """A ``policy_rules`` entry carrying its ``policy_sha256`` (sha256 over JCS of the definition)."""
    definition = {
        "policy_id": policy_id,
        "mode": mode,
        "description": description,
        "rules": dict(rules),
        # 3 since the protocol pass (B10): the runtime refuses an older policy document outright, so
        # every live decision would be denied. Matches the runtime's own demo governance.
        "schema_version": 3,
    }
    return {**definition, "policy_sha256": hashlib.sha256(_jcs(definition)).hexdigest()}


#: Every rule a decision policy has, each saying "none" (seam_coord_macp ``rules_start_form``). The runtime
#: wants every rule and every setting below written out; what is not limited says so.
PERMISSIVE_RULES = {
    "voting": {
        "algorithm": "none",
        "threshold": 0.5,
        "quorum": {"type": "count", "value": 0},
    },
    "objection_handling": {
        "critical_severity_vetoes": False,
        "veto_threshold": 1,
        "critical_objection_action": "deny",
    },
    "evaluation": {"required_before_voting": False, "minimum_confidence": 0},
    "commitment": {
        "authority": "initiator_only",
        "designated_roles": [],
        "require_vote_quorum": False,
        "allow_decline_over_approval": False,
    },
    "x-com.zer07labs.seam": {"capture_dissent": False, "selection": None},
}

#: A namespace's settings, as the runtime's own ``write_out_tenant`` writes them: no quota, and the
#: authorize and guard start values.
NAMESPACE_SETTINGS = {
    "quota": {
        "max_messages": None,
        "max_tokens": None,
        "max_cost_micros": None,
        "max_wall_ms": None,
        "max_live_sessions": None,
        "open_rate_limit": None,
        "open_rate_window_secs": None,
    },
    "authorize": {
        "on_suspicious": "transform",
        "escalate_tools": [],
        "emit_events": True,
        "event_sample_rate": 1,
        "max_input_bytes": 65536,
    },
    "guard": {"pan": "signal", "ssn": "signal", "custom": []},
}

#: The longest a session may live: the platform maximum, 8 days.
MAX_SESSION_AGE_S = 8 * 24 * 60 * 60


#: ``Agent(bytes([42] * 32)).aid`` — the identity SEAM_DEV_INSECURE auto-enrols. A literal so this module
#: (and the CI step that runs it before the SDK is installed) needs only ``cryptography``;
#: test_governing_root.py pins it to the derivation.
DEMO_AID = "aid:pubkey:ed25519:GX9rI-FshTLGq8g4-s1ep4m-DHaykgM0A5v6iz02jWE"


#: The delivery stream every spawned test runtime is booted as (k8s P7, ``SEAM_STREAM_ID``). Carried in
#: this env with the governance because every spawn already inherits it, Python and TS alike; a runtime
#: older than the field ignores it. ts/tests/operator_token.ts ``STREAM_ID`` mirrors it.
STREAM_ID = "sdk-test"


def demo_aid() -> str:
    return DEMO_AID


def manifest_entry(agent: str) -> dict:
    return {
        "agent_id": agent,
        "version": "1",
        "protocol": "macp",
        "supported_modes": DEMO_MODES,
        "max_scope": {"unrestricted": True},
        "compat": {"min": 1, "max": 1},
    }


def root_cp_keys() -> list[dict]:
    """The root's ``cp_keys`` section: its own signer (ROOT_SEED) as the one live ``doc`` key."""
    pk = bytes.fromhex(_pub(ROOT_SEED))
    return [
        {
            "kid": hashlib.sha256(pk).digest()[:8].hex(),
            "alg": "ed25519",
            "use": "doc",
            "public_key_hex": pk.hex(),
            "not_after": None,
        }
    ]


def default_root(**sections: Any) -> dict:
    """The demo root; keyword arguments add or replace root sections (e.g. ``retention_schedule``)."""
    return {
        "snapshot_id": f"sdk-test-root-{GENERATED_AT}",
        "generated_at": GENERATED_AT,
        "not_after_ms": NOT_AFTER_MS,
        "tenant": "default",
        "tenant_roster": {
            "schema_version": 1,
            "tenants": [
                {
                    "tenant_id": DEMO_TENANT,
                    "signer_keys": [_pub(TENANT_SEED)],
                    "suspended": False,
                    "cell": None,
                }
            ],
        },
        "operator_keys": [
            {"alg": "ed25519", "public_key_hex": k} for k in OPERATOR_KEYS
        ],
        "config_staleness": {"s_ms": CONFIG_STALENESS_MS},
        "index_keys": [{"alg": "ed25519", "public_key_hex": _pub(INDEX_SEED)}],
        "cp_keys": root_cp_keys(),
        **sections,
    }


def default_tenant_doc(**sections: Any) -> dict:
    """The demo tenant document; keyword arguments add or replace tenant sections."""
    agents = DEMO_AGENTS + [demo_aid()]
    return {
        "snapshot_id": f"sdk-test-{DEMO_TENANT}-{GENERATED_AT}",
        "generated_at": GENERATED_AT,
        "not_after_ms": NOT_AFTER_MS,
        "tenant": DEMO_TENANT,
        "namespaces": [
            {
                "namespace_id": DEMO_NAMESPACE,
                "active_policy": DEMO_POLICY,
                "policy_candidates": [],
                **copy.deepcopy(NAMESPACE_SETTINGS),
            }
        ],
        "feature_flags": {"v": 1, "flags": "none"},
        "max_session_age": {"seconds": MAX_SESSION_AGE_S},
        "capability_registry": {
            "manifests": [manifest_entry(a) for a in agents],
            "pins": [
                {"agent_id": a, "version": "1", "status": "active"} for a in agents
            ],
        },
        "policy_rules": [policy_entry(DEMO_POLICY, PERMISSIVE_RULES)],
        **sections,
    }


def write_governance(
    directory: "str | pathlib.Path",
    *,
    root: Optional[Mapping[str, Any]] = None,
    tenant_doc: Optional[Mapping[str, Any]] = None,
) -> dict[str, str]:
    """Write and sign a root and the demo tenant's document under ``directory``; return the env.

    ``root`` / ``tenant_doc`` replace the defaults wholesale (build them from :func:`default_root` /
    :func:`default_tenant_doc` to change one section)."""
    d = pathlib.Path(directory)
    d.mkdir(parents=True, exist_ok=True)
    root_doc = dict(root) if root is not None else default_root()
    tdoc = dict(tenant_doc) if tenant_doc is not None else default_tenant_doc()
    tenant_id = tdoc["tenant"]

    root_bytes = (json.dumps(root_doc, indent=2) + "\n").encode()
    tenant_bytes = (json.dumps(tdoc, indent=2) + "\n").encode()
    root_sk = Ed25519PrivateKey.from_private_bytes(ROOT_SEED)
    tenant_sk = Ed25519PrivateKey.from_private_bytes(TENANT_SEED)

    root_path = d / "root.json"
    tenant_path = d / f"tenant-{tenant_id}.json"
    root_path.write_bytes(root_bytes)
    tenant_path.write_bytes(tenant_bytes)
    (d / "root.json.sig").write_text(
        root_sk.sign(b"seam-config-root.v1\n" + root_bytes).hex()
    )
    (d / f"tenant-{tenant_id}.json.sig").write_text(
        tenant_sk.sign(
            b"seam-config-tenant.v1\n" + tenant_id.encode() + b"\n" + tenant_bytes
        ).hex()
    )
    base = d.resolve().as_uri()
    return {
        "SEAM_CONFIG_ROOT_URL": f"{base}/root.json",
        "SEAM_CONFIG_ROOT_PUBKEY": _pub(ROOT_SEED),
        "SEAM_CONFIG_TENANT_URL_TEMPLATE": f"{base}/tenant-{{tenant}}.json",
        "SEAM_STREAM_ID": STREAM_ID,
    }


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3):
        sys.exit("usage: governing_root.py <dir> [<tenant sections as JSON>]")
    sections = json.loads(sys.argv[2]) if len(sys.argv) == 3 else {}
    for k, v in write_governance(
        sys.argv[1], tenant_doc=default_tenant_doc(**sections)
    ).items():
        print(f"{k}={v}")
