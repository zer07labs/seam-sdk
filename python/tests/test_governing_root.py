"""governing_root.py writes what a #1156 runtime will verify; pin the parts that can drift silently."""

from __future__ import annotations

import json

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

import governing_root as g
from operator_token import _PUBKEY_HEX
from seam_sdk import Agent


def test_demo_aid_literal_is_the_seed_42_identity():
    assert g.DEMO_AID == Agent(bytes([42] * 32)).aid


def test_the_operator_token_key_is_in_the_root():
    assert _PUBKEY_HEX in g.OPERATOR_KEYS


def test_signatures_are_domain_separated_over_the_exact_bytes(tmp_path):
    env = g.write_governance(tmp_path)
    root_pk = Ed25519PublicKey.from_public_bytes(
        bytes.fromhex(env["SEAM_CONFIG_ROOT_PUBKEY"])
    )
    root = (tmp_path / "root.json").read_bytes()
    root_pk.verify(
        bytes.fromhex((tmp_path / "root.json.sig").read_text()),
        b"seam-config-root.v1\n" + root,
    )
    signer = json.loads(root)["tenant_roster"]["tenants"][0]["signer_keys"][0]
    tdoc = (tmp_path / f"tenant-{g.DEMO_TENANT}.json").read_bytes()
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(signer)).verify(
        bytes.fromhex((tmp_path / f"tenant-{g.DEMO_TENANT}.json.sig").read_text()),
        b"seam-config-tenant.v1\n" + g.DEMO_TENANT.encode() + b"\n" + tdoc,
    )
    assert env["SEAM_CONFIG_TENANT_URL_TEMPLATE"].endswith("/tenant-{tenant}.json")


def test_key_roles_are_disjoint():
    # The runtime refuses a root in which a signer key equals a root pin or an operator key.
    root_pin = g._pub(g.ROOT_SEED)
    signer = g._pub(g.TENANT_SEED)
    index = g._pub(g.INDEX_SEED)
    assert len({root_pin, signer, index, *g.OPERATOR_KEYS}) == 3 + len(g.OPERATOR_KEYS)


def test_root_carries_the_admission_freshness_sections():
    # A 0.171.0 runtime governs only from a root with exactly config_staleness {"s_ms": 900000}
    # (seam_config_root::freshness); index_keys is the root-only index signer role.
    root = g.default_root()
    assert root["config_staleness"] == {"s_ms": 900_000}
    assert root["index_keys"] == [
        {"alg": "ed25519", "public_key_hex": g._pub(g.INDEX_SEED)}
    ]
    assert 0 < root["not_after_ms"] - root["generated_at"] <= 24 * 60 * 60 * 1000


def test_root_names_its_own_signer_as_its_one_doc_key():
    # H1 (seam-runtime #2337 / #2335, 0.178.0): a root without cp_keys, or whose signer is not a live
    # `doc` key there, is refused, and the runtime then answers "namespace is not governed". The shape
    # is the runtime's (seam_config_root::cp_keys): kid = hex(sha256(pub)[:8]), not_after null.
    root = g.default_root()
    assert root["cp_keys"] == [
        {
            "kid": "f8dda84490292405",
            "alg": "ed25519",
            "use": "doc",
            "public_key_hex": "e72c28fe718e3a30afc47438da779d508d2dad5a265fafeb4f377e1d57fb098c",
            "not_after": None,
        }
    ]
    assert root["cp_keys"][0]["public_key_hex"] == g._pub(g.ROOT_SEED)


def test_policy_digest_matches_the_runtime_init_policy():
    # seam-ops init's permissive policy (seam-runtime crates/seamd/src/bin/seam-ops.rs `init_policy_entry`)
    # is the same body; JCS over the definition sorts keys, so the digest is order-independent.
    e = g.policy_entry("p", g.PERMISSIVE_RULES)
    reordered = g.policy_entry("p", dict(reversed(list(g.PERMISSIVE_RULES.items()))))
    assert (
        e["policy_sha256"] == reordered["policy_sha256"]
        and len(e["policy_sha256"]) == 64
    )


def test_every_setting_is_written_out():
    # Literal on purpose, not the module's constants: this is the list the runtime wants, with its own
    # start values. No limit is null, no flag is "none".
    [tenant] = g.default_root()["tenant_roster"]["tenants"]
    assert tenant == {
        "tenant_id": g.DEMO_TENANT,
        "signer_keys": [g._pub(g.TENANT_SEED)],
        "suspended": False,
        "cell": None,
    }
    doc = g.default_tenant_doc()
    assert doc["feature_flags"] == {"v": 1, "flags": "none"}
    assert doc["max_session_age"] == {"seconds": 691_200}
    [namespace] = doc["namespaces"]
    assert namespace["quota"] == {
        "max_messages": None,
        "max_tokens": None,
        "max_cost_micros": None,
        "max_wall_ms": None,
        "max_live_sessions": None,
        "open_rate_limit": None,
        "open_rate_window_secs": None,
    }
    assert namespace["authorize"] == {
        "on_suspicious": "transform",
        "escalate_tools": [],
        "emit_events": True,
        "event_sample_rate": 1,
        "max_input_bytes": 65_536,
    }
    assert namespace["guard"] == {"pan": "signal", "ssn": "signal", "custom": []}
    [policy] = doc["policy_rules"]
    assert policy["rules"] == {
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
