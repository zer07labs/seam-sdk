"""A P-256 voter against a live runtime: enrolled by its own proof, voting in one call, sealed, and the record
verified offline. Gated on ``SEAM_GRPC_BIN`` like the other live suites."""

from __future__ import annotations

import base64
import time

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from _sids import sid
from demo_voters import (
    DECISION_MODE,
    DEMO_NAMESPACE,
    DEMO_TENANT,
    demo_voter_seed,
)
from live_server import spawn_server
from operator_token import mint_operator_token
from seam_sdk import (
    Agent,
    SeamAdminClient,
    SeamClient,
    VoterPop,
    VoterPopTarget,
    order_one_call_votes,
    sign_voter_pop,
    vote_content_digest,
    vote_entry_bytes,
)
from seam_sdk.client import commitment_view
from seam_sdk.crypto import EnrollProof, enroll_pop_payload, voter_pop_payload

_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _sign(key: ec.EllipticCurvePrivateKey, message: bytes) -> bytes:
    """The raw 64-byte ``r || s`` with a low ``s``."""
    r, s = decode_dss_signature(key.sign(message, ec.ECDSA(hashes.SHA256())))
    s = min(s, _N - s)
    key.public_key().verify(
        encode_dss_signature(r, s), message, ec.ECDSA(hashes.SHA256())
    )
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def test_a_p256_voter_enrols_votes_and_seals_a_record_that_verifies(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    aid = "aid:pubkey:p256:" + _b64(
        key.public_key().public_bytes(Encoding.X962, PublicFormat.CompressedPoint)
    )
    with spawn_server(mgmt=True, log_dir=tmp_path) as live:
        data, mgmt = (f"127.0.0.1:{p}" for p in (live.data_port, live.mgmt_port))

        def admin(scope: str) -> SeamAdminClient:
            return SeamAdminClient.connect(mgmt, token=mint_operator_token([scope]))

        # `risk-v2` hands its demo key back and is bound to the P-256 key instead.
        admin("tenant:revoke").revoke_tenant(Agent(demo_voter_seed("risk-v2")).aid)
        now = int(time.time() * 1000)
        proof = EnrollProof(
            now,
            "p256-live",
            _sign(
                key,
                enroll_pop_payload(
                    aid, DEMO_TENANT, DEMO_NAMESPACE, now, "p256-live", "risk-v2"
                ),
            ),
        )
        admin("tenant:enroll").enroll_tenant(
            aid,
            DEMO_TENANT,
            DEMO_NAMESPACE,
            pop=proof,
            kind="voter",
            participant_id="risk-v2",
        )

        client = SeamClient.connect(data)
        session, participants = sid("py-p256"), ["fraud-v3", "risk-v2"]
        votes = order_one_call_votes([("risk-v2", "APPROVE"), ("fraud-v3", "APPROVE")])
        target = VoterPopTarget(
            issuer=client.issuer_aid(),
            tenant=DEMO_TENANT,
            namespace=DEMO_NAMESPACE,
            session_id=session,
            opened_at_millis=0,
        )
        digest = vote_content_digest(DECISION_MODE, "p1", votes[0][1], participants, [])
        signed = []
        for who, value in votes:
            entry = {
                "kind": "vote",
                "participant": who,
                "proposal_id": "p1",
                "value": value,
                "reason": "",
            }
            if who == "risk-v2":
                until = now + 5 * 60_000
                payload = voter_pop_payload(
                    target, aid, digest, now, until, vote_entry_bytes(**entry)
                )
                pop = VoterPop(aid, now, until, _sign(key, payload))
            else:
                pop = sign_voter_pop(demo_voter_seed(who), target, digest, entry)
            signed.append((who, value, "", pop))

        sealed = client.run_decision(
            Agent(bytes([42] * 32)), session, participants, signed
        )
        view = commitment_view(
            client.get_commitment_proof(sealed.decision_id).commitment
        )
        assert any(
            aid in str(e.get("voter_verification")) for e in view["explanation"]
        ), view["explanation"]
        assert client.verify_decision(sealed.decision_id, client.issuer_aid()) is True
