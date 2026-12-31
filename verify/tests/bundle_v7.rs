//! `bundle` over commitment digests v6, v7 and v8: the TCT's statement selects the version, and only that
//! version's digest is recomputed.
//!
//! `fixtures/evidence-bundle/gated-v7/` is the runtime's own export of a gated v7 seal
//! (`seam-runtime/crates/seam-verify/tests/fixtures/gated_v7_bundle/`), read here as it stands. The other
//! bundles are assembled around a signed vector, so that one member at a time can be altered:
//! `conformance/v7/person_decision_records.json` (issuer seed `[81; 32]`) for v7, and the `minimal` fixture's
//! Commitment with the Gate body of `conformance/commitment_digest_v6_signed_vector.json` for v6 (issuer seed
//! `[7; 32]`). The chain window, the anchor and the binding around it are signed here with the same published
//! test seeds.

use std::path::{Path, PathBuf};

use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use seam_verify::bundle::{
    evidence_binding_digest, parse_commitment, parse_selection, verify_bundle, BundleError,
    BundleReport,
};
use seam_verify::commitment::{
    commitment_digest_under, decode_commitment_trailers, explanation_digest, tct_jti,
    CommitmentDigestVersion,
};
use seam_verify::record_v8::{commitment_digest_v8, ContentState, DigestV8, SealedDigest};
use seam_verify::voter::{
    entry_bytes, signed_input, vote_content_digest, vote_statement_digest, StatedUnit, Target,
    VotePolicy,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

mod support;

const V7_SEED: [u8; 32] = [81; 32];
const V6_SEED: [u8; 32] = [7; 32];
const V6_ID: &str = "dec:design-partner:d1-0000000000000000000";
const NOW: u64 = 1_790_000_000;

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

fn unb64(s: &str) -> Vec<u8> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .unwrap()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn framed(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_le_bytes());
    out.extend_from_slice(b);
}

fn aid_of(k: &SigningKey) -> String {
    format!("aid:pubkey:{}", b64(k.verifying_key().as_bytes()))
}

fn jkt(pk: &[u8]) -> String {
    let jwk = format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{}"}}"#, b64(pk));
    b64(&Sha256::digest(jwk.as_bytes()))
}

/// Sort every object's members (the runtime's token payloads are serialized key-sorted).
fn sorted(v: &serde_json::Value) -> serde_json::Value {
    match v {
        serde_json::Value::Object(m) => {
            let b: std::collections::BTreeMap<_, _> =
                m.iter().map(|(k, v)| (k.clone(), sorted(v))).collect();
            serde_json::to_value(b).unwrap()
        }
        serde_json::Value::Array(a) => a.iter().map(sorted).collect(),
        other => other.clone(),
    }
}

fn to_sorted_string(v: &serde_json::Value) -> String {
    fn write(v: &serde_json::Value, out: &mut String) {
        match v {
            serde_json::Value::Object(m) => {
                let b: std::collections::BTreeMap<_, _> = m.iter().collect();
                out.push('{');
                for (i, (k, v)) in b.into_iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(&serde_json::to_string(k).unwrap());
                    out.push(':');
                    write(v, out);
                }
                out.push('}');
            }
            serde_json::Value::Array(a) => {
                out.push('[');
                for (i, v) in a.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write(v, out);
                }
                out.push(']');
            }
            other => out.push_str(&serde_json::to_string(other).unwrap()),
        }
    }
    let mut s = String::new();
    write(&sorted(v), &mut s);
    s
}

/// The runtime's `SeededSealKeys::new(issuer_seed)` certificate for the hour containing `at_ms`.
fn seeded_cert(issuer_seed: [u8; 32], at_ms: u64) -> (SigningKey, serde_json::Value) {
    let issuer = SigningKey::from_bytes(&issuer_seed);
    let seal_seed: [u8; 32] = Sha256::new()
        .chain_update(b"seam.seal-key.fixed.v1")
        .chain_update(issuer_seed)
        .finalize()
        .into();
    let seal = SigningKey::from_bytes(&seal_seed);
    let nb = at_ms - at_ms % 3_600_000;
    let mut cert = Vec::new();
    framed(&mut cert, b"seam.seal-key-cert.v1");
    framed(&mut cert, seal.verifying_key().as_bytes());
    cert.extend_from_slice(&nb.to_le_bytes());
    cert.extend_from_slice(&(nb + 3_600_000).to_le_bytes());
    framed(&mut cert, aid_of(&issuer).as_bytes());
    let sig = issuer.sign(&Sha256::digest(&cert));
    (
        seal,
        serde_json::json!({"cert": b64(&cert), "sig": b64(&sig.to_bytes())}),
    )
}

/// Re-mint `token` under the seeded seal key of `issuer_seed`, with an edit to the claims before it signs.
fn remint_with(
    token: &str,
    issuer_seed: [u8; 32],
    edit: impl FnOnce(&mut serde_json::Value),
) -> String {
    let parts: Vec<&str> = token.split('.').collect();
    let mut claims: serde_json::Value = serde_json::from_slice(&unb64(parts[1])).unwrap();
    edit(&mut claims);
    let at_ms = claims["iat"].as_u64().unwrap() * 1000;
    let (seal, member) = seeded_cert(issuer_seed, at_ms);
    let seal_aid = aid_of(&seal);
    for k in ["iss", "sub", "aud"] {
        claims[k] = seal_aid.clone().into();
    }
    claims["cnf"] = serde_json::json!({"jkt": jkt(seal.verifying_key().as_bytes())});
    claims["ext"]["com.zer07labs.seam.seal-key-cert"] = member;
    let input = format!("{}.{}", parts[0], b64(to_sorted_string(&claims).as_bytes()));
    let sig = seal.sign(input.as_bytes());
    format!("{input}.{}", b64(&sig.to_bytes()))
}

fn std64(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

fn read_json(p: &str) -> Value {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join(p);
    serde_json::from_slice(&std::fs::read(&p).unwrap_or_else(|e| panic!("{p:?}: {e}"))).unwrap()
}

fn bytes(v: &Value) -> Vec<u8> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|b| u8::try_from(b.as_u64().unwrap()).unwrap())
        .collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// The digest a token's statement states.
fn stated_digest(token: &str) -> Vec<u8> {
    let claims: Value = serde_json::from_slice(&unb64(token.split('.').nth(1).unwrap())).unwrap();
    unhex(
        claims["ext"]["com.zer07labs.seam"]["commitment_digest"]
            .as_str()
            .unwrap(),
    )
}

/// One bundle to assemble: a decision, its Commitment and the digest its binding names.
struct Case {
    seed: [u8; 32],
    decision_id: String,
    tenant: String,
    sealed_at: u64,
    commitment: Value,
    bound_digest: Vec<u8>,
}

/// One chain link: its checksum and the event line.
fn link(prev: &[u8], digest: &[u8], mut event: Value) -> (Vec<u8>, Value) {
    let checksum = Sha256::new()
        .chain_update(prev)
        .chain_update(digest)
        .finalize()
        .to_vec();
    event["schema_version"] = "seam-event.v1".into();
    event["classification"] = "Internal".into();
    event["cost_micros"] = 0.into();
    event["prev_checksum"] = std64(prev).into();
    event["digest"] = std64(digest).into();
    event["checksum"] = std64(&checksum).into();
    event["stream_id"] = "test".into();
    (checksum, event)
}

/// The attestation over `len` links ending at `head`, and its chain link's digest.
fn attestation(k: &SigningKey, tenant: &str, len: u64, head: &[u8], at: u64) -> (Value, Vec<u8>) {
    let aid = aid_of(k);
    let mut pre = Vec::new();
    framed(&mut pre, b"seam.audit.chain-head-attestation.v2");
    framed(&mut pre, &len.to_le_bytes());
    framed(&mut pre, head);
    framed(&mut pre, &at.to_le_bytes());
    framed(&mut pre, &4u32.to_le_bytes());
    framed(&mut pre, aid.as_bytes());
    framed(&mut pre, tenant.as_bytes());
    let sig = k.sign(&Sha256::digest(&pre)).to_bytes();
    (
        json!({
            "attested_len": len, "attested_head": std64(head), "attested_at": at, "issuer_aid": aid,
            "digest_schema": 4, "signature": std64(&sig), "tenant": tenant,
        }),
        support::attest_entry_digest(len, head, at, 4, &aid, &sig),
    )
}

/// `support::v4_seal` at a chosen seal time (the TCT's `iat` and `jti` name it).
fn v4_seal_at(decision_id: &str, tenant: &str, sealed_at: u64) -> (Value, Vec<u8>) {
    let (mut p, _) = support::v4_seal(decision_id, tenant);
    p["sealed_at"] = sealed_at.into();
    let raw = |k: &str| {
        base64::engine::general_purpose::STANDARD
            .decode(p[k].as_str().unwrap())
            .unwrap()
    };
    let text = |k: &str| p[k].as_str().unwrap().as_bytes().to_vec();
    let mut pre = Vec::new();
    framed(&mut pre, b"seam.audit.record-digest.v4");
    framed(&mut pre, decision_id.as_bytes());
    framed(&mut pre, tenant.as_bytes());
    framed(&mut pre, &text("namespace"));
    framed(&mut pre, &raw("ciphertext_digest"));
    framed(&mut pre, &sealed_at.to_le_bytes());
    framed(&mut pre, &text("outcome"));
    pre.extend_from_slice(&[0, 0, 0]); // mode, policy_version, supersedes: absent
    framed(&mut pre, &raw("context_digest"));
    framed(&mut pre, &raw("participation_digest"));
    pre.push(0); // policy_rules_digest: absent
    framed(&mut pre, &text("classification"));
    framed(&mut pre, &raw("participants_digest"));
    framed(&mut pre, &text("trust_basis_commitment"));
    framed(&mut pre, &text("auth_method"));
    framed(&mut pre, &4u32.to_le_bytes());
    let digest = Sha256::digest(&pre).to_vec();
    (p, digest)
}

/// Write the bundle: an attested head of 2 links (the anchor), the sealed link, an attestation over it.
fn write_bundle(tag: &str, case: &Case) -> PathBuf {
    let k = SigningKey::from_bytes(&case.seed);
    let (id, tenant, at) = (&case.decision_id, case.tenant.as_str(), case.sealed_at);
    let head = Sha256::digest(b"an earlier head").to_vec();
    let (anchor, d0) = attestation(&k, tenant, 2, &head, at + 1);
    let (c0, e0) = link(
        &head,
        &d0,
        json!({"event_id": "test/chain-attest:2#3", "seq": 3, "tenant_seq": 2, "occurred_at": at + 1,
               "tenant": tenant, "namespace": "", "kind": "CHAIN_HEAD_ATTESTATION", "session_id": null,
               "decision_id": "chain-attest:2", "chain_head_attestation": anchor}),
    );
    let (payload, d1) = v4_seal_at(id, tenant, at);
    let (c1, e1) = link(
        &c0,
        &d1,
        json!({"event_id": format!("test/{id}#4"), "seq": 4, "tenant_seq": 3, "occurred_at": at,
               "tenant": tenant, "namespace": payload["namespace"], "kind": "DECISION_SEALED",
               "session_id": id.rsplit(':').next(), "decision_id": id, "payload": payload}),
    );
    let (att, d2) = attestation(&k, tenant, 4, &c1, at + 2);
    let (_, e2) = link(
        &c1,
        &d2,
        json!({"event_id": "test/chain-attest:4#5", "seq": 5, "tenant_seq": 4, "occurred_at": at + 2,
               "tenant": tenant, "namespace": "", "kind": "CHAIN_HEAD_ATTESTATION", "session_id": null,
               "decision_id": "chain-attest:4", "chain_head_attestation": att}),
    );
    let aid = aid_of(&k);
    let bound_at = at + 3;
    let binding = evidence_binding_digest(id, tenant, &c1, &case.bound_digest, bound_at, &aid);
    let binding = json!({
        "decision_id": id, "tenant": tenant, "record_checksum": std64(&c1),
        "commitment_digest": hex(&case.bound_digest), "bound_at": bound_at, "issuer_aid": aid,
        "signature": std64(&k.sign(&binding).to_bytes()),
    });

    let dir = std::env::temp_dir().join(format!("seam-sdk-bundle-v7-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut files = serde_json::Map::new();
    for (name, data) in [
        ("events.jsonl", format!("{e0}\n{e1}\n{e2}\n")),
        ("anchor.json", anchor.to_string()),
        ("commitment.json", case.commitment.to_string()),
        ("binding.json", binding.to_string()),
    ] {
        std::fs::write(dir.join(name), &data).unwrap();
        files.insert(
            name.into(),
            json!({"sha256": hex(&Sha256::digest(data.as_bytes())), "bytes": data.len()}),
        );
    }
    let withheld: Vec<Value> = ["items", "requester"]
        .iter()
        .filter(|name| {
            let part = case.commitment.get(name);
            part.is_some_and(|p| p.get("raw").is_none())
        })
        .map(|name| json!({"item": name, "reason": "only its digest is shown"}))
        .collect();
    let manifest = json!({
        "format": "seam-evidence-bundle.v3", "scope": "decision", "decision_id": id, "tenant": tenant,
        "exported_at": bound_at,
        "issuer": {"aid": aid, "ed25519_public_key": hex(k.verifying_key().as_bytes()), "pin": ""},
        "inclusion": {
            "decision_offset": 4, "record_checksum": std64(&c1), "record_digest": std64(&d1),
            "leaf_index": 0, "leaf_count": 0, "inclusion_path": [], "chain_index": 3,
            "batch_boundary": null, "anchor_offset": 3, "anchor_attested_len": 2,
            "window_events": 3, "window_links": 3, "window_attestations": 2,
        },
        "files": files, "disclosed": ["commitment", "binding"], "withheld": withheld, "verify": [],
    });
    std::fs::write(dir.join("manifest.json"), manifest.to_string()).unwrap();
    dir
}

fn run(tag: &str, case: &Case) -> Result<BundleReport, BundleError> {
    let dir = write_bundle(tag, case);
    let aid = aid_of(&SigningKey::from_bytes(&case.seed));
    let out = verify_bundle(&dir, &aid, NOW);
    std::fs::remove_dir_all(&dir).unwrap();
    out
}

fn passes(tag: &str, case: &Case, version: &str) -> BundleReport {
    let r = run(tag, case).unwrap_or_else(|e| panic!("{tag}: {e}"));
    assert_eq!(r.tct_verified, Some(true), "{tag}");
    let named = format!("binds its seam-commitment-digest:{version} and names the chained record");
    assert!(
        r.checks.iter().any(|c| c.contains(&named)),
        "{tag}: {:?}",
        r.checks
    );
    r
}

fn refused(tag: &str, case: &Case, step: u8, needle: &str) {
    match run(tag, case) {
        Err(BundleError::Failed { step: s, message }) => {
            assert!(message.contains(needle), "{tag}: {message}");
            assert_eq!(s, step, "{tag}: {message}");
        }
        other => panic!("{tag}: not refused: {other:?}"),
    }
}

// ----- the cases ----------------------------------------------------------------------------------

/// The voter records as a bundle writes them: u64s as numbers, and every byte field, an empty one too.
fn bundle_voters(c: &mut Value) {
    for e in c["explanation"].as_array_mut().unwrap() {
        let Some(v) = e["voter_verification"].as_object_mut() else {
            continue;
        };
        for (k, x) in v.iter_mut() {
            if k.ends_with("_ms") || k.ends_with("_millis") {
                if let Some(n) = x.as_str() {
                    *x = n.parse::<u64>().unwrap().into();
                }
            }
        }
        v.entry("signer_certificate").or_insert(json!([]));
    }
}

/// A v7 vector as a bundle: the proof's JSON in `commitment.json`'s spelling.
fn v7_case(name: &str) -> Case {
    let doc = read_json("../conformance/v7/person_decision_records.json");
    let case = doc["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name)
        .unwrap();
    let mut c = case["proof"].clone();
    let token = String::from_utf8(bytes(&c["signed_artifact"])).unwrap();
    for k in ["governing_doc_sha256", "gate_v2"] {
        c[k] = hex(&bytes(&c[k])).into();
    }
    c.as_object_mut().unwrap().remove("explanation_digest");
    c["signed_artifact"] = token.clone().into();
    bundle_voters(&mut c);
    Case {
        seed: V7_SEED,
        decision_id: doc["decision_id"].as_str().unwrap().into(),
        tenant: "acme".into(),
        sealed_at: doc["seal_ms"].as_u64().unwrap(),
        commitment: c,
        bound_digest: stated_digest(&token),
    }
}

/// A case of the shared `commitment_proof_cases.json` as a bundle: its record with the case's fields set, in
/// `commitment.json`'s spelling (bytes as lowercase hex, no `explanation_digest`).
fn shared_case(name: &str) -> Case {
    let doc = read_json("../conformance/v7/commitment_proof_cases.json");
    let shared = doc["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name)
        .unwrap_or_else(|| panic!("no shared case {name}"));
    let mut case = v7_case(shared["record"].as_str().unwrap());
    for (k, v) in shared["set"].as_object().unwrap() {
        case.commitment[k.as_str()] = match v {
            Value::Array(_) if k == "signed_artifact" => {
                String::from_utf8(bytes(v)).unwrap().into()
            }
            Value::Array(_) if k != "explanation" => hex(&bytes(v)).into(),
            other => other.clone(),
        };
    }
    case.commitment
        .as_object_mut()
        .unwrap()
        .remove("explanation_digest");
    bundle_voters(&mut case.commitment);
    if let Some(token) = shared["token"].as_str() {
        case.commitment["signed_artifact"] = token.into();
    }
    case.bound_digest = stated_digest(case.commitment["signed_artifact"].as_str().unwrap());
    case
}

/// The `minimal` fixture's Commitment (v5) in an assembled bundle.
fn v5_case() -> Case {
    let commitment = read_json("fixtures/evidence-bundle/minimal/commitment.json");
    let bound_digest = stated_digest(commitment["signed_artifact"].as_str().unwrap());
    Case {
        seed: V6_SEED,
        decision_id: V6_ID.into(),
        tenant: "design-partner".into(),
        sealed_at: 1700,
        commitment,
        bound_digest,
    }
}

/// Re-sign `case`'s token over the `version` digest `digest`.
fn restate(case: &mut Case, digest: &[u8], domain: &str) {
    let token = remint_with(
        case.commitment["signed_artifact"].as_str().unwrap(),
        case.seed,
        |claims| {
            let st = &mut claims["ext"]["com.zer07labs.seam"];
            st["commitment_digest"] = hex(digest).into();
            st["commitment_digest_domain"] = domain.into();
        },
    );
    case.commitment["signed_artifact"] = token.into();
}

/// The `minimal` Commitment sealed under v6 behind a Gate body v1 on the live env.
fn v6_case() -> Case {
    let vector = read_json("../conformance/commitment_digest_v6_signed_vector.json");
    let gated = &vector["cases"][0];
    assert_eq!(gated["name"], "v6_gate_answered_env_live");
    let run = unhex(gated["trailers"].as_str().unwrap());
    let t = decode_commitment_trailers(&run, Some(CommitmentDigestVersion::V6)).unwrap();
    let len = u32::from_le_bytes(run[1..5].try_into().unwrap()) as usize;

    let mut case = v5_case();
    case.commitment["governing_doc_sha256"] =
        hex(&bytes(&gated["commitment"]["governing_doc_sha256"])).into();
    case.commitment["env"] = "live".into();
    case.commitment["gate"] = hex(&run[5..5 + len]).into();
    let mut bare = case.commitment.clone();
    for k in ["env", "gate"] {
        bare.as_object_mut().unwrap().remove(k);
    }
    let c = seam_verify::bundle::parse_commitment(&bare).unwrap();
    let digest = commitment_digest_under(
        CommitmentDigestVersion::V6,
        &c,
        &explanation_digest(&c.explanation).unwrap(),
        t.gate_digest.as_ref().map(|d| d.as_slice()),
        Some(b"live"),
    )
    .unwrap();
    restate(&mut case, &digest, "seam-commitment-digest:v6");
    case.bound_digest = digest.to_vec();
    case
}

/// `v6_case` with no Gate: governed, on the live env.
fn v6_ungated_case() -> Case {
    let mut case = v6_case();
    case.commitment["gate"] = Value::Null;
    let mut bare = case.commitment.clone();
    for k in ["env", "gate"] {
        bare.as_object_mut().unwrap().remove(k);
    }
    let c = seam_verify::bundle::parse_commitment(&bare).unwrap();
    let digest = commitment_digest_under(
        CommitmentDigestVersion::V6,
        &c,
        &explanation_digest(&c.explanation).unwrap(),
        None,
        Some(b"live"),
    )
    .unwrap();
    restate(&mut case, &digest, "seam-commitment-digest:v6");
    case.bound_digest = digest.to_vec();
    case
}

// ----- the assembled bundle itself -----------------------------------------------------------------

/// The control: the assembled chain, binding and manifest verify with the committed v5 Commitment, and a v5
/// bundle whose new keys are `null` reads the same.
#[test]
fn an_assembled_v5_bundle_verifies() {
    passes("v5", &v5_case(), "v5");
    let mut nulls = v5_case();
    for k in ["gate", "gate_v2", "env"] {
        nulls.commitment[k] = Value::Null;
    }
    passes("v5-nulls", &nulls, "v5");
}

#[test]
fn a_v6_bundle_verifies_under_v6() {
    passes("v6", &v6_case(), "v6");
    passes("v6-ungated", &v6_ungated_case(), "v6");
}

#[test]
fn a_v7_bundle_verifies_under_v7() {
    let r = passes("v7", &v7_case("gate_disagrees_route_null"), "v7");
    assert!(
        !r.checks.iter().any(|c| c.contains("person_decided")),
        "{:?}",
        r.checks
    );
}

#[test]
fn a_person_decided_bundle_verifies_and_names_the_route() {
    let r = passes("person", &v7_case("valid"), "v7");
    assert_eq!(r.voters_verified, Some(1));
    assert!(
        r.checks.iter().any(|c| c.contains("person_decided")),
        "{:?}",
        r.checks
    );
}

/// Every refused person vector is refused in a bundle, by a rule its vector names.
#[test]
fn every_refused_person_vector_is_refused_in_a_bundle() {
    let doc = read_json("../conformance/v7/person_decision_records.json");
    let mut seen = 0;
    for c in doc["cases"].as_array().unwrap() {
        if c["expect"]["verified"] == true {
            continue;
        }
        let name = c["name"].as_str().unwrap();
        let e = run(name, &v7_case(name)).expect_err(name).to_string();
        let rules = c["expect"]["rule_any_of"].as_array().unwrap();
        assert!(
            rules.iter().any(|r| e.contains(r.as_str().unwrap())),
            "{name}: {e}, wants one of {rules:?}"
        );
        seen += 1;
    }
    assert_eq!(seen, 14);
}

// ----- refusals ------------------------------------------------------------------------------------

#[test]
fn a_v7_env_must_be_the_chains() {
    let mut c = v7_case("valid");
    c.commitment["env"] = "sandbox".into();
    refused(
        "env-other",
        &c,
        4,
        "env 'sandbox' is not the chain's ('live'",
    );
    c.commitment["env"] = "prod".into();
    refused("env-word", &c, 4, "env_not_sandbox_or_live");
    c.commitment["env"] = Value::Null;
    refused("env-none", &c, 4, "v7_env_missing");
    c.commitment["env"] = 1.into();
    refused("env-type", &c, 4, "env is not a string");
}

#[test]
fn an_altered_gate_v2_is_refused() {
    let good = v7_case("gate_disagrees_route_null");
    let body = unhex(good.commitment["gate_v2"].as_str().unwrap());
    let with = |v: Value| {
        let mut c = v7_case("gate_disagrees_route_null");
        c.commitment["gate_v2"] = v;
        c
    };
    // Each single altered byte is refused: by the decoder, or by the digest the TCT signs.
    // The header bytes the decoder reads name their own rule; every other byte leaves a body that decodes.
    for i in 0..body.len() {
        let mut b = body.clone();
        b[i] ^= 1;
        let rule = match i {
            1 => "gate_v3_status_invalid",
            10 => "gate_v3_on_outage_invalid",
            19 => "seal_prepared_with_action",
            20 => "gate_v3_unit_ref_invalid",
            _ => "commitment_digest_mismatch",
        };
        refused(&format!("gate-{i}"), &with(hex(&b).into()), 4, rule);
    }
    let mut version = body.clone();
    version[0] = 9;
    refused(
        "gate-version",
        &with(hex(&version).into()),
        4,
        "gate_seal_body_unknown_version",
    );
    // The block's payload is opaque, so a body one byte short still decodes and the signed digest refuses it.
    // A body cut inside its header does not decode.
    refused(
        "gate-short",
        &with(hex(&body[..body.len() - 1]).into()),
        4,
        "commitment_digest_mismatch",
    );
    refused("gate-cut", &with(hex(&body[..15]).into()), 4, "gate_");
    refused("gate-none", &with(Value::Null), 4, "v7_gate_v2_missing");
    refused(
        "gate-hex",
        &with("zz".into()),
        4,
        "gate_v2 is not lowercase hex",
    );
    refused(
        "gate-type",
        &with(7.into()),
        4,
        "gate_v2 is not a hex string",
    );
}

/// A Gate seal kind the sealed answer contradicts is refused in a bundle, as it is in a proof. The two shared
/// cases are sealed for exactly this, so the digest and the signature hold.
#[test]
fn a_seal_kind_the_answer_contradicts_is_refused() {
    for (name, rule) in [
        (
            "seal_kind_explore_refused_without_explore",
            "seal_refused_without_explore",
        ),
        (
            "seal_kind_explore_prepared_with_action",
            "seal_prepared_with_action",
        ),
    ] {
        refused(name, &shared_case(name), 4, rule);
    }
}

/// The digest is recomputed over the served fields under the selected version, so an edited field breaks it.
#[test]
fn an_edited_field_breaks_the_selected_digest() {
    for (tag, mut c) in [("v6", v6_case()), ("v7", v7_case("valid"))] {
        c.commitment["authority"] = "someone else".into();
        refused(&format!("edit-{tag}"), &c, 4, "commitment_digest_mismatch");
    }
    // The env is framed by v6.
    let mut c = v6_ungated_case();
    c.commitment["env"] = "sandbox".into();
    refused("edit-v6-env", &c, 4, "commitment_digest_mismatch");
}

#[test]
fn a_statement_of_an_unknown_domain_is_refused() {
    for domain in ["seam-commitment-digest:v9", "x"] {
        let mut c = v7_case("valid");
        let digest = c.bound_digest.clone();
        restate(&mut c, &digest, domain);
        refused("domain", &c, 4, "statement_domain_not_v6");
    }
}

/// A digest signed under one version is never tried under another.
#[test]
fn a_statement_naming_another_version_is_refused() {
    let mut c = v7_case("valid");
    let digest = c.bound_digest.clone();
    restate(&mut c, &digest, "seam-commitment-digest:v6");
    refused("v7-as-v6", &c, 4, "gate_body_v2_outside_v7");
    let mut c = v6_case();
    let digest = c.bound_digest.clone();
    restate(&mut c, &digest, "seam-commitment-digest:v7");
    refused("v6-as-v7", &c, 4, "v7_refuses_gate_body_v1");
    let mut c = v7_case("valid");
    let digest = c.bound_digest.clone();
    restate(&mut c, &digest, "seam-commitment-digest:v8");
    refused("v7-as-v8", &c, 4, "commitment_digest_mismatch");
}

/// The gated v7 case sealed again under v8, with an items digest that lists `critical` and a requester
/// digest.
/// The v7 record [`v8_case`] restates under v8.
const V8_BASE: &str = "gate_disagrees_route_null";

fn v8_case(critical: &[u32]) -> Case {
    v8_case_with(critical, None)
}

/// [`v8_case`], showing the items body `raw`.
fn v8_case_with(critical: &[u32], raw: Option<&[u8]>) -> Case {
    v8_of(v7_case(V8_BASE), critical, raw)
}

fn v8_of(mut c: Case, critical: &[u32], raw: Option<&[u8]>) -> Case {
    let items = raw.map_or([0x11; 32], seam_verify::record_v8::items_hash);
    let requester = [0x22; 32];
    let commitment = parse_commitment(&c.commitment).unwrap();
    let gate = unhex(c.commitment["gate_v2"].as_str().unwrap());
    let out = commitment_digest_v8(&DigestV8 {
        commitment: &commitment,
        explanation_digest: &explanation_digest(&commitment.explanation).unwrap(),
        gate_body: Some(&gate),
        env: c.commitment["env"].as_str(),
        items: SealedDigest {
            hash: &items,
            critical_types: critical,
        },
        requester_hash: &requester,
    })
    .unwrap();
    c.commitment["items"] = json!({"digest": hex(&items), "critical_types": critical});
    if let Some(raw) = raw {
        c.commitment["items"]["raw"] = json!(hex(raw));
    }
    c.commitment["requester"] = json!({"digest": hex(&requester)});
    restate(&mut c, &out.digest, "seam-commitment-digest:v8");
    c.bound_digest = out.digest.to_vec();
    c
}

#[test]
fn a_v8_bundle_verifies_and_is_no_answer_without_its_items() {
    let r = passes("v8", &v8_case(&[]), "v8");
    assert_eq!(r.content_state, Some(ContentState::NotShown));
    assert!(r.requester_not_shown && !r.answer);

    let mut c = v8_case(&[]);
    c.commitment["items"]["digest"] = hex(&[0x12; 32]).into();
    refused("v8-items", &c, 4, "commitment_digest_mismatch");
}

/// A must-understand item type this reader does not know has its own error, apart from every other refusal.
#[test]
fn an_unknown_critical_item_has_its_own_error() {
    match run("v8-unknown", &v8_case(&[0x8384])) {
        Err(BundleError::UnknownItem(_)) => {}
        other => panic!("not the unknown item error: {other:?}"),
    }
}

/// `case` as seamd's REST proof JSON (the `commitment` reader's input): the vector record `name` it was
/// built from, with the case's token and, where it has them, its `items` and `requester` (bytes as
/// integer arrays).
fn rest_proof(name: &str, case: &Case) -> Value {
    let doc = read_json("../conformance/v7/person_decision_records.json");
    let mut p = doc["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name)
        .unwrap()["proof"]
        .clone();
    let c = &case.commitment;
    p["signed_artifact"] = json!(c["signed_artifact"].as_str().unwrap().as_bytes());
    if let Some(gate) = c["gate_v2"].as_str() {
        p["gate_v2"] = json!(unhex(gate));
    }
    let digest = |x: &Value| json!(unhex(x["digest"].as_str().unwrap()));
    if c.get("items").is_some() {
        p["items"] =
            json!({"digest": digest(&c["items"]), "critical_types": c["items"]["critical_types"]});
        if let Some(raw) = c["items"]["raw"].as_str() {
            p["items"]["raw"] = json!(unhex(raw));
        }
    }
    if c.get("requester").is_some() {
        p["requester"] = json!({"digest": digest(&c["requester"])});
    }
    p
}

/// Run the binary on `case`: `bundle DIR` on it written as a bundle, and `commitment FILE` on `proof`
/// (its REST proof JSON), each human and `--json`. Returns (exit code, stdout + stderr) per run, in that
/// order.
fn cli(tag: &str, case: &Case, proof: &Value) -> Vec<(i32, String)> {
    let dir = write_bundle(tag, case);
    let aid = aid_of(&SigningKey::from_bytes(&case.seed));
    let doc = dir.join("proof.json");
    std::fs::write(&doc, proof.to_string()).unwrap();
    let mut out = Vec::new();
    for (cmd, path) in [("bundle", &dir), ("commitment", &doc)] {
        for json in [false, true] {
            let mut args = vec![cmd, path.to_str().unwrap(), "--issuer", &aid];
            if cmd == "commitment" {
                args.extend(["--decision", &case.decision_id]);
            }
            if json {
                args.push("--json");
            }
            let o = std::process::Command::new(env!("CARGO_BIN_EXE_seam-verify"))
                .args(&args)
                .output()
                .unwrap();
            let mut s = String::from_utf8_lossy(&o.stdout).into_owned();
            s.push_str(&String::from_utf8_lossy(&o.stderr));
            out.push((o.status.code().unwrap_or(-1), s));
        }
    }
    std::fs::remove_dir_all(&dir).unwrap();
    out
}

/// audit 185 trap 2: the exit code is the yes or no of v8 SPEC §10 — 0 only for verified AND content
/// `complete`. A record that verifies with its items not shown is no (exit 3), and the printed verdict
/// says so in the spec's words instead of a bare "VERIFIED".
#[test]
fn the_exit_code_is_yes_only_for_verified_and_complete() {
    let complete = v7_case("valid");
    let runs = cli("cli-complete", &complete, &rest_proof("valid", &complete));
    for (i, (code, out)) in runs.into_iter().enumerate() {
        assert_eq!(code, 0, "run {i}: {out}");
        assert!(!out.contains("NOT AN ANSWER"), "run {i}: {out}");
    }
    let v8 = v8_case(&[]);
    let runs = cli("cli-not-shown", &v8, &rest_proof(V8_BASE, &v8));
    for (i, (code, out)) in runs.into_iter().enumerate() {
        assert_eq!(code, 3, "run {i}: {out}");
        if i % 2 == 1 {
            let v: Value = serde_json::from_str(out.trim()).unwrap();
            assert_eq!(
                (&v["verified"], &v["answer"], &v["content_state"]),
                (&json!(true), &json!(false), &json!("not_shown")),
                "run {i}"
            );
        } else {
            assert!(
                out.contains("VERIFIED") && out.contains("NOT AN ANSWER: items present, not shown"),
                "run {i}: {out}"
            );
        }
    }
}

/// audit 185 trap 3: an unknown critical item prints "not verified: unknown item" (v8 SPEC §3.3, §10)
/// with its own exit code, never the banner or the code of a signature failure.
#[test]
fn an_unknown_critical_item_prints_not_verified_unknown_item() {
    let unknown = v8_case(&[0x8384]);
    let runs = cli("cli-unknown", &unknown, &rest_proof(V8_BASE, &unknown));
    for (i, (code, out)) in runs.into_iter().enumerate() {
        assert_eq!(code, 4, "run {i}: {out}");
        assert!(!out.contains("FAILED"), "run {i}: {out}");
        if i % 2 == 1 {
            let v: Value = serde_json::from_str(out.trim()).unwrap();
            assert_eq!(v["verified"], false, "run {i}");
            assert_eq!(v["content_state"], "unknown_item", "run {i}");
            assert_eq!(v["verdict"], "not verified: unknown item", "run {i}");
        } else {
            assert!(out.contains("not verified: unknown item"), "run {i}: {out}");
        }
    }
    // A signature failure is not that: exit 2, and no word of an unknown item.
    let mut forged = v8_case(&[0x8384]);
    let token = forged.commitment["signed_artifact"]
        .as_str()
        .unwrap()
        .to_owned();
    let at = token.len() - 10;
    let flip = if &token[at..=at] == "A" { "B" } else { "A" };
    forged.commitment["signed_artifact"] =
        format!("{}{flip}{}", &token[..at], &token[at + 1..]).into();
    let runs = cli("cli-forged", &forged, &rest_proof(V8_BASE, &forged));
    for (i, (code, out)) in runs.into_iter().enumerate() {
        assert_eq!(code, 2, "run {i}: {out}");
        assert!(!out.contains("unknown item"), "run {i}: {out}");
    }
}

/// A decided amount is printed as the caller stated it. One in a currency this build does not know prints
/// "not verified: this reader can't read the amount" with exit 4, never the banner of a failure.
#[test]
fn a_decided_amount_is_shown_and_an_unknown_currency_is_not_a_failure() {
    let doc = read_json("../conformance/v8/amount-vectors.json");
    let body = |name: &str| {
        let all = doc["items"].as_array().unwrap();
        unhex(
            all.iter().find(|c| c["name"] == name).unwrap()["body"]
                .as_str()
                .unwrap(),
        )
    };
    for (name, want, said) in [
        ("euros", 0, ["1250.00 EUR", "\"number\":\"125000\""]),
        ("no_amount", 0, ["no amount", "\"amount\":null"]),
        (
            "currency_for_tests",
            4,
            [
                "not verified: this reader can't read the amount",
                "amount_currency_unknown",
            ],
        ),
    ] {
        let c = v8_case_with(&[], Some(&body(name)));
        let runs = cli(&format!("cli-{name}"), &c, &rest_proof(V8_BASE, &c));
        for (i, (code, out)) in runs.into_iter().enumerate() {
            assert_eq!(code, want, "{name}, run {i}: {out}");
            assert!(out.contains(said[i % 2]), "{name}, run {i}: {out}");
            assert!(!out.contains("FAILED"), "{name}, run {i}: {out}");
        }
    }
}

/// A person decided while the model was out: both readers rebuild that decision from the body's own case, and
/// show the outage as the server's statement, never as `person_decided`.
#[test]
fn a_decision_in_an_outage_is_shown_as_the_servers_statement() {
    let mut base = v7_case("valid");
    let gate = unhex(base.commitment["gate_v2"].as_str().unwrap());
    let gate = seam_verify::gate_v3::GateSealBody::decode(&gate).unwrap();
    let case_digest = seam_verify::gate_answer::facts_of(&gate)
        .unwrap()
        .inputs_hash;
    let mut body = vec![4, 7, 2];
    for n in [1_000u64, 2_000, 1_500, 41] {
        body.extend_from_slice(&n.to_be_bytes());
    }
    body.extend_from_slice(&[0x33; 32]);
    body.extend_from_slice(&case_digest);
    body.extend_from_slice(&[0; 32]);
    body.extend_from_slice(b"\x06refund");
    base.commitment["gate_v2"] = hex(&body).into();
    let doc = read_json("../conformance/v8/amount-vectors.json");
    let items = doc["items"].as_array().unwrap();
    let euros = items.iter().find(|c| c["name"] == "euros").unwrap();
    let c = v8_of(base, &[], Some(&unhex(euros["body"].as_str().unwrap())));
    let runs = cli("cli-outage", &c, &rest_proof("valid", &c));
    for (i, (code, out)) in runs.into_iter().enumerate() {
        assert_eq!(code, 0, "run {i}: {out}");
        assert!(out.contains("person_decided_in_outage"), "run {i}: {out}");
        if i % 2 == 1 {
            let v: Value = serde_json::from_str(out.trim()).unwrap();
            assert_eq!(v["outage"]["stated_by"], "server", "run {i}");
            assert_eq!(v["outage"]["case_digest"], hex(&case_digest), "run {i}");
            assert_eq!(v["stamp"], "look_elsewhere", "run {i}");
        } else {
            assert!(out.contains("the server states that the model was out (no connection)"));
            assert!(out.contains("case and event: not available"), "{out}");
        }
    }
}

/// `doc` as text with member `key` of the object at `pointer` written twice (same value both times).
fn doubled(doc: &Value, pointer: &str, key: &str) -> String {
    let mut d = doc.clone();
    let obj = d.pointer_mut(pointer).unwrap().as_object_mut().unwrap();
    let v = obj.remove(key).unwrap_or_else(|| panic!("{pointer}/{key}"));
    obj.insert("__doubled__".into(), json!(0));
    let member = format!("{}:{}", json!(key), v);
    let text = d.to_string();
    assert_eq!(text.matches("\"__doubled__\":0").count(), 1);
    text.replace("\"__doubled__\":0", &format!("{member},{member}"))
}

/// audit 185 trap 6: a member written twice is refused at every depth of `commitment.json`, in the
/// bundle and in the `commitment` reader alike — also in a document without `items` or `requester`.
#[test]
fn a_member_written_twice_is_refused_at_every_depth() {
    use seam_verify::proof::{verify_commitment_document, ProofError};
    let v7 = v7_case("valid");
    let v8 = v8_case(&[]);
    assert!(v7.commitment.get("items").is_none() && v7.commitment.get("requester").is_none());
    let cases = [
        ("top", &v7, "valid", "", "id"),
        ("entry", &v7, "valid", "/explanation/0", "kind"),
        (
            "voter",
            &v7,
            "valid",
            "/explanation/0/voter_verification",
            "method",
        ),
        ("items", &v8, V8_BASE, "/items", "digest"),
        ("requester", &v8, V8_BASE, "/requester", "digest"),
    ];
    for (tag, case, name, pointer, key) in cases {
        let aid = aid_of(&SigningKey::from_bytes(&case.seed));
        // The `commitment` reader, on the REST proof and on it wrapped as `{"commitment": …}`.
        let proof = rest_proof(name, case);
        for doc in [proof.clone(), json!({"commitment": proof})] {
            let at = if doc.get("commitment").is_some() {
                format!("/commitment{pointer}")
            } else {
                pointer.to_owned()
            };
            match verify_commitment_document(&doubled(&doc, &at, key), &aid, None, None, NOW) {
                Err(ProofError::Usage(m)) => assert!(m.contains("duplicate key"), "{tag}: {m}"),
                other => panic!("{tag}: not refused: {:?}", other.map(|_| ())),
            }
        }
        let text = doubled(&case.commitment, pointer, key);
        // The bundle with this text as its commitment.json, the manifest's digest kept true to it.
        let dir = write_bundle(&format!("dup-{tag}"), case);
        std::fs::write(dir.join("commitment.json"), &text).unwrap();
        let mpath = dir.join("manifest.json");
        let mut m: Value = serde_json::from_slice(&std::fs::read(&mpath).unwrap()).unwrap();
        m["files"]["commitment.json"] =
            json!({"sha256": hex(&Sha256::digest(text.as_bytes())), "bytes": text.len()});
        std::fs::write(&mpath, m.to_string()).unwrap();
        let out = verify_bundle(&dir, &aid, NOW);
        std::fs::remove_dir_all(&dir).unwrap();
        match out {
            Err(BundleError::Failed { message, .. }) => {
                assert!(message.contains("duplicate key"), "{tag}: {message}")
            }
            other => panic!("{tag}: not refused: {other:?}"),
        }
    }
}

#[test]
fn a_gate_body_of_the_wrong_generation_is_refused() {
    let v1 = v6_case().commitment["gate"].clone();
    let v2 = v7_case("valid").commitment["gate_v2"].clone();
    let mut both = v7_case("valid");
    both.commitment["gate"] = v1.clone();
    refused("both", &both, 4, "gate_v1_and_v2");
    let mut v6 = v6_case();
    v6.commitment["gate"] = Value::Null;
    v6.commitment["gate_v2"] = v2.clone();
    refused("v2-on-v6", &v6, 4, "gate_body_v2_outside_v7");
    // v5 frames none of the three: each is refused, never ignored.
    for (k, v, rule) in [
        ("gate", v1, "v5_refuses_gate_block"),
        ("gate_v2", v2, "gate_body_v2_outside_v7"),
        ("env", "live".into(), "v5_refuses_governing_body_v2"),
    ] {
        let mut c = v5_case();
        c.commitment[k] = v;
        refused(&format!("v5-{k}"), &c, 4, rule);
    }
}

/// With no TCT nothing selects a version: v5 only, and nothing v5 does not frame.
#[test]
fn a_bundle_without_a_tct_carries_no_gate_or_env() {
    for (k, v) in [
        ("gate", v6_case().commitment["gate"].clone()),
        ("gate_v2", v7_case("valid").commitment["gate_v2"].clone()),
        ("env", "live".into()),
    ] {
        let mut c = v5_case();
        c.commitment["signed_artifact"] = "".into();
        c.commitment[k] = v;
        refused(&format!("no-tct-{k}"), &c, 4, "needs its TCT");
    }
    let mut c = v5_case();
    c.commitment["signed_artifact"] = "".into();
    let r = run("no-tct", &c).unwrap();
    assert_eq!(r.tct_verified, Some(false));
}

/// The binding names the selected version's digest, and no other.
#[test]
fn the_binding_must_name_the_selected_digest() {
    for (tag, mut c) in [("v6", v6_case()), ("v7", v7_case("valid"))] {
        c.bound_digest[0] ^= 1;
        refused(
            &format!("binding-{tag}"),
            &c,
            5,
            "binding.json: it binds a different Commitment than commitment.json",
        );
    }
}

/// The TCT seals the chained record: another seal time in the chain is refused.
#[test]
fn a_v7_seal_of_another_record_is_refused() {
    let mut c = v7_case("valid");
    c.sealed_at += 1;
    refused("sealed-at", &c, 4, "chained record's seal");
    // The control: re-minted for that time, the same bundle verifies.
    let (id, at) = (c.decision_id.clone(), i64::try_from(c.sealed_at).unwrap());
    let token = remint_with(
        c.commitment["signed_artifact"].as_str().unwrap(),
        V7_SEED,
        |claims| claims["jti"] = tct_jti(&id, at).unwrap().into(),
    );
    c.commitment["signed_artifact"] = token.into();
    passes("sealed-at-control", &c, "v7");
}

/// Malformed tokens and Gate bodies refuse, and none panics.
#[test]
fn malformed_input_refuses_without_a_panic() {
    for (t, rule) in [
        ("x", "tct_not_compact_jws"),
        ("..", "tct_not_compact_jws"),
        ("a.b.c", "tct_segment_not_base64url"),
        ("\u{e9}.e30.e30", "tct_segment_not_base64url"),
        ("eyJ9.e30.", "tct_not_compact_jws"),
    ] {
        let mut c = v7_case("valid");
        c.commitment["signed_artifact"] = t.into();
        refused("token", &c, 4, rule);
    }
    for (g, v2_rule, v1_rule) in [
        ("", "gate_seal_body_unknown_version", "gate_body_empty"),
        (
            "0",
            "gate_v2 is not lowercase hex",
            "gate is not lowercase hex",
        ),
        ("03", "gate_v3_truncated", "gate_body_unknown_version"),
        (
            "\u{e9}\u{e9}",
            "gate_v2 is not lowercase hex",
            "gate is not lowercase hex",
        ),
        (
            "01",
            "gate_seal_body_unknown_version",
            "gate_body_truncated",
        ),
    ] {
        let mut c = v7_case("valid");
        c.commitment["gate_v2"] = g.into();
        refused("gate", &c, 4, v2_rule);
        let mut c = v6_case();
        c.commitment["gate"] = g.into();
        refused("gate-v1", &c, 4, v1_rule);
    }
}

/// A bundle writes `selection` as the block's bytes in lowercase hex. The proof's object form is refused here,
/// as the hex form is refused in a proof.
#[test]
fn a_selection_is_read_from_lowercase_hex() {
    let hex_form = shared_case("selection_as_hex");
    let r = passes("selection-hex", &hex_form, "v7");
    assert!(r.selection.is_some());
    let block = hex_form.commitment["selection"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut upper = shared_case("selection_as_hex");
    upper.commitment["selection"] = block.to_uppercase().into();
    refused(
        "selection-upper",
        &upper,
        4,
        "'selection' is not a non-empty, even-length lowercase hex string",
    );
    refused(
        "selection-object",
        &shared_case("selection_object"),
        4,
        "'selection' is not a string or null",
    );
}

/// A v8 bundle of a session that stated a case and a unit: the shared selection record with the digest of
/// `stated` behind the block's body, and every vote signed for `signed_for`.
fn stated_selection_case(stated: &[u8; 32], signed_for: Option<&[u8; 32]>) -> Case {
    let mut case = shared_case("selection_as_hex");
    let (block, _) = parse_selection(&case.commitment).unwrap().unwrap();
    let entries = parse_commitment(&case.commitment).unwrap().explanation;
    for (i, e) in entries.iter().enumerate() {
        let Some(r) = &e.voter_verification else {
            continue;
        };
        let option = entries
            .iter()
            .find(|p| p.kind == "proposal" && p.proposal_id == e.proposal_id)
            .unwrap();
        let content = vote_content_digest(
            "macp.mode.decision.v1",
            &e.proposal_id,
            &option.value,
            &block
                .participants
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            &block
                .on_behalf_of
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            &block.context,
            &[],
            Some(VotePolicy {
                policy_version: &block.policy_version,
                rules_digest: &block.rules_digest,
            }),
            signed_for,
        )
        .unwrap();
        let key = SigningKey::from_bytes(&Sha256::digest(e.participant.as_bytes()).into());
        let aid = aid_of(&key);
        let target = Target {
            issuer: &r.issuer,
            audience: &r.audience,
            tenant: &r.tenant,
            namespace: &r.namespace,
            session_id: &r.session_id,
            opened_at_millis: r.opened_at_millis,
        };
        let entry = entry_bytes(e);
        let input = signed_input(
            &target,
            &aid,
            &content,
            r.issued_at_ms,
            r.expires_at_ms,
            &entry,
        );
        let record = &mut case.commitment["explanation"][i]["voter_verification"];
        record["principal"] = aid.into();
        record["content_digest"] = json!(content.to_vec());
        record["signature"] = json!(key.sign(&input).to_bytes().to_vec());
    }
    let body = case.commitment["selection"].as_str().unwrap();
    case.commitment["selection"] = format!("{body}{:016x}{}", stated.len(), hex(stated)).into();
    v8_of(case, &[], None)
}

/// A session that stated a case or a unit: `selection` is `body ‖ F(statement_digest)`, and every vote counts
/// only for what that digest names.
#[test]
fn a_selection_of_layout_2_is_read_and_its_votes_are_checked_for_the_stated_case() {
    let unit = Some(StatedUnit::BusinessEvent("evt-42"));
    let of = |case: &str| vote_statement_digest(Some(("rates", case.as_bytes())), unit).unwrap();
    let (a, b) = (of(r#"{"pct":7}"#), of(r#"{"pct":9}"#));

    let r = passes(
        "selection-stated",
        &stated_selection_case(&a, Some(&a)),
        "v8",
    );
    assert_eq!(r.selection.unwrap().winner_proposal_id, "p2");

    for (tag, signed_for) in [("another-case", Some(&b)), ("no-case", None)] {
        refused(
            tag,
            &stated_selection_case(&a, signed_for),
            4,
            "selection_content_link_mismatch",
        );
    }
    // The digest is sealed: another one behind the same body is another commitment.
    let mut swapped = stated_selection_case(&a, Some(&a));
    let s = swapped.commitment["selection"].as_str().unwrap();
    swapped.commitment["selection"] = s.replace(&hex(&a), &hex(&b)).into();
    refused("swapped", &swapped, 4, "commitment_digest_mismatch");
}

// ----- the runtime's own bundle -------------------------------------------------------------------

/// The `binding.json` issuer of the runtime's fixture (`gated_v7_bundle.issuer` beside it).
const RUNTIME_ISSUER: &str = "aid:pubkey:6kpsY-KcUgq-9VB7Ey7F-ZVHdq6-vnuSQh7qaRRG0iw";

/// The runtime's bundle with `commitment.json` rewritten by `edit` and listed again in the manifest.
fn runtime_bundle(tag: &str, edit: impl FnOnce(&mut Value)) -> Result<BundleReport, BundleError> {
    let from = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/evidence-bundle/gated-v7");
    let dir = std::env::temp_dir().join(format!("seam-gated-v7-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    for f in std::fs::read_dir(&from).unwrap() {
        let f = f.unwrap();
        std::fs::copy(f.path(), dir.join(f.file_name())).unwrap();
    }
    let read = |n: &str| -> Value {
        serde_json::from_slice(&std::fs::read(dir.join(n)).unwrap()).unwrap()
    };
    let mut c = read("commitment.json");
    edit(&mut c);
    let body = serde_json::to_vec(&c).unwrap();
    std::fs::write(dir.join("commitment.json"), &body).unwrap();
    let mut m = read("manifest.json");
    m["files"]["commitment.json"] =
        json!({"sha256": hex(&Sha256::digest(&body)), "bytes": body.len()});
    std::fs::write(dir.join("manifest.json"), serde_json::to_vec(&m).unwrap()).unwrap();
    let out = verify_bundle(&dir, RUNTIME_ISSUER, NOW);
    std::fs::remove_dir_all(&dir).unwrap();
    out
}

#[test]
fn the_runtime_s_gated_bundle_verifies() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/evidence-bundle/gated-v7");
    let r = verify_bundle(&dir, RUNTIME_ISSUER, NOW).unwrap();
    assert_eq!(r.tct_verified, Some(true));
    assert!(
        r.checks
            .iter()
            .any(|c| c.contains("binds its seam-commitment-digest:v7")),
        "{:?}",
        r.checks
    );
    // The rewrite alone changes nothing, so each refusal below is its edit's.
    runtime_bundle("same", |_| {}).unwrap();
}

#[test]
fn the_runtime_s_gated_bundle_altered_is_refused() {
    type Edit = fn(&mut Value);
    let rows: [(&str, Edit, &str); 3] = [
        (
            "flip",
            |c| {
                let mut h = c["gate_v2"].as_str().unwrap().to_owned();
                let last = h.pop().unwrap();
                h.push(if last == '0' { '1' } else { '0' });
                c["gate_v2"] = h.into();
            },
            "commitment_digest_mismatch",
        ),
        ("env", |c| c["env"] = "sandbox".into(), "is not the chain's"),
        (
            "no-gate",
            |c| {
                c.as_object_mut().unwrap().remove("gate_v2");
            },
            "v7_gate_v2_missing",
        ),
    ];
    for (tag, edit, needle) in rows {
        match runtime_bundle(tag, edit) {
            Err(BundleError::Failed { step: 4, message }) => {
                assert!(message.contains(needle), "{tag}: {message}");
            }
            other => panic!("{tag}: not refused at step 4: {other:?}"),
        }
    }
}

/// audit 188 F1: a v8 commitment that carries `gate_digest_v2` in place of its Gate body is refused —
/// slot 10 is only ever the digest of a body this reader decoded and checked — in a bundle and in the REST
/// proof JSON alike.
#[test]
fn a_gate_digest_without_its_body_is_refused() {
    let mut c = v8_case(&[]);
    let gate = unhex(c.commitment["gate_v2"].as_str().unwrap());
    let gd = seam_verify::gate::gate_digest_v2(&gate);
    c.commitment.as_object_mut().unwrap().remove("gate_v2");
    c.commitment["gate_digest_v2"] = hex(&gd).into();
    let mut p = rest_proof(V8_BASE, &c);
    p.as_object_mut().unwrap().remove("gate_v2");
    p["gate_digest_v2"] = json!(gd.to_vec());
    // Rust takes no caller-set gate digest: the member frames nothing, slot 10 stays "no Gate", and the
    // token's v8 digest (which framed the body) no longer matches.
    refused("f1", &c, 4, "commitment_digest_mismatch");
    for (i, (code, out)) in cli("f1-cli", &c, &p).into_iter().enumerate() {
        assert_eq!(code, 2, "run {i}: {out}");
        assert!(out.contains("commitment_digest_mismatch"), "run {i}: {out}");
    }
}

/// audit 188 F2: `items` (its hash and `critical_types`) or `requester` on a v5, v6 or v7 token is
/// refused, never dropped: those versions frame none of them. The token states the true v7 digest of
/// the same commitment, so the v8 field is the only defect.
#[test]
fn a_v8_field_under_an_older_version_is_refused() {
    let v7_digest = v7_case(V8_BASE).bound_digest;
    for k in ["items", "requester"] {
        let mut c = v8_case(&[0x8001]);
        let other = if k == "items" { "requester" } else { "items" };
        c.commitment.as_object_mut().unwrap().remove(other);
        restate(&mut c, &v7_digest, "seam-commitment-digest:v7");
        c.bound_digest = v7_digest.clone();
        refused(&format!("f2-{k}"), &c, 4, "public_field_needs_v8");
        let p = rest_proof(V8_BASE, &c);
        for (i, (code, out)) in cli(&format!("f2-cli-{k}"), &c, &p).into_iter().enumerate() {
            assert_eq!(code, 2, "{k} run {i}: {out}");
            assert!(out.contains("public_field_needs_v8"), "{k} run {i}: {out}");
        }
    }
}
