//! `bundle` over commitment digests v6 and v7: the TCT's statement selects the version, and only that
//! version's digest is recomputed.
//!
//! The runtime commits no v6 or v7 evidence bundle, so each one here is assembled around a signed vector:
//! `conformance/v7/person_decision_records.json` (issuer seed `[81; 32]`) for v7, and the `minimal` fixture's
//! Commitment with the Gate body of `conformance/commitment_digest_v6_signed_vector.json` for v6 (issuer seed
//! `[7; 32]`). The chain window, the anchor and the binding around it are signed here with the same published
//! test seeds.

use std::path::{Path, PathBuf};

use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use seam_verify::bundle::{evidence_binding_digest, verify_bundle, BundleError, BundleReport};
use seam_verify::commitment::{
    commitment_digest_under, decode_commitment_trailers, explanation_digest, tct_jti,
    CommitmentDigestVersion,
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
    let manifest = json!({
        "format": "seam-evidence-bundle.v2", "scope": "decision", "decision_id": id, "tenant": tenant,
        "exported_at": bound_at,
        "issuer": {"aid": aid, "ed25519_public_key": hex(k.verifying_key().as_bytes()), "pin": ""},
        "inclusion": {
            "decision_offset": 4, "record_checksum": std64(&c1), "record_digest": std64(&d1),
            "leaf_index": 0, "leaf_count": 0, "inclusion_path": [], "chain_index": 3,
            "batch_boundary": null, "anchor_offset": 3, "anchor_attested_len": 2,
            "window_events": 3, "window_links": 3, "window_attestations": 2,
        },
        "files": files, "disclosed": ["commitment", "binding"], "withheld": [], "verify": [],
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
    // The bundle writes u64s as numbers and every byte field, an empty one too.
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
    Case {
        seed: V7_SEED,
        decision_id: doc["decision_id"].as_str().unwrap().into(),
        tenant: "acme".into(),
        sealed_at: doc["seal_ms"].as_u64().unwrap(),
        commitment: c,
        bound_digest: stated_digest(&token),
    }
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
    assert_eq!(seen, 13);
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
    for i in 0..body.len() {
        let mut b = body.clone();
        b[i] ^= 1;
        refused(
            &format!("gate-{i}"),
            &with(hex(&b).into()),
            4,
            "commitment.json: ",
        );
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
    refused("gate-hex", &with("zz".into()), 4, "gate_v2 is not hex");
    refused(
        "gate-type",
        &with(7.into()),
        4,
        "gate_v2 is not a hex string",
    );
}

/// The digest is recomputed over the served fields under the selected version, so an edited field breaks it.
/// A Gate seal kind the sealed answer contradicts is refused in a bundle, as it is in a proof. The two shared
/// cases are sealed for exactly this, so the digest and the signature hold.
#[test]
fn a_seal_kind_the_answer_contradicts_is_refused() {
    let doc = read_json("../conformance/v7/commitment_proof_cases.json");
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
        let shared = doc["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == name)
            .unwrap();
        let mut case = v7_case(shared["record"].as_str().unwrap());
        for (k, v) in shared["set"].as_object().unwrap() {
            case.commitment[k.as_str()] = match v {
                Value::Array(_) if k == "signed_artifact" => {
                    String::from_utf8(bytes(v)).unwrap().into()
                }
                Value::Array(_) => hex(&bytes(v)).into(),
                other => other.clone(),
            };
        }
        case.bound_digest = stated_digest(case.commitment["signed_artifact"].as_str().unwrap());
        refused(name, &case, 4, rule);
    }
}

#[test]
fn an_edited_field_breaks_the_selected_digest() {
    for (tag, mut c) in [("v6", v6_case()), ("v7", v7_case("valid"))] {
        c.commitment["authority"] = "someone else".into();
        refused(
            &format!("edit-{tag}"),
            &c,
            4,
            "commitment.json: the TCT does not verify",
        );
    }
    // The env is framed by v6.
    let mut c = v6_ungated_case();
    c.commitment["env"] = "sandbox".into();
    refused(
        "edit-v6-env",
        &c,
        4,
        "commitment.json: the TCT does not verify",
    );
}

#[test]
fn a_statement_of_an_unknown_domain_is_refused() {
    for domain in [
        "seam-commitment-digest:v8",
        "seam-commitment-digest:v9",
        "x",
    ] {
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
    for (k, v) in [("gate", v1), ("gate_v2", v2), ("env", "live".into())] {
        let mut c = v5_case();
        c.commitment[k] = v;
        refused(&format!("v5-{k}"), &c, 4, "commitment.json: ");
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
    for t in ["x", "..", "a.b.c", "\u{e9}.e30.e30", "eyJ9.e30."] {
        let mut c = v7_case("valid");
        c.commitment["signed_artifact"] = t.into();
        refused("token", &c, 4, "commitment.json: ");
    }
    for g in ["", "0", "03", "\u{e9}\u{e9}", "01"] {
        let mut c = v7_case("valid");
        c.commitment["gate_v2"] = g.into();
        refused("gate", &c, 4, "commitment.json: ");
        let mut c = v6_case();
        c.commitment["gate"] = g.into();
        refused("gate-v1", &c, 4, "commitment.json: ");
    }
}
