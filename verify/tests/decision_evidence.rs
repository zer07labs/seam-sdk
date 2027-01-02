//! `decision --evidence`: the signed settings beside one decision and the model's answer under the keys in them.
//!
//! Every example is made here, with keys of this test: the answer is one of `../conformance/answer-v4/vectors.json` with the
//! hash of the settings below put in and signed again; the record around it, its token, the archive's statement and the three
//! settings documents are written and signed by this file.

use std::collections::BTreeSet;
use std::process::Command;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ed25519_dalek::{Signer, SigningKey};
use seam_verify::commitment::{jwk_thumbprint, tct_jti};
use seam_verify::decision_file::{check, check_with_evidence, Pins, Report};
use seam_verify::evidence::Evidence;
use seam_verify::record_v7::{commitment_digest_v7_record, seal_key_cert_ref, RecordV7};
use seam_verify::stage_b::{
    record_body_aad, ChainEnv, ChainKey, DecisionIdV2, EntryEnvelope, EntryKind,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const TENANT: &str = "tenant_01";
const FLOW: &str = "refunds";
/// The attempt that the vectors' answers are about.
const DECISION: &str = "dec:tenant_01:refunds:l:019b6b1c-6b00-7d10-8f00-000000000001";
const ANSWERED_AT_MS: u64 = 1_798_700_000_000;
const SEALED_AT_MS: u64 = ANSWERED_AT_MS + 1_000;
const NOW: u64 = 1_798_800_000;

fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}
fn public(k: &SigningKey) -> [u8; 32] {
    k.verifying_key().to_bytes()
}
// One key for each role.
fn issuer() -> SigningKey {
    key(1)
}
fn sealer() -> SigningKey {
    key(2)
}
fn archive() -> SigningKey {
    key(3)
}
fn settings() -> SigningKey {
    key(4)
}
fn answers() -> SigningKey {
    key(5)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn unhex(s: &str) -> Vec<u8> {
    let byte = |i| u8::from_str_radix(&s[i..i + 2], 16).unwrap();
    (0..s.len()).step_by(2).map(byte).collect()
}
fn sha(b: impl AsRef<[u8]>) -> [u8; 32] {
    Sha256::digest(b).into()
}
fn named(b: &[u8; 32]) -> String {
    format!("sha256:{}", hex(b))
}
fn framed(b: &[u8]) -> Vec<u8> {
    [&(b.len() as u32).to_le_bytes()[..], b].concat()
}
fn v_bytes(b: &[u8]) -> Vec<u8> {
    let (mut n, mut out) = (b.len(), Vec::new());
    while n >= 0x80 {
        out.push(n as u8 | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
    [&out, b].concat()
}
fn key_id(k: &SigningKey) -> String {
    format!("ed25519:{}", &hex(&sha(public(k)))[..16])
}

// ----- the answer ------------------------------------------------------------------------------------

fn replace(bytes: &mut [u8], old: &[u8], new: &[u8]) {
    let at = bytes.windows(old.len()).position(|w| w == old).unwrap();
    bytes[at..at + old.len()].copy_from_slice(new);
}

/// The vector `name` under these settings (and this certificate), signed by `by` under the key id of `id_of`.
fn answer(
    name: &str,
    settings: &[u8; 32],
    certificate: Option<&[u8; 32]>,
    by: &SigningKey,
    id_of: &SigningKey,
) -> Vec<u8> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../conformance/answer-v4/vectors.json"
    );
    let all: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let list = all["answers"].as_array().unwrap();
    let v = list.iter().find(|v| v["name"] == name).unwrap();
    let mut text = v["full"]["answer_jcs"].as_str().unwrap().to_owned();
    let mut compact = unhex(v["compact"].as_str().unwrap());
    let said: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(
        (&said["attempt_id"], &said["answered_at_ms"]),
        (&json!(DECISION), &json!(ANSWERED_AT_MS))
    );
    let anchor = &v["full"]["anchor"];
    assert_eq!(anchor["path"], json!([]), "a batch of one answer");
    let mut put = |old: &Value, new: &[u8; 32]| {
        let old = old.as_str().unwrap();
        text = text.replace(old, &named(new));
        replace(&mut compact, &unhex(&old["sha256:".len()..]), new);
    };
    put(&said["config"]["doc_sha256"], settings);
    if let Some(c) = certificate {
        put(&said["certificate_id"], c);
    }
    let signed_at = v["full"]["signature"]["signed_at_ms"].as_u64().unwrap();
    let message = [
        &b"decision-api-gate-response.v4\n"[..],
        &sha(&text),
        &[1],
        &signed_at.to_be_bytes(),
    ]
    .concat();
    compact.truncate(compact.len() - 72);
    compact.extend(&sha(public(id_of))[..8]);
    compact.extend(by.sign(&message).to_bytes());
    compact
}

/// A Gate body version 2 with this block, or one that says the model gave none.
fn gate_body(answer: Option<&[u8]>) -> Vec<u8> {
    let head = |status| {
        let mut b = vec![2, status];
        b.extend(2_000u64.to_be_bytes());
        b.push(2);
        b.extend((ANSWERED_AT_MS - 100).to_be_bytes());
        b
    };
    match answer {
        Some(a) => [&head(1)[..], &[4], a].concat(),
        None => [&head(2)[..], &[1], &ANSWERED_AT_MS.to_be_bytes()].concat(),
    }
}

// ----- the decision file -----------------------------------------------------------------------------

/// A record version 7 and the token in it, if any: `(payload, signature, offset of the certificate, its reference)`.
fn record(
    gate: Option<&[u8]>,
    governing: &[u8; 32],
    token: Option<(&str, &[u8], usize, &[u8; 32])>,
) -> Vec<u8> {
    let mut o = vec![7, 0];
    for text in ["c-1", "approve", "policy", "aitp"] {
        o.extend(v_bytes(text.as_bytes()));
    }
    o.push(0);
    o.extend(v_bytes(b"verified"));
    o.push(0);
    match token {
        None => o.push(0),
        Some((stored, sig, at, cert)) => {
            o.extend([1, 1, 1]);
            let mut n = at;
            while n >= 0x80 {
                o.push(n as u8 | 0x80);
                n >>= 7;
            }
            o.push(n as u8);
            o.extend(cert);
            o.extend(v_bytes(stored.as_bytes()));
            o.extend(sig);
        }
    }
    o.extend(v_bytes(b"agent-1"));
    o.push(0); // no explanation
    o.push(0); // no wire bytes
    if let Some(g) = gate {
        o.push(5);
        o.extend(v_bytes(g));
    }
    o.push(6);
    o.extend(v_bytes(&[&[2][..], governing, &[0]].concat()));
    o
}

fn aid(k: &SigningKey) -> String {
    format!("aid:pubkey:{}", B64.encode(public(k)))
}

/// The decision file of one record, sealed, certified and archived.
fn decision_file(gate: Option<&[u8]>, governing: &[u8; 32]) -> Vec<u8> {
    let bare = RecordV7::decode(&record(gate, governing, None), &|_| None).unwrap();
    let digest = commitment_digest_v7_record(&bare, Some("live")).unwrap();
    let cert = [
        framed(b"seam.seal-key-cert.v1"),
        framed(&public(&sealer())),
        (SEALED_AT_MS - 1_000).to_le_bytes().to_vec(),
        (SEALED_AT_MS + 60_000).to_le_bytes().to_vec(),
        framed(aid(&issuer()).as_bytes()),
    ]
    .concat();
    let cert_sig = issuer().sign(&sha(&cert)).to_bytes();
    let member = json!({"cert": B64.encode(&cert), "sig": B64.encode(cert_sig)}).to_string();
    let (me, iat) = (aid(&sealer()), SEALED_AT_MS / 1000);
    let claims = json!({
        "aud": me, "iss": me, "sub": me, "ver": "aitp/0.3", "iat": iat, "exp": iat + 1_000_000_000,
        "cnf": {"jkt": jwk_thumbprint(&public(&sealer()))},
        "grants": ["aitp.attestation"],
        "jti": tct_jti(DECISION, SEALED_AT_MS as i64).unwrap(),
        "ext": {
            "com.zer07labs.seam": {
                "type": "seam:commitment", "commitment_digest": hex(&digest),
                "commitment_digest_domain": "seam-commitment-digest:v7",
            },
            "com.zer07labs.seam.seal-key-cert": serde_json::from_str::<Value>(&member).unwrap(),
        },
    })
    .to_string();
    let head = B64.encode(r#"{"alg":"EdDSA","typ":"aitp-tct+jwt"}"#);
    let sig = sealer().sign(format!("{head}.{}", B64.encode(&claims)).as_bytes());
    let at = claims.find(&member).unwrap();
    let stored = claims.replace(&member, "");
    let plain = record(
        gate,
        governing,
        Some((&stored, &sig.to_bytes(), at, &seal_key_cert_ref(&cert))),
    );

    let day = DecisionIdV2::parse(DECISION).unwrap().session().id_day();
    let header = [
        &[2][..],
        &day.to_be_bytes(),
        &SEALED_AT_MS.to_be_bytes(),
        &[7; 32],
        &framed(DECISION.as_bytes()),
        &framed(b"key-1"),
        &[0; 5],
    ]
    .concat();
    let record_key = [9u8; 32];
    let sealed = XChaCha20Poly1305::new(&record_key.into())
        .encrypt(
            XNonce::from_slice(&[8; 24]),
            Payload {
                msg: &zstd::bulk::compress(&plain, 3).unwrap(),
                aad: &record_body_aad(&header).unwrap(),
            },
        )
        .unwrap();
    let body = [&[1][..], &[8; 24], &sealed].concat();
    let entry = EntryEnvelope {
        kind: EntryKind::Record,
        chain: ChainKey::new(TENANT, FLOW, ChainEnv::Live, 0, 0).unwrap(),
        flow_seq: 5,
        payload: [header, framed(&body)].concat(),
    }
    .encode();

    let leaf = sha([&b"\x00seam.raft.archive.leaf.v1"[..], &sha(&entry)].concat());
    let batch = [
        &b"seam.raft.archive.batch.v1"[..],
        &leaf,
        &1u64.to_be_bytes(),
    ]
    .concat();
    let mut statement = vec![1];
    for text in ["cell-a", TENANT, FLOW] {
        statement.extend(framed(text.as_bytes()));
    }
    statement.extend([&[2][..], &[0; 8]].concat()); // live, version 0, stripe 0
    statement.extend([5u64.to_be_bytes(), 5u64.to_be_bytes()].concat());
    statement.extend([[0; 32], [1; 32], [0; 32], sha(batch), public(&archive())].concat());
    let signed = [&b"seam.raft.archive.statement.v1\n"[..], &statement].concat();
    statement.extend(archive().sign(&signed).to_bytes());

    let file = json!({
        "entry": hex(&entry), "format": "seam.decision-file.v1", "path": [], "record_key": hex(&record_key),
        "seal_key_cert": hex(&[&[1][..], &framed(&cert), &cert_sig].concat()),
        "stamp": {"form": "none", "why": "not_there"}, "statement": hex(&statement),
    });
    format!("{file}\n").into_bytes()
}

// ----- the evidence ----------------------------------------------------------------------------------

fn document(prefix: &str, bytes: &str) -> Value {
    json!({
        "sha256": hex(&sha(bytes)), "here": true, "bytes": bytes,
        "sig_hex": hex(&settings().sign(format!("{prefix}\n{bytes}").as_bytes()).to_bytes()),
        // What the file says of itself is not used.
        "kind": "anything", "named_by": ["anything"], "pub_key_hex": "00",
    })
}

fn env_settings(domain: &str) -> String {
    json!({"env": "live", "config": {"flows": {FLOW: {"domains": {"other": {}, domain: {}}}}}})
        .to_string()
}

const IN_ENV: &str = "tenant_01\nlive";

struct Pair {
    file: Vec<u8>,
    evidence: Value,
}

/// A decision with its evidence: the documents are the governing one, the settings and the gate policy, in this order.
/// `gate` makes the record's Gate body from the settings' hash.
fn pair(domain: &str, gate: impl Fn(&[u8; 32]) -> Option<Vec<u8>>) -> Pair {
    let policy = json!({"policy": {"domains": {"other": {}}}}).to_string();
    pair_with(domain, &policy, gate)
}

fn pair_with(domain: &str, policy: &str, gate: impl Fn(&[u8; 32]) -> Option<Vec<u8>>) -> Pair {
    let of_env = env_settings(domain);
    let governing = json!({
        "decisions": {"v": 1, "envs": {"live": {
            "revision": 42, "doc_sha256": named(&sha(&of_env)),
            "gate_policies": {FLOW: named(&sha(policy))},
        }}},
        "gate_response": {"v": 1, "envs": {"live": [{
            "key_id": key_id(&answers()), "public_key": B64.encode(public(&answers())),
            "not_before_ms": ANSWERED_AT_MS, "not_after_ms": null,
        }]}},
    })
    .to_string();
    Pair {
        file: decision_file(gate(&sha(&of_env)).as_deref(), &sha(&governing)),
        evidence: json!({
            "format": "seam.evidence.v1", "tenant": TENANT, "decision_id": DECISION,
            "settings": {"check": "signed", "here": true, "documents": [
                document(&format!("seam-config-tenant.v1\n{TENANT}"), &governing),
                document(&format!("seam-config-decisions.v1\n{IN_ENV}"), &of_env),
                document(&format!("seam-gate-policy.v1\n{IN_ENV}"), policy),
            ]},
            "certificate": {"check": "signed", "here": false, "why": "none"},
            "outcomes": {"check": "statement", "here": true, "reports": []},
        }),
    }
}

fn good() -> Pair {
    pair("refund", |s| {
        let a = answer("model_inside_limits", s, None, &answers(), &answers());
        Some(gate_body(Some(&a)))
    })
}

fn pins() -> Pins {
    Pins {
        archive_keys: [public(&archive())].into(),
        issuer: aid(&issuer()),
        tsa_roots: None,
        attachments: None,
    }
}

fn run_with(p: &Pair, key: &SigningKey) -> Report {
    let e = Evidence {
        file: p.evidence.to_string().into_bytes(),
        settings_keys: BTreeSet::from([public(key)]),
    };
    check_with_evidence(&p.file, &pins(), Some(&e), NOW)
}

fn run(p: &Pair) -> Report {
    run_with(p, &settings())
}

#[track_caller]
fn says(r: &Report, code: u8, text: &str) {
    let said = r.to_string();
    assert_eq!(r.exit_code(), code, "{said}");
    assert!(said.contains(text), "{text}: {said}");
    // A failure hides the decision, and what the answer was.
    assert_eq!(said.contains("  decided  "), code != 2, "{said}");
    if code == 2 {
        assert!(!said.contains("  instruction"), "{said}");
    }
}

fn hash_of(p: &Pair, n: usize) -> String {
    let d = &p.evidence["settings"]["documents"][n]["sha256"];
    d.as_str().unwrap().to_owned()
}

// ----- the tests -------------------------------------------------------------------------------------

#[test]
fn a_good_pair_shows_the_answer_as_checked() {
    let p = good();
    let r = run(&p);
    let answer = format!(
        "answer: OK, signed by {} at 2026-12-31 06:53:20 UTC for the domain refund",
        key_id(&answers())
    );
    says(&r, 0, &answer);
    says(&r, 0, "  instruction : approve (by model_limits)");
    says(
        &r,
        0,
        "  model       : approve, probability 0.9375, threshold 0.875",
    );
    says(&r, 0, "  certificate : none named");
    says(&r, 0, "note: the outcomes");
    says(&r, 0, "not that it was correct");
    for n in 0..3 {
        says(&r, 0, &format!("settings {}: OK", hash_of(&p, n)));
    }
}

#[test]
fn without_evidence_nothing_of_it_is_said() {
    let said = check(&good().file, &pins(), NOW).to_string();
    assert!(said.ends_with("RESULT: VERIFIED\n"), "{said}");
    for word in ["evidence", "settings", "answer"] {
        assert!(!said.contains(word), "{word}: {said}");
    }
}

#[test]
fn a_changed_or_wrongly_signed_settings_document_fails_by_its_name() {
    for n in 0..3 {
        let mut p = good();
        let d = &mut p.evidence["settings"]["documents"][n];
        d["bytes"] = d["bytes"].as_str().unwrap().replacen('"', " \"", 1).into();
        let part = format!("FAIL: settings {}: its bytes do not", hash_of(&p, n));
        says(&run(&p), 2, &part);

        // Signed by the right key, but as another document.
        let mut p = good();
        let d = &mut p.evidence["settings"]["documents"][n];
        *d = document(
            "seam-config-other.v1\ntenant_01",
            d["bytes"].as_str().unwrap(),
        );
        let part = format!("FAIL: settings {}: its signature", hash_of(&p, n));
        says(&run(&p), 2, &part);

        // The governing document names the policy: without it nothing does.
        if n < 2 {
            let p = good();
            let part = format!("FAIL: settings {}: its signature", hash_of(&p, n));
            says(&run_with(&p, &key(40)), 2, &part);
        }
    }
    let mut p = good();
    let more = document("seam-config-tenant.v1\ntenant_01", "{}");
    let list = p.evidence["settings"]["documents"].as_array_mut().unwrap();
    list.push(more);
    let part = format!("FAIL: settings {}: neither the record", hash_of(&p, 3));
    says(&run(&p), 2, &part);
}

#[test]
fn a_document_that_is_named_as_two_kinds_fails() {
    let mut p = pair_with("refund", &env_settings("refund"), |s| {
        let a = answer("model_inside_limits", s, None, &answers(), &answers());
        Some(gate_body(Some(&a)))
    });
    let list = p.evidence["settings"]["documents"].as_array_mut().unwrap();
    list.truncate(2);
    let part = format!("FAIL: settings {}: it is named as", hash_of(&p, 1));
    says(&run(&p), 2, &part);
}

#[test]
fn an_answer_that_another_key_signed_fails() {
    for (by, id_of, why) in [
        (key(50), key(50), "FAIL: answer: it names a key that"),
        (
            key(50),
            answers(),
            "FAIL: answer: its signature holds for none",
        ),
    ] {
        let p = pair("refund", |s| {
            let a = answer("model_inside_limits", s, None, &by, &id_of);
            Some(gate_body(Some(&a)))
        });
        says(&run(&p), 2, why);
    }
    // Signed for a domain that the settings of this flow do not name.
    let p = pair("credit", |s| {
        let a = answer("model_inside_limits", s, None, &answers(), &answers());
        Some(gate_body(Some(&a)))
    });
    says(&run(&p), 2, "FAIL: answer: its signature holds for none");
}

#[test]
fn evidence_of_another_decision_or_tenant_fails() {
    for (member, value) in [
        ("decision_id", DECISION.replace("0001", "0002")),
        ("tenant", "tenant_02".into()),
        ("format", "seam.evidence.v2".into()),
    ] {
        let mut p = good();
        p.evidence[member] = value.into();
        says(&run(&p), 2, "FAIL: evidence: ");
    }
}

#[test]
fn a_record_without_an_answer_is_never_a_yes() {
    let p = pair("refund", |_| None);
    let why = "NOT CHECKED: answer: there is none in the record, which names no model";
    says(&run(&p), 3, why);
    let p = pair("refund", |_| Some(gate_body(None)));
    let why = "NOT CHECKED: answer: there is none in the record; the server states that the model gave none";
    says(&run(&p), 3, why);
}

#[test]
fn settings_that_the_evidence_does_not_hold_are_not_checked() {
    for n in 0..3 {
        let mut p = good();
        let hash = hash_of(&p, n);
        p.evidence["settings"]["documents"][n] =
            json!({"sha256": hash, "here": false, "why": "no copy was kept"});
        let r = run(&p);
        says(&r, 3, &format!("NOT CHECKED: settings {hash}: "));
        says(&r, 3, "its writer says: no copy was kept");
        // The keys are in the first and the domain is in the second; the policy adds nothing here.
        let checked = r.to_string().contains("answer: OK");
        assert_eq!(checked, n == 2, "{r}");
        assert_eq!(r.to_string().contains("NOT CHECKED: answer"), n != 2, "{r}");
    }
    let mut p = good();
    p.evidence["settings"] = json!({"here": false, "why": "nothing"});
    says(&run(&p), 3, "NOT CHECKED: answer: ");
}

#[test]
fn a_certificate_is_only_found_by_its_hash() {
    let cert = r#"{"a":1,"spec":"decision-certificate.v1.6"}"#;
    // One that the answer does not name, also without an id, is never passed over.
    for given in [
        json!({"id": named(&sha(cert)), "here": true}),
        json!({"document": "{}"}),
        json!({"here": false, "document": "{}"}),
    ] {
        let mut p = good();
        p.evidence["certificate"] = json!({"here": true, "certificates": [given]});
        says(
            &run(&p),
            3,
            "NOT CHECKED: certificate: 1 more in the evidence",
        );
    }
    let make = |given: Value| {
        let mut p = pair("refund", |s| {
            let name = "model_inside_limits_certified";
            let a = answer(name, s, Some(&sha(cert)), &answers(), &answers());
            Some(gate_body(Some(&a)))
        });
        p.evidence["certificate"] = json!({"here": true, "certificates": [given]});
        run(&p)
    };
    let id = named(&sha(cert));
    // The hash is of the canonical form, whatever the spaces of the document.
    let spaced = cert.replace(':', ": ");
    let r = make(json!({"id": id, "here": true, "document": spaced}));
    says(&r, 3, &format!("  certificate : {id}"));
    says(&r, 3, "its own signature is not checked here");
    let other = cert.replace('1', "2");
    let r = make(json!({"id": id, "here": true, "document": other}));
    says(&r, 2, &format!("FAIL: certificate {id}: the document"));
    let r = make(json!({"id": id, "here": false, "why": "not in the store"}));
    says(
        &r,
        3,
        &format!("NOT CHECKED: certificate {id}: not in the evidence"),
    );
}

#[test]
fn the_command_takes_the_evidence_and_its_key_together() {
    let p = good();
    let dir = std::env::temp_dir().join(format!("seam-evidence-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (file, evidence) = (dir.join("decision.json"), dir.join("evidence.json"));
    std::fs::write(&file, &p.file).unwrap();
    std::fs::write(&evidence, p.evidence.to_string()).unwrap();
    let (evidence, key) = (evidence.to_str().unwrap(), hex(&public(&settings())));
    let missing = dir.join("none.json");
    for (args, code) in [
        (&["--evidence", evidence, "--settings-key", &key][..], 0),
        (&[], 0),
        (&["--evidence", evidence], 1),
        (&["--settings-key", &key], 1),
        (&["--evidence", evidence, "--settings-key", "00"], 1),
        (
            &[
                "--evidence",
                missing.to_str().unwrap(),
                "--settings-key",
                &key,
            ],
            1,
        ),
    ] {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_seam-verify"));
        cmd.arg("decision").arg(&file).args(args);
        cmd.args(["--archive-key", &hex(&public(&archive()))]);
        cmd.args(["--issuer", &aid(&issuer())]);
        let out = cmd.output().unwrap();
        let said = String::from_utf8(out.stdout).unwrap();
        assert_eq!(out.status.code(), Some(code), "{args:?}: {said}");
        let shown = said.contains("answer: OK");
        assert_eq!(shown, code == 0 && !args.is_empty(), "{args:?}: {said}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}
