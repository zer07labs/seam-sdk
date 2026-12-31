//! Every case of `conformance/v7/person_decision_records.json` (person-decision-runtime G10), through the
//! `seam-verify commitment` binary, over BOTH inputs: seamd's REST proof (bound with `--decision` = the
//! file's decision id, which the TCT's `jti` names) and the single-record export (bound by its header).
//! A verified case reports its `route`; a refused one exits 2 and its `error` names `expect.rule`.
//!
//! The fixture's TCTs expire in 2125, so the binary's wall clock is a fixed-enough now here.

use serde_json::Value;
use std::process::Command;

fn load() -> Value {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../conformance/v7/person_decision_records.json");
    serde_json::from_str(
        &std::fs::read_to_string(&p)
            .unwrap_or_else(|e| panic!("{}: {e} — this test refuses to skip", p.display())),
    )
    .unwrap()
}

/// Write `doc` to a scratch file and run `commitment` over it; returns (exit code, parsed --json stdout).
fn run(tag: &str, doc: &Value, issuer: &str, extra: &[&str]) -> (i32, Value) {
    let dir = std::env::temp_dir().join(format!("seam-verify-person-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!("{tag}.json"));
    std::fs::write(&path, serde_json::to_vec(doc).unwrap()).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_seam-verify"))
        .arg("commitment")
        .arg(&path)
        .args(["--issuer", issuer, "--json"])
        .args(extra)
        .output()
        .unwrap();
    let stdout = String::from_utf8(out.stdout).unwrap();
    let json: Value = serde_json::from_str(stdout.trim())
        .unwrap_or_else(|e| panic!("{tag}: --json stdout is not JSON ({e}): {stdout:?}"));
    (out.status.code().unwrap(), json)
}

fn inputs(c: &Value) -> [(&'static str, Value); 2] {
    let export = &c["record_export"];
    let export = if export.get("record_export").is_some() {
        export.clone()
    } else {
        serde_json::json!({ "record_export": export })
    };
    [("proof", c["proof"].clone()), ("export", export)]
}

fn case<'a>(v: &'a Value, name: &str) -> &'a Value {
    v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name)
        .unwrap_or_else(|| panic!("no case {name}"))
}

#[test]
fn every_record_reads_as_the_runtime_reads_it() {
    let v = load();
    let issuer = v["issuer_aid"].as_str().unwrap();
    let decision = v["decision_id"].as_str().unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 17);
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let expect = &c["expect"];
        for (input, doc) in inputs(c) {
            let extra: &[&str] = if input == "proof" {
                &["--decision", decision]
            } else {
                &[]
            };
            let (code, out) = run(&format!("{name}-{input}"), &doc, issuer, extra);
            let at = format!("{name} ({input})");
            if expect["verified"] == true {
                assert_eq!(code, 0, "{at}: {out}");
                assert_eq!(out["verified"], true, "{at}");
                assert_eq!(out["route"], expect["route"], "{at}");
                assert_eq!(out["gate_v2"], "bound_not_inspected", "{at}");
                assert_eq!(out["gate_answer"], expect["gate_answer"], "{at}");
                assert_eq!(out["decision_id"], decision, "{at}");
            } else {
                assert_eq!(code, 2, "{at}: {out}");
                assert_eq!(out["verified"], false, "{at}");
                let err = out["error"].as_str().unwrap();
                let rule = expect["rule"].as_str().unwrap();
                assert!(err.contains(rule), "{at}: {err:?} does not name {rule}");
                let any: Vec<&str> = expect["rule_any_of"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|r| r.as_str().unwrap())
                    .collect();
                assert!(
                    any.iter().any(|r| err.contains(r)),
                    "{at}: {err:?} names none of {any:?}"
                );
            }
        }
    }
}

#[test]
fn a_proof_binds_only_the_decision_its_token_names() {
    let v = load();
    let issuer = v["issuer_aid"].as_str().unwrap();
    let valid = &case(&v, "valid")["proof"];
    // No --decision: a kind 6 cannot be read.
    let (code, out) = run("unbound", valid, issuer, &[]);
    assert_eq!(code, 2);
    assert!(out["error"]
        .as_str()
        .unwrap()
        .starts_with("seal_person_decided_unchecked"));
    // Another decision: the TCT does not name it.
    let other = v["other_decision_id"].as_str().unwrap();
    let (code, out) = run("other", valid, issuer, &["--decision", other]);
    assert_eq!(code, 2);
    let err = out["error"].as_str().unwrap();
    assert!(
        err.contains("does not name decision") && err.contains(other),
        "{err}"
    );
    // An export's header is its binding: another --decision is refused.
    let [_, (_, export)] = inputs(case(&v, "valid"));
    let (code, out) = run("export-other", &export, issuer, &["--decision", other]);
    assert_eq!(code, 2);
    assert!(out["error"]
        .as_str()
        .unwrap()
        .starts_with("record_v7_decision_binding"));
}

#[test]
fn the_expected_namespace_must_be_the_record_s() {
    let v = load();
    let issuer = v["issuer_aid"].as_str().unwrap();
    let decision = v["decision_id"].as_str().unwrap();
    let ns = v["namespace"].as_str().unwrap();
    for (input, doc) in inputs(case(&v, "valid")) {
        let mut good = vec!["--namespace", ns];
        let mut bad = vec!["--namespace", "other"];
        if input == "proof" {
            good.extend(["--decision", decision]);
            bad.extend(["--decision", decision]);
        }
        let (code, out) = run(&format!("ns-{input}"), &doc, issuer, &good);
        assert_eq!(
            (code, &out["route"]),
            (0, &Value::from("person_decided")),
            "{input}"
        );
        let (code, out) = run(&format!("ns-bad-{input}"), &doc, issuer, &bad);
        assert_eq!(code, 2, "{input}");
        assert!(out["error"]
            .as_str()
            .unwrap()
            .starts_with("person_decision_content_mismatch"));
    }
}

#[test]
fn a_wrong_pin_or_a_missing_file_is_not_a_pass() {
    let v = load();
    let decision = v["decision_id"].as_str().unwrap();
    let valid = &case(&v, "valid")["proof"];
    let other_pin = "aid:pubkey:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let (code, out) = run("pin", valid, other_pin, &["--decision", decision]);
    assert_eq!((code, &out["verified"]), (2, &Value::Bool(false)));
    let out = Command::new(env!("CARGO_BIN_EXE_seam-verify"))
        .args([
            "commitment",
            "/nonexistent/proof.json",
            "--issuer",
            other_pin,
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
}

// ── the library entry points, not only the CLI ──────────────────────────────────────────────────────

/// Fixed clock for the library calls: the fixture's seal second (its TCTs expire in 2125).
fn now(v: &Value) -> u64 {
    v["seal_ms"].as_u64().unwrap() / 1000
}

fn export_bytes(c: &Value) -> (Vec<u8>, Vec<u8>) {
    let x = &c["record_export"];
    let x = x.get("record_export").unwrap_or(x);
    let hex = |k: &str| {
        let s = x[k].as_str().unwrap();
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect::<Vec<u8>>()
    };
    (hex("entry"), hex("seal_key_cert"))
}

/// The record an export carries, decoded without verifying anything.
fn bare_record(c: &Value) -> (seam_verify::record_v7::RecordV7, String) {
    use seam_verify::record_v7::{RecordV7, SealKeyCertBody};
    use seam_verify::stage_b::{ControlV1, RecordV1};
    let (entry, cert) = export_bytes(c);
    let entry = RecordV1::decode(&entry).unwrap();
    let cert = SealKeyCertBody::decode(&ControlV1::decode(&cert).unwrap().body).unwrap();
    let r = cert.cert_ref();
    let rec = RecordV7::decode(&entry.body, &|x| (*x == r).then(|| cert.clone())).unwrap();
    (rec, entry.header.decision_id.to_string())
}

/// `verify_record_entry_v7` runs the reader rule under the header's decision id, as the runtime's
/// `verify_opened_record_entry_v7`: every refusal fixture's export is refused by the LIBRARY, naming the
/// fixture's rule (a voter failure as `person_decision_voter_record` carrying it). It used to return `Ok`.
#[test]
fn the_library_entry_reader_refuses_what_the_runtime_refuses() {
    use seam_verify::stage_b::{verify_record_entry_v7, RecordEntryV7Refusal};
    let v = load();
    let issuer = v["issuer_aid"].as_str().unwrap();
    for c in v["cases"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let (entry, cert) = export_bytes(c);
        let got = verify_record_entry_v7(issuer, &entry, &cert, now(&v));
        if c["expect"]["verified"] == true {
            assert!(got.is_ok(), "{name}: {got:?}");
            continue;
        }
        let e = got.expect_err(name);
        let rule = c["expect"]["rule"].as_str().unwrap();
        match &e {
            RecordEntryV7Refusal::PersonRoute(r) => assert_eq!(r.rule(), rule, "{name}"),
            RecordEntryV7Refusal::PersonVoter(f) => {
                assert_eq!(e.code(), "person_decision_voter_record", "{name}");
                assert_eq!(format!("{f:?}"), rule, "{name}");
            }
            other => panic!("{name}: {other:?} is not the reader rule's refusal"),
        }
    }
}

/// `verify_record_v7` over a bare record binds no decision: a kind 6 seal is
/// `seal_person_decided_unchecked`, and every other refusal fixture is refused too. With the header's
/// decision, `verify_record_v7_sealed_for` reads the valid kind 6 and refuses the rest.
#[test]
fn the_bare_record_readers_run_the_rule() {
    use seam_verify::record_v7::{
        bound_seal_ms, check_record_person_rule, verify_record_v7, verify_record_v7_sealed_for,
    };
    let v = load();
    let issuer = v["issuer_aid"].as_str().unwrap();
    let env = Some("live");
    for c in v["cases"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let (rec, decision) = bare_record(c);
        let ok = c["expect"]["verified"] == true;
        let kind6 = rec
            .gate_v2
            .as_ref()
            .and_then(|(g, _)| g.seal_kind())
            .map(|k| k.as_str())
            == Some("person_decided");
        let bare = verify_record_v7(issuer, &rec, env, now(&v));
        if kind6 {
            let e = bare.expect_err(name);
            assert!(
                e.starts_with("seal_person_decided_unchecked"),
                "{name}: {e}"
            );
            assert_eq!(
                check_record_person_rule(issuer, &rec, None)
                    .unwrap_err()
                    .rule(),
                "seal_person_decided_unchecked"
            );
        } else {
            assert_eq!(bare.is_ok(), ok, "{name}");
        }
        let ms = bound_seal_ms(issuer, &rec, env, now(&v), &decision);
        assert_eq!(ms.is_ok(), ok, "{name}");
        let sealed_at = v["seal_ms"].as_u64().unwrap();
        let sealed = verify_record_v7_sealed_for(issuer, &rec, env, now(&v), &decision, sealed_at);
        assert_eq!(sealed.is_ok(), ok, "{name}");
        if !ok {
            let e = sealed.unwrap_err();
            let any: Vec<&str> = c["expect"]["rule_any_of"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r.as_str().unwrap())
                .collect();
            assert!(
                any.iter().any(|r| e.contains(r)),
                "{name}: rule not in the refusal"
            );
        }
    }
}

// ----- a v7 record written by the test ------------------------------------------------------------------

fn uvarint(mut n: u64, out: &mut Vec<u8>) {
    while n >= 0x80 {
        out.push((n as u8 & 0x7f) | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
}

fn v_bytes(b: &[u8], out: &mut Vec<u8>) {
    uvarint(b.len() as u64, out);
    out.extend_from_slice(b);
}

fn u32le(b: &[u8], out: &mut Vec<u8>) {
    out.extend_from_slice(&(b.len() as u32).to_le_bytes());
    out.extend_from_slice(b);
}

/// A proof member's bytes: an array of numbers, lowercase hex, or absent.
fn member_bytes(v: &Value) -> Vec<u8> {
    match v {
        Value::Array(a) => a.iter().map(|x| x.as_u64().unwrap() as u8).collect(),
        Value::String(s) => (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect(),
        Value::Null => Vec::new(),
        other => panic!("not bytes: {other}"),
    }
}

/// A seal key certificate's body and the issuer's signature over it.
type CertAndSig = (Vec<u8>, Vec<u8>);

/// The `0x01` signed-artifact form of a TCT, and the seal-key certificate it lifts out of the payload.
fn put_token(token: &str, out: &mut Vec<u8>) -> Option<CertAndSig> {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
    use seam_verify::record_v7::{seal_key_cert_ref, SEAL_KEY_CERT_MEMBER};
    let parts: Vec<&str> = token.split('.').collect();
    let payload = String::from_utf8(B64.decode(parts[1]).unwrap()).unwrap();
    out.extend_from_slice(&[1, 1]);
    // Only the compact form can be rebuilt from the reference; any other payload is stored whole.
    let member = format!("{SEAL_KEY_CERT_MEMBER}{{\"");
    let cert = payload.find(&member).map(|at| {
        let off = at + SEAL_KEY_CERT_MEMBER.len();
        let end = off + payload[off..].find('}').unwrap() + 1;
        let v: Value = serde_json::from_str(&payload[off..end]).unwrap();
        let part = |k: &str| B64.decode(v[k].as_str().unwrap()).unwrap();
        (off, end, part("cert"), part("sig"))
    });
    match &cert {
        None => {
            out.push(0);
            v_bytes(payload.as_bytes(), out);
        }
        Some((off, end, body, _)) => {
            out.push(1);
            uvarint(*off as u64, out);
            out.extend_from_slice(&seal_key_cert_ref(body));
            v_bytes(
                [&payload[..*off], &payload[*end..]].concat().as_bytes(),
                out,
            );
        }
    }
    out.extend_from_slice(&B64.decode(parts[2]).unwrap());
    cert.map(|(_, _, body, sig)| (body, sig))
}

/// `proof` (seamd's REST form) as a record format v7: the record the runtime writes for it, and the
/// certificate its token carries. `base` supplies what a proof does not carry, the Commitment's wire bytes
/// and the governing body.
fn encode_record(
    proof: &Value,
    base: &seam_verify::record_v7::RecordV7,
) -> (Vec<u8>, Option<CertAndSig>) {
    let text = |v: &Value, k: &str| v[k].as_str().unwrap_or_default().to_owned();
    let mut o = vec![0x07, 0x00];
    for k in ["id", "action", "authority", "auth_method"] {
        v_bytes(text(proof, k).as_bytes(), &mut o);
    }
    let (basis, committer) = (text(proof, "trust_basis"), text(proof, "committer"));
    let level = basis.strip_prefix(&format!("{committer}:"));
    o.push(u8::from(level.is_none()));
    v_bytes(level.unwrap_or(&basis).as_bytes(), &mut o);
    assert!(
        text(proof, "supersedes").is_empty(),
        "no case here supersedes"
    );
    o.push(0);
    let cert = put_token(
        &String::from_utf8(member_bytes(&proof["signed_artifact"])).unwrap(),
        &mut o,
    );
    v_bytes(committer.as_bytes(), &mut o);

    let entries = proof["explanation"].as_array().unwrap();
    uvarint(entries.len() as u64, &mut o);
    let (mut voters, mut n) = (Vec::new(), 0u32);
    for (i, e) in entries.iter().enumerate() {
        o.push(match e["kind"].as_str().unwrap() {
            "vote" => 1,
            "evaluation" => 2,
            "objection" => 3,
            "ballot" => 4,
            "proposal" => 5,
            "person_decision" => 6,
            k => panic!("kind {k}"),
        });
        for k in ["participant", "proposal_id", "value", "reason"] {
            v_bytes(text(e, k).as_bytes(), &mut o);
        }
        match e["confidence"].as_f64() {
            None => o.push(0),
            Some(c) => {
                o.push(1);
                o.extend_from_slice(&c.to_bits().to_be_bytes());
            }
        }
        match e["rationale_ref"].as_str().unwrap_or_default() {
            "" => o.push(0),
            r => match r.strip_prefix("sha256:").filter(|h| h.len() == 64) {
                Some(h) => {
                    o.push(1);
                    o.extend_from_slice(&member_bytes(&h.into()));
                }
                None => {
                    o.push(2);
                    v_bytes(r.as_bytes(), &mut o);
                }
            },
        }
        let vv = &e["voter_verification"];
        if vv.is_null() {
            continue;
        }
        n += 1;
        voters.extend_from_slice(&(i as u32).to_le_bytes());
        let str_of = |k: &str, out: &mut Vec<u8>| u32le(text(vv, k).as_bytes(), out);
        let u64_of = |k: &str, out: &mut Vec<u8>| {
            let v = &vv[k];
            let v = v.as_u64().or_else(|| v.as_str()?.parse().ok());
            out.extend_from_slice(&v.unwrap_or(0).to_le_bytes())
        };
        str_of("method", &mut voters);
        str_of("principal", &mut voters);
        u32le(&member_bytes(&vv["content_digest"]), &mut voters);
        u64_of("issued_at_ms", &mut voters);
        u64_of("expires_at_ms", &mut voters);
        u32le(&member_bytes(&vv["signature"]), &mut voters);
        u32le(&member_bytes(&vv["signer_certificate"]), &mut voters);
        for k in ["tenant", "namespace", "session_id"] {
            str_of(k, &mut voters);
        }
        u64_of("opened_at_millis", &mut voters);
        str_of("issuer", &mut voters);
        str_of("audience", &mut voters);
        u64_of("accepted_at_ms", &mut voters);
    }
    v_bytes(&base.commitment_wire, &mut o);

    let mut trailer = |marker: u8, body: Vec<u8>| {
        o.push(marker);
        v_bytes(&body, &mut o);
    };
    if n > 0 {
        trailer(3, [&n.to_le_bytes()[..], &voters].concat());
    }
    if !proof["selection"].is_null() {
        let body = seam_verify::selection::encode_body(&selection_block(&proof["selection"]));
        let mut framed = Vec::new();
        u32le(&[&[1], &body[..]].concat(), &mut framed);
        trailer(4, framed);
    }
    // `marker ‖ u32le(len) ‖ body` twice: the Gate, then the governing body.
    let run = &base.gate_governing_run;
    let gate_len = u32::from_le_bytes(run[1..5].try_into().unwrap()) as usize;
    let governing = &run[5 + gate_len..];
    assert_eq!((run[0], governing[0]), (5, 6));
    trailer(5, member_bytes(&proof["gate_v2"]));
    trailer(6, governing[5..].to_vec());
    (o, cert)
}

fn selection_block(v: &Value) -> seam_verify::selection::SelectionBlock {
    let texts = |k: &str| {
        let a = v[k].as_array().unwrap();
        a.iter().map(|x| x.as_str().unwrap().to_owned()).collect()
    };
    let text = |k: &str| v[k].as_str().unwrap().to_owned();
    let int = |v: &Value| v.as_u64().unwrap() as u32;
    seam_verify::selection::SelectionBlock {
        rule: text("rule"),
        rule_version: int(&v["rule_version"]),
        default_weight: int(&v["default_weight"]),
        weights: (v["weights"].as_array().unwrap().iter())
            .map(|w| {
                (
                    w["participant"].as_str().unwrap().to_owned(),
                    int(&w["weight"]),
                )
            })
            .collect(),
        tie: text("tie"),
        abstention: text("abstention"),
        min_ballots: int(&v["min_ballots"]),
        policy_version: text("policy_version"),
        rules_digest: member_bytes(&v["rules_digest"]).try_into().unwrap(),
        participants: texts("participants"),
        on_behalf_of: texts("on_behalf_of"),
        context: (v["context"].as_array().unwrap().iter())
            .map(|c| seam_verify::voter::ContentContext {
                ctx_ref: c["ctx_ref"].as_str().unwrap().to_owned(),
                content_hash: c["content_hash"].as_str().unwrap().to_owned(),
            })
            .collect(),
        winner_proposal_id: text("winner_proposal_id"),
        statement_digest: None,
    }
}

/// `template`'s entry with its last frame, `old`, replaced by `new`.
fn reframe(template: &[u8], old: &[u8], new: &[u8]) -> Vec<u8> {
    let at = template.len() - old.len();
    assert_eq!(&template[at..], old, "the body is the entry's last frame");
    assert_eq!(template[at - 4..at], (old.len() as u32).to_le_bytes());
    [
        &template[..at - 4],
        &(new.len() as u32).to_le_bytes()[..],
        new,
    ]
    .concat()
}

/// The export of a case of the shared `commitment_proof_cases.json`, as the runtime would write its record,
/// and the bare record with the decision id its header names.
fn shared_export(name: &str) -> (Value, seam_verify::record_v7::RecordV7, String) {
    use seam_verify::record_v7::{RecordV7, SealKeyCertBody};
    use seam_verify::stage_b::{ControlV1, RecordV1};
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../conformance/v7/commitment_proof_cases.json");
    let shared: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    let v = load();
    let c = case(&shared, name);
    let base = case(&v, c["record"].as_str().unwrap());
    let (entry, control) = export_bytes(base);
    let (entry_body, control_body) = (
        RecordV1::decode(&entry).unwrap().body,
        ControlV1::decode(&control).unwrap().body,
    );
    let (base_record, decision_id) = bare_record(base);
    assert_eq!(
        encode_record(&base["proof"], &base_record).0,
        entry_body,
        "the test's encoder writes the runtime's own bytes for the unchanged record"
    );

    let mut proof = base["proof"].clone();
    for (k, x) in c["set"].as_object().into_iter().flatten() {
        proof[k.as_str()] = x.clone();
    }
    if let Some(t) = c["token"].as_str() {
        proof["signed_artifact"] = t.as_bytes().into();
    }
    let (body, cert) = encode_record(&proof, &base_record);
    let new_control = match cert {
        None => control_body.clone(),
        Some((cert, sig)) => {
            let mut b = vec![control_body[0]];
            u32le(&cert, &mut b);
            b.extend_from_slice(&sig);
            b
        }
    };
    let cert = SealKeyCertBody::decode(&new_control).unwrap();
    let rec = RecordV7::decode(&body, &|r| (*r == cert.cert_ref()).then(|| cert.clone())).unwrap();
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let doc = serde_json::json!({ "record_export": {
        "version": 1,
        "entry": hex(&reframe(&entry, &entry_body, &body)),
        "seal_key_cert": hex(&reframe(&control, &control_body, &new_control)),
    }});
    (doc, rec, decision_id)
}

/// A binary export's sealed selection is recomputed as a proof's is: the right winner verifies and is
/// reported, a winner the ballots do not elect is refused.
#[test]
fn an_export_s_selection_winner_is_recomputed() {
    let v = load();
    let issuer = v["issuer_aid"].as_str().unwrap();
    let (doc, rec, _) = shared_export("selection_object");
    assert!(rec.selection.is_some());
    let (code, out) = run("export-selection-good", &doc, issuer, &[]);
    assert_eq!(code, 0, "{out}");
    assert!(!out["selection"].is_null(), "{out}");

    let (doc, _, _) = shared_export("selection_winner_changed");
    let (code, out) = run("export-selection-changed", &doc, issuer, &[]);
    assert_eq!(code, 2, "{out}");
    let error = out["error"].as_str().unwrap();
    assert!(error.contains("selection_winner_mismatch"), "{error}");
}

/// A signed record sealed as `explore_prepared` that carries an action is refused by every reader of a
/// binary record.
#[test]
fn an_explore_prepared_record_with_an_action_is_refused_by_every_reader() {
    use seam_verify::record_v7::{check_record_person_rule, verify_record_v7_sealed_for};
    use seam_verify::stage_b::verify_record_entry_v7;
    const RULE: &str = "seal_prepared_with_action";
    let v = load();
    let issuer = v["issuer_aid"].as_str().unwrap();
    let (doc, rec, id) = shared_export("seal_kind_explore_prepared_with_action");
    let base = export_bytes(case(&v, "gate_disagrees_route_null"));
    let sealed_at_ms = verify_record_entry_v7(issuer, &base.0, &base.1, now(&v))
        .unwrap()
        .sealed_at_ms;

    // Also without the decision id: the rule does not need it.
    for named in [Some(id.as_str()), None] {
        let e = check_record_person_rule(issuer, &rec, named).unwrap_err();
        assert!(e.to_string().contains(RULE), "{e}");
    }
    let e = verify_record_v7_sealed_for(issuer, &rec, Some("live"), now(&v), &id, sealed_at_ms)
        .unwrap_err();
    assert!(e.contains(RULE));
    let bytes = |k: &str| member_bytes(&doc["record_export"][k]);
    let refused = verify_record_entry_v7(issuer, &bytes("entry"), &bytes("seal_key_cert"), now(&v));
    assert!(matches!(refused, Err(e) if e.code() == RULE));
}

/// The decision id a shared case names for itself.
fn decision_id_of(name: &str) -> String {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../conformance/v7/commitment_proof_cases.json");
    let shared: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    case(&shared, name)["decision_id"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// The env a caller passes beside a binary record is held to the one its decision id's placement names.
#[test]
fn the_env_is_the_placements_in_every_reader_of_a_bare_record() {
    use seam_verify::record_v7::{bound_seal_ms, verify_record_v7_sealed_for};
    let v = load();
    let issuer = v["issuer_aid"].as_str().unwrap();
    let ms = v["seal_ms"].as_u64().unwrap();
    for (name, env, ok) in [
        ("env_sandbox_sandbox_id", "sandbox", true),
        ("env_live_sandbox_id", "live", false),
    ] {
        let (_, rec, _) = shared_export(name);
        let id = decision_id_of(name);
        for got in [
            bound_seal_ms(issuer, &rec, Some(env), now(&v), &id).map(|_| ()),
            verify_record_v7_sealed_for(issuer, &rec, Some(env), now(&v), &id, ms).map(|_| ()),
        ] {
            assert_eq!(got.is_ok(), ok, "{name}: {got:?}");
            if let Err(e) = got {
                assert!(e.contains("env_not_the_placements"), "{e}");
            }
        }
    }
}

/// Audit 188 F3: an export whose v8 record carries a critical item this version does not know is refused
/// by the library entry reader under its own code, `unknown_item`, not as a bad signature; the CLI says so
/// with exit 4.
#[test]
fn an_export_with_an_unknown_critical_item_is_refused_as_unknown_item() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
    use ed25519_dalek::{Signer, SigningKey};
    use seam_verify::stage_b::{verify_record_entry_v7, ControlV1, RecordV1};
    use sha2::{Digest, Sha256};
    let v = load();
    let issuer = v["issuer_aid"].as_str().unwrap();
    let base = case(&v, "gate_disagrees_route_null");
    let (entry, control) = export_bytes(base);
    let (entry_body, control_body) = (
        RecordV1::decode(&entry).unwrap().body,
        ControlV1::decode(&control).unwrap().body,
    );
    let (base_record, _) = bare_record(base);

    // The same token, stated under v8 and re-signed by a seal key the vectors' issuer (seed [81; 32])
    // certifies.
    let mut proof = base["proof"].clone();
    let token = String::from_utf8(member_bytes(&proof["signed_artifact"])).unwrap();
    let parts: Vec<&str> = token.split('.').collect();
    let mut claims: Value = serde_json::from_slice(&B64.decode(parts[1]).unwrap()).unwrap();
    claims["ext"]["com.zer07labs.seam"]["commitment_digest_domain"] =
        "seam-commitment-digest:v8".into();
    let issuer_key = SigningKey::from_bytes(&[81; 32]);
    let seal_seed: [u8; 32] = Sha256::new()
        .chain_update(b"seam.seal-key.fixed.v1")
        .chain_update([81u8; 32])
        .finalize()
        .into();
    let seal = SigningKey::from_bytes(&seal_seed);
    let aid = |k: &SigningKey| format!("aid:pubkey:{}", B64.encode(k.verifying_key().as_bytes()));
    let framed = |out: &mut Vec<u8>, b: &[u8]| u32le(b, out);
    let at_ms = claims["iat"].as_u64().unwrap() * 1000;
    let nb = at_ms - at_ms % 3_600_000;
    let mut cert = Vec::new();
    framed(&mut cert, b"seam.seal-key-cert.v1");
    framed(&mut cert, seal.verifying_key().as_bytes());
    cert.extend_from_slice(&nb.to_le_bytes());
    cert.extend_from_slice(&(nb + 3_600_000).to_le_bytes());
    framed(&mut cert, aid(&issuer_key).as_bytes());
    let cert_sig = issuer_key.sign(&Sha256::digest(&cert));
    for k in ["iss", "sub", "aud"] {
        claims[k] = aid(&seal).into();
    }
    let jwk = format!(
        r#"{{"crv":"Ed25519","kty":"OKP","x":"{}"}}"#,
        B64.encode(seal.verifying_key().as_bytes())
    );
    claims["cnf"] = serde_json::json!({"jkt": B64.encode(Sha256::digest(jwk.as_bytes()))});
    claims["ext"]["com.zer07labs.seam.seal-key-cert"] =
        serde_json::json!({"cert": B64.encode(&cert), "sig": B64.encode(cert_sig.to_bytes())});
    let input = format!("{}.{}", parts[0], B64.encode(claims.to_string().as_bytes()));
    let token = format!(
        "{input}.{}",
        B64.encode(seal.sign(input.as_bytes()).to_bytes())
    );
    proof["signed_artifact"] = token.as_bytes().into();

    // An items trailer (0x08) holding one item of the unknown critical type 0x8384.
    let (mut body, cert) = encode_record(&proof, &base_record);
    let mut items = vec![1];
    items.extend_from_slice(&[0x33; 32]);
    items.extend_from_slice(&[1, 0x83, 0x84, 0, 1, 0]);
    body.push(0x08);
    v_bytes(&items, &mut body);
    let (cert, sig) = cert.unwrap();
    let mut new_control = vec![control_body[0]];
    u32le(&cert, &mut new_control);
    new_control.extend_from_slice(&sig);
    let (entry, control) = (
        reframe(&entry, &entry_body, &body),
        reframe(&control, &control_body, &new_control),
    );

    let e = verify_record_entry_v7(issuer, &entry, &control, now(&v)).unwrap_err();
    assert_eq!(e.code(), "unknown_item", "{e:?}");

    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let doc = serde_json::json!({ "record_export": {
        "version": 1, "entry": hex(&entry), "seal_key_cert": hex(&control),
    }});
    let (code, out) = run("export-unknown-item", &doc, issuer, &[]);
    assert_eq!(code, 4, "{out}");
}

/// audit 188 F2, the record path: an items (`0x08`), secrets (`0x09`) or requester (`0x0A`) trailer on
/// a record whose token states v7 is refused (`record_field_needs_v8`), never read past.
#[test]
fn a_v8_trailer_under_a_v7_statement_is_refused() {
    use seam_verify::record_v7::{verify_record_v7, RecordV7, SealKeyCertBody};
    use seam_verify::stage_b::{ControlV1, RecordV1};
    let v = load();
    let issuer = v["issuer_aid"].as_str().unwrap();
    let base = case(&v, "gate_disagrees_route_null");
    let (entry, control) = export_bytes(base);
    let entry = RecordV1::decode(&entry).unwrap();
    let cert = SealKeyCertBody::decode(&ControlV1::decode(&control).unwrap().body).unwrap();
    let r = cert.cert_ref();
    let mut items = vec![1];
    items.extend_from_slice(&[0x33; 32]);
    items.extend_from_slice(&[1, 0x00, 0x04, 0, 1, 0]);
    let mut secrets = vec![1, 1, 0];
    secrets.extend_from_slice(&[0x44; 64]);
    let mut requester = vec![1];
    requester.extend_from_slice(&[0x55; 32]);
    requester.extend_from_slice(&[1, b'p']);
    for (marker, body) in [(0x08u8, items), (0x09, secrets), (0x0A, requester)] {
        let mut bytes = entry.body.clone();
        bytes.push(marker);
        v_bytes(&body, &mut bytes);
        let rec = RecordV7::decode(&bytes, &|x| (*x == r).then(|| cert.clone()))
            .unwrap_or_else(|e| panic!("{marker:#x}: {e:?}"));
        let e = verify_record_v7(issuer, &rec, None, now(&v)).unwrap_err();
        assert!(e.contains("record_field_needs_v8"), "{marker:#x}: {e}");
    }
}
