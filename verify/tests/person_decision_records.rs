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
    assert_eq!(cases.len(), 15);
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
