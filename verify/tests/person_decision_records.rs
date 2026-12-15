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
