//! The shared examples of `conformance/votes/vectors.json`: votes, a person's decisions, whole records and
//! event streams, signed with Ed25519 and with P-256 keys. The Python, TypeScript, Go, Java and Kotlin
//! readers replay the same votes and records, so one example has one answer in all of them. The streams are
//! this crate's alone, through the command a person runs.
//!
//! Excluded from the published package (see `Cargo.toml`): it reads the one copy of the file.

use seam_verify::commitment::{ExplanationEntry, VoterVerification};
use seam_verify::voter::{
    verify_commitment_voters_with_person, vote_content_digest, ContentContext, VotePolicy,
};
use serde_json::{json, Value};

fn load() -> Value {
    let p =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../conformance/votes/vectors.json");
    serde_json::from_str(
        &std::fs::read_to_string(&p)
            .unwrap_or_else(|e| panic!("{}: {e} — this test refuses to skip", p.display())),
    )
    .unwrap()
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap()
}

fn unhex(v: &Value) -> Vec<u8> {
    let h = s(v);
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
        .collect()
}

fn strs(v: &Value) -> Vec<&str> {
    v.as_array().unwrap().iter().map(s).collect()
}

/// The word this crate has for an example's reason. A reason it has no word for fails the test.
fn failure(because: &str) -> Option<&'static str> {
    match because {
        "verifies" => None,
        "signature_not_low_s" | "signature_not_64_bytes" | "signature_does_not_verify" => {
            Some("BadSignature")
        }
        "outside_its_time" => Some("Malformed"),
        "session_is_not_the_decisions" => Some("WrongDecision"),
        "addressed_elsewhere" => Some("WrongIssuer"),
        "one_key_two_spellings" => Some("KeyInTwoSpellings"),
        "one_key_two_participants" => Some("KeyOfTwoParticipants"),
        other => panic!("no word for {other}"),
    }
}

fn entry(e: &Value, vv: &Value) -> ExplanationEntry {
    ExplanationEntry {
        kind: s(&e["kind"]).into(),
        participant: s(&e["participant"]).into(),
        proposal_id: s(&e["proposal_id"]).into(),
        value: s(&e["value"]).into(),
        reason: s(&e["reason"]).into(),
        confidence: e["confidence"].as_f64(),
        rationale_ref: e["rationale_ref"].as_str().map(Into::into),
        voter_verification: Some(VoterVerification {
            method: s(&vv["method"]).into(),
            principal: s(&vv["principal"]).into(),
            content_digest: unhex(&vv["content_digest_hex"]),
            issued_at_ms: vv["issued_at_ms"].as_u64().unwrap(),
            expires_at_ms: vv["expires_at_ms"].as_u64().unwrap(),
            signature: unhex(&vv["signature_hex"]),
            signer_certificate: unhex(&vv["signer_certificate_hex"]),
            tenant: s(&vv["tenant"]).into(),
            namespace: s(&vv["namespace"]).into(),
            session_id: s(&vv["session_id"]).into(),
            opened_at_millis: vv["opened_at_millis"].as_u64().unwrap(),
            issuer: s(&vv["issuer"]).into(),
            audience: s(&vv["audience"]).into(),
            accepted_at_ms: vv["accepted_at_ms"].as_u64().unwrap(),
        }),
    }
}

fn record(c: &Value, address: &Value, tenant: &Value, namespace: &Value) -> Value {
    json!({
        "method": "pop",
        "principal": c["pop"]["voter_aid"],
        "content_digest_hex": c["content_digest_hex"],
        "issued_at_ms": c["pop"]["issued_at_ms"],
        "expires_at_ms": c["pop"]["expires_at_ms"],
        "signature_hex": c["signature_hex"],
        "signer_certificate_hex": "",
        "tenant": tenant,
        "namespace": namespace,
        "session_id": address["session_id"],
        "opened_at_millis": address["opened_at_millis"],
        "issuer": address["issuer"],
        "audience": address["audience"],
        "accepted_at_ms": c["now_ms"],
    })
}

#[test]
fn every_vote_decision_and_record_gets_its_answer() {
    let v = load();
    let mut wrong = Vec::new();
    let mut check = |name: String,
                     because: &Value,
                     entries: &[ExplanationEntry],
                     issuer: &Value,
                     decision: (&str, &str)| {
        let got = verify_commitment_voters_with_person(entries, s(issuer), Some(decision))
            .map_or_else(|e| Some(format!("{:?}", e.failure)), |_| None);
        if got.as_deref() != failure(s(because)) {
            wrong.push(format!("{name}: got {got:?}, want {because}"));
        }
    };
    for c in v["votes"].as_array().unwrap() {
        let t = &c["target"];
        let vv = record(c, t, &t["tenant"], &t["namespace"]);
        check(
            format!("vote/{}", s(&c["name"])),
            &c["because"],
            &[entry(&c["entry"], &vv)],
            &t["issuer"],
            (s(&t["tenant"]), s(&t["session_id"])),
        );
    }
    for c in v["person_decisions"].as_array().unwrap() {
        let k = &c["content"];
        let e = json!({
            "kind": "person_decision",
            "participant": c["participant"],
            "proposal_id": "",
            "value": k["action"],
            "reason": c["decision_reason"],
        });
        let vv = record(c, &c["address"], &k["tenant"], &k["namespace"]);
        check(
            format!("person/{}", s(&c["name"])),
            &c["because"],
            &[entry(&e, &vv)],
            &c["address"]["issuer"],
            (
                s(&k["tenant"]),
                s(&k["decision_id"]).rsplit(':').next().unwrap(),
            ),
        );
    }
    for c in v["records"].as_array().unwrap() {
        let entries: Vec<_> = c["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| entry(e, &e["voter_verification"]))
            .collect();
        check(
            format!("record/{}", s(&c["name"])),
            &c["because"],
            &entries,
            &c["issuer"],
            (s(&c["tenant"]), s(&c["session_id"])),
        );
    }
    let two = v["records"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "one-key-two-spellings-two-people")
        .unwrap();
    let (long, short) = (&two["entries"][0], &two["entries"][1]);
    let mut bad = short["voter_verification"].clone();
    bad["signature_hex"] = long["voter_verification"]["signature_hex"].clone();
    let long = entry(long, &long["voter_verification"]);
    let decision = (s(&two["tenant"]), s(&two["session_id"]));
    check(
        "a bad signature comes before the spelling".into(),
        &json!("signature_does_not_verify"),
        &[long, entry(short, &bad)],
        &two["issuer"],
        decision,
    );
    check(
        "a short spelling alone".into(),
        &json!("verifies"),
        &[entry(short, &short["voter_verification"])],
        &two["issuer"],
        decision,
    );
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn what_a_vote_is_about_is_rebuilt() {
    for c in load()["votes"].as_array().unwrap() {
        let k = &c["content"];
        let context: Vec<_> = k["context"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| ContentContext {
                ctx_ref: s(&x["ctx_ref"]).into(),
                content_hash: s(&x["content_hash"]).into(),
            })
            .collect();
        let features: Vec<_> = k["features"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(n, x)| (n.as_str(), s(x)))
            .collect();
        let rules: Option<[u8; 32]> = k["policy"]
            .get("rules_digest_hex")
            .map(|h| unhex(h).try_into().unwrap());
        let policy = rules.as_ref().map(|r| VotePolicy {
            policy_version: s(&k["policy"]["policy_version"]),
            rules_digest: r,
        });
        let digest = vote_content_digest(
            s(&k["mode"]),
            s(&k["proposal_id"]),
            s(&k["content"]),
            &strs(&k["participants"]),
            &strs(&k["on_behalf_of"]),
            &context,
            &features,
            policy,
        );
        assert_eq!(
            digest.unwrap().to_vec(),
            unhex(&c["content_digest_hex"]),
            "{}",
            c["name"]
        );
    }
}

/// `seam-verify chain - --issuer`, with the events on stdin.
fn chain(lines: &[String], issuer: &str, more: &[&str]) -> std::process::Output {
    use std::io::Write;
    use std::process::Stdio;
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_seam-verify"))
        .args(["chain", "-", "--issuer", issuer])
        .args(more)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(lines.join("\n").as_bytes()).unwrap();
    drop(stdin);
    child.wait_with_output().unwrap()
}

/// `chain --issuer` over every stream: good is 0, bad is 2, and an event nobody here can check is 4, never
/// a pass and never "altered".
#[test]
fn every_stream_gets_its_answer() {
    let mut wrong = Vec::new();
    for c in load()["streams"].as_array().unwrap() {
        let name = s(&c["name"]);
        let lines: Vec<String> = c["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(Value::to_string)
            .collect();
        let out = chain(&lines, s(&c["issuer"]), &["--json"]);
        let (code, verified) = match s(&c["answer"]) {
            "good" => (0, true),
            "bad" => (2, false),
            "unknown" => (4, false),
            other => panic!("{name}: unknown answer {other}"),
        };
        let report: Value = serde_json::from_slice(&out.stdout)
            .unwrap_or_else(|e| panic!("{name}: no JSON on stdout: {e}"));
        let unknown = report["verdict"] == "unknown";
        if out.status.code() != Some(code)
            || report["verified"] != json!(verified)
            || report["error"].is_string() == verified
            || unknown != (code == 4)
        {
            wrong.push(format!(
                "{name}: exit {:?}, want {code}; {report}",
                out.status.code()
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Two copies of one event with different `flow_ref` stamps are a warning, and exit 4 does not hide it.
#[test]
fn an_unknown_verdict_keeps_the_warnings() {
    let v = load();
    let c = v["streams"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "unknown-event")
        .unwrap();
    let mut events = c["events"].as_array().unwrap().clone();
    let stamp = |rev: u64| json!({"flow_id": "loans", "rev": rev, "env": "live", "version": 0});
    let audit = events
        .iter()
        .position(|e| e["kind"] == "AUDIT_ENTRY")
        .unwrap();
    let id = s(&events[audit]["event_id"]).to_owned() + "\n  forged line\u{1b}[2K";
    events[audit]["event_id"] = json!(id);
    let mut copy = events[audit].clone();
    events[audit]["flow_ref"] = stamp(1);
    copy["flow_ref"] = stamp(2);
    events.push(copy);
    let lines: Vec<String> = events.iter().map(Value::to_string).collect();
    let issuer = s(&c["issuer"]);
    let (text, report) = (
        chain(&lines, issuer, &[]),
        chain(&lines, issuer, &["--json"]),
    );
    assert_eq!(
        (text.status.code(), report.status.code()),
        (Some(4), Some(4))
    );
    let text = String::from_utf8_lossy(&text.stderr).into_owned();
    assert!(text.contains("FLOW_REF_CONFLICT"), "{text}");
    // What the stream says never starts a line of its own or drives the terminal.
    assert!(
        !text.contains("\n  forged line") && !text.contains('\u{1b}'),
        "{text:?}"
    );
    let report: Value = serde_json::from_slice(&report.stdout).unwrap();
    assert_eq!(
        report["warnings"].as_array().map(Vec::len),
        Some(1),
        "{report}"
    );
}
