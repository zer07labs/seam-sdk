//! `conformance/v7/commitment_proof_cases.json`: edited copies of the runtime-minted v7 records, each with the
//! one result every language's reader gives it. The Python, TypeScript, Go, Java and Kotlin suites replay the
//! same file. A refusal must carry the rule's name itself: words that stand for a rule once hid a missing one.

use seam_verify::proof::{verify_commitment_document, ProofError};
use serde_json::Value;

const CASES: &str = include_str!("../../conformance/v7/commitment_proof_cases.json");
const RECORDS: &str = include_str!("../../conformance/v7/person_decision_records.json");

#[test]
fn every_case_gets_the_result_every_language_gives_it() {
    let file: Value = serde_json::from_str(CASES).unwrap();
    let records: Value = serde_json::from_str(RECORDS).unwrap();
    let mut wrong = Vec::new();
    let cases = file["cases"].as_array().unwrap();
    assert!(cases.len() > 150, "{} cases", cases.len());
    for case in cases {
        let ask = |key: &str| case.get(key).unwrap_or(&file["defaults"][key]).clone();
        let mut proof = records["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["name"] == case["record"])
            .unwrap()["proof"]
            .clone();
        let members = proof.as_object_mut().unwrap();
        for (k, v) in case
            .get("set")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
        {
            members.insert(k.clone(), v.clone());
        }
        for k in case
            .get("remove")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            members.remove(k.as_str().unwrap());
        }
        if let Some(token) = case.get("token").and_then(Value::as_str) {
            members.insert("signed_artifact".into(), token.as_bytes().into());
        }
        let mut text = proof.to_string();
        // JSON member text no parsed form can hold: a name twice, a number's exact spelling.
        if let Some(raw) = case.get("raw").and_then(Value::as_str) {
            text.insert_str(1, &format!("{raw},"));
        }
        let got = verify_commitment_document(
            &text,
            ask("issuer_aid").as_str().unwrap(),
            ask("decision_id").as_str(),
            ask("namespace").as_str(),
            ask("now_s").as_u64().unwrap(),
        );
        let rule = case["expect"].as_str().unwrap();
        let (right, got) = match got {
            Ok(r) => (
                rule == "verified" && r.route.word() == case["route"].as_str(),
                format!("verified {:?}", r.route.word()),
            ),
            Err(ProofError::Usage(m) | ProofError::Failed(m) | ProofError::UnknownItem(m)) => {
                (rule != "verified" && m.contains(rule), m)
            }
        };
        if !right {
            wrong.push(format!("{}: want {rule}, got {got}", case["name"]));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
