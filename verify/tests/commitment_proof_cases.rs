//! `conformance/v7/commitment_proof_cases.json`: edited copies of the runtime-minted v7 records, each with the
//! one result every language's reader gives it. The Python, TypeScript, Go, Java and Kotlin suites replay the
//! same file. A refusal must carry the rule's name itself: words that stand for a rule once hid a missing one.

use seam_verify::gate_v3::GateSealBody;
use seam_verify::proof::{verify_commitment_document, ProofError};
use seam_verify::stamp::{stamp_state, StampState};
use serde_json::Value;

const CASES: &str = include_str!("../../conformance/v7/commitment_proof_cases.json");
const RECORDS: &str = include_str!("../../conformance/v7/person_decision_records.json");
const STATED_BY: &str = include_str!("../../conformance/v7/stated_by.json");

/// The one rule a refusal names: the name it opens with, after the part of the proof it is about, or, for
/// the two digest refusals, the name in brackets it ends with. Never a name found somewhere in the prose.
fn rule_of(message: &str) -> &str {
    let mut m = message;
    if let Some(rest) = m.strip_prefix("voter verification: explanation[") {
        m = rest.split_once("]: ").map_or(rest, |(_, r)| r);
    }
    m = m
        .strip_prefix("the TCT does not verify against the pinned issuer: ")
        .unwrap_or(m);
    let end = m
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(m.len());
    if end == m.len() || m[end..].starts_with(':') {
        return &m[..end];
    }
    m.strip_suffix(')')
        .and_then(|m| m.rsplit_once(" ("))
        .map_or(m, |(_, last)| last.split(':').next().unwrap_or(last))
}

#[test]
fn every_case_gets_the_result_every_language_gives_it() {
    let file: Value = serde_json::from_str(CASES).unwrap();
    let records: Value = serde_json::from_str(RECORDS).unwrap();
    let stated_by: Value = serde_json::from_str(STATED_BY).unwrap();
    let mut wrong = Vec::new();
    let cases = file["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 179);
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
            Ok(r) => {
                let labels = &stated_by[case["name"].as_str().unwrap()];
                let same = labels.is_null() || *labels == serde_json::json!(r.stated_by);
                (
                    rule == "verified" && r.route.word() == case["route"].as_str() && same,
                    format!("verified {:?} {:?}", r.route.word(), r.stated_by),
                )
            }
            Err(
                ProofError::Usage(m)
                | ProofError::Failed(m)
                | ProofError::UnknownItem(m)
                | ProofError::UnknownCurrency(m),
            ) => (rule != "verified" && rule_of(&m) == rule, m),
        };
        if !right {
            wrong.push(format!("{}: want {rule}, got {got}", case["name"]));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// `conformance/v8/proof_cases.json`: whole v8 proofs with an amount, a decision in an outage and contexts.
#[test]
fn every_v8_proof_gets_the_result_every_language_gives_it() {
    let file: Value =
        serde_json::from_str(include_str!("../../conformance/v8/proof_cases.json")).unwrap();
    let stamp: Vec<u8> = {
        let hex = file["stamp"].as_str().unwrap();
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    };
    let cases = file["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 8);
    for case in cases {
        let name = &case["name"];
        let got = verify_commitment_document(
            &case["proof"].to_string(),
            file["issuer_aid"].as_str().unwrap(),
            file["decision_id"].as_str(),
            None,
            file["now_s"].as_u64().unwrap(),
        );
        let r = match got {
            Ok(r) => r,
            Err(
                ProofError::Usage(m)
                | ProofError::Failed(m)
                | ProofError::UnknownItem(m)
                | ProofError::UnknownCurrency(m),
            ) => {
                // This crate says the page's word for a Gate body of another version; the clients keep their older one.
                let rule = match rule_of(&m) {
                    "gate_body_version" => "gate_seal_body_unknown_version",
                    other => other,
                };
                assert_eq!(rule, case["expect"].as_str().unwrap(), "{name}: {m}");
                continue;
            }
        };
        assert_eq!(case["expect"], "verified", "{name}");
        let amount = r.decided_amount.as_ref().map(|d| {
            d.amount
                .as_ref()
                .map_or("none".to_string(), ToString::to_string)
        });
        let outage = match &r.gate_v2 {
            Some(GateSealBody::V4(g)) => serde_json::json!({
                "reason": g.reason,
                "case_digest": g.case_digest.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            }),
            _ => Value::Null,
        };
        let report = serde_json::json!({
            "route": r.route.word(), "amount": amount, "outage": outage, "contexts": r.contexts,
        });
        assert_eq!(report, case["report"], "{name}");
        let want = match r.contexts {
            None => StampState::LookElsewhere,
            Some(_) => StampState::NotInRecord,
        };
        assert_eq!(
            stamp_state(r.contexts.as_deref(), Some(&stamp)),
            Ok(want),
            "{name}"
        );
    }
}
