//! `conformance/v7/commitment_proof_cases.json`: edited copies of the runtime-minted v7 records, each with the
//! one result every language's reader gives it. The Python, TypeScript, Go, Java and Kotlin suites replay the
//! same file. Where this crate says a refusal in words instead of the rule's name, [`PHRASES`] says which words
//! stand for which rule.

use seam_verify::proof::{verify_commitment_document, ProofError};
use serde_json::Value;

const CASES: &str = include_str!("../../conformance/v7/commitment_proof_cases.json");
const RECORDS: &str = include_str!("../../conformance/v7/person_decision_records.json");

/// Rule name -> the wording this crate uses for it. A rule that is not listed must appear by name.
const PHRASES: &[(&str, &[&str])] = &[
    (
        "commitment_digest_mismatch",
        &[
            "does not bind this record's",
            "explanation_digest is not the digest of",
        ],
    ),
    ("v7_gate_v2_missing", &["does not bind this record's"]),
    ("v7_env_missing", &["does not bind this record's"]),
    ("gate_v1_and_v2", &["v7_refuses_gate_body_v1"]),
    ("env_not_sandbox_or_live", &["the env is not exactly"]),
    (
        "v7_supersedes_not_binary",
        &["the commitment digest is refused: supersedes"],
    ),
    (
        "record_v7_decision_binding",
        &["signed token does not name decision"],
    ),
    (
        "seal_key_cert_unverified",
        &["seal-key certificate names issuer", "is not a usable AID"],
    ),
    (
        "explanation_digest_mismatch",
        &[
            "explanation_digest is not the digest of",
            "is not a known explanation kind",
            "unknown voter verification method",
        ],
    ),
    (
        "proof_malformed",
        &[
            "is not a byte array",
            "is neither a byte array",
            "is not a string",
            "is not an array",
            "`selection` is not",
            "does not bind this record's",
        ],
    ),
    ("commitment_unreadable", &["`selection` is not"]),
    ("slot_length_not_32", &["is exactly 32"]),
    ("signed_artifact_missing", &["carries no signed_artifact"]),
    ("tct_expired", &["the TCT expired at"]),
    ("tct_not_compact_jws", &["is not a compact JWS"]),
    ("tct_payload_shape", &["seal-key-cert certificate"]),
    (
        "tct_unverified",
        &[
            "does not verify against the certified seal key",
            "seal-key-cert certificate",
        ],
    ),
];

fn says(message: &str, rule: &str) -> bool {
    message.contains(rule)
        || PHRASES
            .iter()
            .filter(|(r, _)| *r == rule)
            .flat_map(|(_, words)| words.iter())
            .any(|w| message.contains(w))
}

#[test]
fn every_case_gets_the_result_every_language_gives_it() {
    let file: Value = serde_json::from_str(CASES).unwrap();
    let records: Value = serde_json::from_str(RECORDS).unwrap();
    let mut wrong = Vec::new();
    let cases = file["cases"].as_array().unwrap();
    assert!(cases.len() > 60, "{} cases", cases.len());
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
        let got = verify_commitment_document(
            &proof.to_string(),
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
            Err(ProofError::Usage(m) | ProofError::Failed(m)) => {
                (rule != "verified" && says(&m, rule), m)
            }
        };
        if !right {
            wrong.push(format!("{}: want {rule}, got {got}", case["name"]));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
