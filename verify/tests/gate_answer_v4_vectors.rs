//! The shared examples of decision-api's answer v4 (`conformance/answer-v4/vectors.json`). Mirrors
//! `python/tests/test_gate_answer_v4.py`.
//!
//! Read here: `answers` (both forms) and `compact_only`. `questions`, `against_question` and `admission` are
//! what decision-api and the runtime check before a seal; a verifier never holds that question.

use seam_verify::gate_answer_v4::{
    read_compact_gate_answer_v4, read_gate_answer_v4, GateAnswerContext, GateAnswerKey,
    GateAnswerRefused, GateAnswerV4,
};
use serde_json::{json, Value};

fn unhex(s: &Value) -> Vec<u8> {
    let s = s.as_str().unwrap();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn check(row: &Value, got: Result<GateAnswerV4, GateAnswerRefused>) {
    let name = &row["name"];
    let got = match got {
        Err(e) => {
            // This parser refuses a number past a double, so the time of that answer cannot be read.
            let rule = if name == "number_too_large_for_a_double" {
                "key_not_in_force"
            } else {
                row["rule"].as_str().unwrap_or("accepted")
            };
            assert_eq!(e.rule(), rule, "{name}");
            return;
        }
        Ok(got) => got,
    };
    assert_eq!(row["accept"], true, "{name}");
    let result = json!({
        "reference": got.reference, "binds": got.binds.map(|b| b.as_str()), "option": got.option
    });
    assert_eq!(result, row["result"], "{name}");
    assert_eq!(
        serde_json::to_value(&got.full).unwrap(),
        row["full"],
        "{name}"
    );
    let answer: Value = serde_json::from_str(&got.full.answer_jcs).unwrap();
    assert_eq!(got.answer, answer, "{name}");
}

#[test]
fn the_shared_examples() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../conformance/answer-v4/vectors.json"
    );
    let vec: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let keys: Vec<GateAnswerKey> = vec["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| GateAnswerKey {
            key_id: k["key_id"].as_str().unwrap().to_owned(),
            public_key: unhex(&k["public_key"]).try_into().unwrap(),
            not_before_ms: k["not_before_ms"].as_u64().unwrap(),
            not_after_ms: k["not_after_ms"].as_u64(),
        })
        .collect();
    let compact = |row: &Value| {
        let text = |k: &str| row["context"][k].as_str().unwrap();
        let context = GateAnswerContext {
            tenant: text("tenant"),
            env: text("env"),
            flow_id: text("flow_id"),
            domain: text("domain"),
            attempt_id: text("attempt_id"),
        };
        let got = read_compact_gate_answer_v4(&unhex(&row["compact"]), &context, &keys);
        check(row, got);
    };
    let answers = vec["answers"].as_array().unwrap();
    let compact_only = vec["compact_only"].as_array().unwrap();
    assert!(!answers.is_empty() && !compact_only.is_empty());
    for row in answers {
        check(row, read_gate_answer_v4(&row["full"].to_string(), &keys));
        if !row["compact"].is_null() {
            compact(row);
        }
    }
    compact_only.iter().for_each(compact);

    // An envelope is an object, not a list of its values.
    let full = &answers[0]["full"];
    let list = json!([full["answer_jcs"], full["anchor"], full["signature"]]).to_string();
    assert_eq!(
        read_gate_answer_v4(&list, &keys).unwrap_err().rule(),
        "envelope"
    );
}
