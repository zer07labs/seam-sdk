//! Which answer may be read out of a Gate block, and what it says: the tag rule, every compact form of
//! `conformance/answer-v4/vectors.json`, and the facts of some of them.

use seam_verify::gate_answer::{
    compact_answer_facts, gate_answer_word, sealable_answer, AnswerFacts, AnswerUnit, ExploreArm,
    InstructionKind,
};
use seam_verify::gate_v3::GateSealBody;
use serde_json::Value;

fn load() -> Value {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../conformance/answer-v4/vectors.json");
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

fn unhex(v: &Value) -> Vec<u8> {
    let h = v.as_str().unwrap();
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
        .collect()
}

fn answer(v: &Value, name: &str) -> Vec<u8> {
    let rows = v["answers"].as_array().unwrap();
    unhex(&rows.iter().find(|r| r["name"] == name).unwrap()["compact"])
}

#[test]
fn only_an_answer_v4_under_its_own_tag_is_read() {
    let ok = answer(&load(), "agent_chooses");
    let rule = |tag, b: &[u8]| sealable_answer(tag, b).err().map(|e| e.rule());
    assert_eq!(rule(0x04, &ok), None);
    for (tag, want) in [
        (0x02, "gate_block_tag_retired"),
        (0x03, "gate_block_tag_retired"),
        (0x05, "gate_block_tag_unassigned"),
        (0x7F, "gate_block_tag_unassigned"),
        (0xFF, "gate_block_tag_test"),
    ] {
        assert_eq!(rule(tag, &ok), Some(want), "{tag:#04x}");
    }
    for bad in [&[0xD2, 0x02][..], &[0xD2], &[0x04, 0xD2], &[0x00]] {
        assert_eq!(rule(0x04, bad), Some("gate_block_tag04_prefix"));
    }
}

#[test]
fn a_compact_form_is_read_when_its_form_alone_is_right() {
    let v = load();
    for row in v["compact_only"].as_array().unwrap() {
        let got = compact_answer_facts(&unhex(&row["compact"]));
        let wrong_form = ["compact_tag", "compact_form"].contains(&row["rule"].as_str().unwrap());
        assert_eq!(got.is_err(), wrong_form, "{}", row["name"]);
    }
}

#[test]
fn the_facts_of_an_answer() {
    let v = load();
    let f = |name: &str| -> AnswerFacts { compact_answer_facts(&answer(&v, name)).unwrap() };
    for (name, kind) in [
        ("agent_chooses", InstructionKind::Delegate),
        ("model_inside_limits", InstructionKind::Option),
        ("certificate_asks_a_person", InstructionKind::Escalate),
        ("no_score_refused_paused", InstructionKind::Refuse),
    ] {
        assert_eq!(f(name).instruction, kind, "{name}");
        assert_eq!(f(name).explore_arm, None, "{name}");
    }
    let draw = |name: &str| (f(name).explore_arm, f(name).revealed_draw);
    let explore = Some(ExploreArm::Explore);
    assert_eq!(draw("model_inside_limits_explores"), (explore, true));
    assert_eq!(draw("explore_skipped"), (explore, false));
    assert_eq!(draw("control_arm"), (Some(ExploreArm::Control), false));
    // Refused as an answer, but its form is right: a record's own rules see what it says.
    assert!(f("automate_by_exploration").by_exploration);
    assert!(matches!(
        f("business_event").unit,
        AnswerUnit::BusinessEvent { ref key_id, .. } if key_id == "56828f3a"
    ));
}

#[test]
fn a_record_says_whether_its_answer_was_read() {
    let head = [&[2u8, 1][..], &[0; 8], &[1], &[0; 8]].concat();
    let word = |tag: u8, payload: &[u8]| {
        let body = [&head[..], &[tag], payload].concat();
        gate_answer_word(Some(&GateSealBody::decode(&body).unwrap()))
    };
    let ok = answer(&load(), "agent_chooses");
    assert_eq!(word(4, &ok), Some("read"));
    assert_eq!(word(4, &ok[..ok.len() - 1]), Some("not_read"));
    assert_eq!(word(2, &[0xD2, 0x02, 0]), Some("not_read"));
    assert_eq!(gate_answer_word(None), None);
}
