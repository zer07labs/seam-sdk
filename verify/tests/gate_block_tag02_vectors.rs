//! Every row of `conformance/v7/gate_block_tag02_vectors.json` (hub group `gate_block_tag02_vectors`):
//! `blocks` (decode, digest, tag rule, binding), `mutations` (the binding negatives), `q1` (the v2-only
//! prefix bytes, sealed and refused) and `tag_rule`. Decision lifecycle L1-R, §4.6 matrix row
//! `gate_block_vector` v2 (compact only).

use seam_verify::gate::{
    decode_gate_body_v2, gate_digest_v2, on_outage_word, reason_word, GateResultV2,
};
use seam_verify::gate_answer::{
    check_answer_binding, compact_answer_facts, sealable_answer, AnswerUnit, SealFacts,
};
use serde_json::Value;

fn load() -> Value {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../conformance/v7/gate_block_tag02_vectors.json");
    serde_json::from_str(
        &std::fs::read_to_string(&p)
            .unwrap_or_else(|e| panic!("{}: {e} — this test refuses to skip", p.display())),
    )
    .unwrap()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(h: &str) -> Vec<u8> {
    assert!(h.len() % 2 == 0, "odd hex");
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
        .collect()
}

fn d32(v: &Value) -> [u8; 32] {
    unhex(v.as_str().unwrap()).try_into().unwrap()
}

fn rows<'a>(v: &'a Value, k: &str) -> &'a Vec<Value> {
    let r = v[k].as_array().unwrap_or_else(|| panic!("no {k}"));
    assert!(!r.is_empty(), "{k} is empty");
    r
}

fn seal(s: &Value) -> SealFacts {
    let u = &s["unit"];
    let unit = match u["source"].as_str().unwrap() {
        "decision_id" => AnswerUnit::DecisionId {
            digest: d32(&u["digest"]),
        },
        "business_event_id" => AnswerUnit::BusinessEvent {
            digest: d32(&u["digest"]),
            key_id: u["key_id"].as_str().unwrap().to_owned(),
        },
        other => panic!("unit source {other}"),
    };
    SealFacts {
        case_digest: d32(&s["case_digest"]),
        unit,
        policy_digest: d32(&s["policy_digest"]),
        domain: s["domain"].as_str().unwrap().to_owned(),
        prepare_id: s["prepare_id"].as_str().map(str::to_owned),
        exploration: s["exploration"].as_bool().unwrap(),
    }
}

fn answered(body: &[u8]) -> (u8, Vec<u8>) {
    match decode_gate_body_v2(body).expect("decodes").result {
        GateResultV2::Answered { tag, payload } => (tag, payload),
        r => panic!("not answered: {r:?}"),
    }
}

fn block_payload(v: &Value, case: &str) -> Vec<u8> {
    let b = rows(v, "blocks")
        .iter()
        .find(|b| b["case"] == case)
        .unwrap();
    answered(&unhex(b["gate_body"].as_str().unwrap())).1
}

#[test]
fn every_section_is_accounted_for() {
    let v = load();
    let mut lists: Vec<&str> = v
        .as_object()
        .unwrap()
        .iter()
        .filter(|(_, x)| x.is_array())
        .map(|(k, _)| k.as_str())
        .collect();
    lists.sort();
    assert_eq!(lists, ["blocks", "mutations", "tag_rule"]);
    assert_eq!(v["gate_digest_domain"], "seam-gate-digest:v2");
    assert_eq!(rows(&v, "blocks").len(), 26);
    assert_eq!(rows(&v, "mutations").len(), 10);
}

#[test]
fn every_block_decodes_digests_and_binds() {
    let v = load();
    for row in rows(&v, "blocks") {
        let name = row["case"].as_str().unwrap();
        let body = unhex(row["gate_body"].as_str().unwrap());
        let g = decode_gate_body_v2(&body).unwrap_or_else(|r| panic!("{name}: {r}"));
        assert_eq!(g.timeout_ms, v["timeout_ms"].as_u64().unwrap(), "{name}");
        assert_eq!(
            g.requested_at_ms,
            v["requested_at_ms"].as_u64().unwrap(),
            "{name}"
        );
        assert_eq!(
            on_outage_word(g.on_outage),
            row["on_outage"].as_str(),
            "{name}"
        );
        let GateResultV2::Answered { tag, payload } = g.result else {
            panic!("{name}: not answered")
        };
        assert_eq!(u64::from(tag), v["block_tag"].as_u64().unwrap(), "{name}");
        assert_eq!(
            payload.len() as u64,
            row["block_payload_len"].as_u64().unwrap(),
            "{name}"
        );
        assert_eq!(hex(&gate_digest_v2(&body)), row["gate_digest_v2"], "{name}");
        let answer = sealable_answer(tag, &payload).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(row["expect"], "bound", "{name}");
        let s = seal(&row["seal"]);
        let f = check_answer_binding(answer, &s).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(f, compact_answer_facts(answer).unwrap(), "{name}");
        assert_eq!(f.inputs_hash, s.case_digest, "{name}");
        assert_eq!(f.unit, s.unit, "{name}");
        assert_eq!(f.policy_digest, s.policy_digest, "{name}");
        assert_eq!(f.prepare_id, s.prepare_id, "{name}");
        assert_eq!(f.explore, s.exploration, "{name}");
    }
}

#[test]
fn every_binding_mutation_is_refused_with_its_rule() {
    let v = load();
    for m in rows(&v, "mutations") {
        let name = m["name"].as_str().unwrap();
        let payload = match m["payload"].as_str() {
            Some(p) => unhex(p),
            None => block_payload(&v, m["case"].as_str().unwrap()),
        };
        let e = check_answer_binding(&payload, &seal(&m["seal"])).expect_err(name);
        assert_eq!(e.rule(), m["rule"].as_str().unwrap(), "{name}");
    }
}

#[test]
fn q1_sealed_bodies_decode_and_digest() {
    let v = load();
    let q1 = &v["q1"];
    for row in rows(q1, "sealed") {
        let body = unhex(row["gate_body"].as_str().unwrap());
        let g = decode_gate_body_v2(&body).unwrap_or_else(|r| panic!("{row}: {r}"));
        assert_eq!(on_outage_word(g.on_outage), row["on_outage"].as_str());
        let GateResultV2::Unavailable {
            reason,
            given_up_at_ms,
        } = g.result
        else {
            panic!("{row}: not unavailable")
        };
        assert_eq!(reason_word(reason), row["reason"].as_str());
        assert_eq!(given_up_at_ms, q1["given_up_at_ms"].as_u64().unwrap());
        assert_eq!(hex(&gate_digest_v2(&body)), row["gate_digest_v2"]);
    }
}

#[test]
fn q1_refusals() {
    let v = load();
    for row in rows(&v["q1"], "refused") {
        let name = row["name"].as_str().unwrap();
        let r = decode_gate_body_v2(&unhex(row["gate_body"].as_str().unwrap())).expect_err(name);
        assert_eq!(r.rule(), row["rule"].as_str().unwrap(), "{name}");
    }
}

#[test]
fn tag_rule() {
    let v = load();
    for row in rows(&v, "tag_rule") {
        let (tag, payload) = answered(&unhex(row["gate_body"].as_str().unwrap()));
        assert_eq!(u64::from(tag), row["tag"].as_u64().unwrap());
        match row["expect"].as_str().unwrap() {
            "sealable" => assert_eq!(sealable_answer(tag, &payload), Ok(&payload[..])),
            rule => assert_eq!(sealable_answer(tag, &payload).unwrap_err().rule(), rule),
        }
    }
}

#[test]
fn tag02_without_the_compact_prefix_is_refused() {
    for bad in [
        &[0xD2, 0x03][..],
        &[0xD2][..],
        &[0x02, 0xD2][..],
        &[0x00][..],
    ] {
        assert_eq!(
            sealable_answer(0x02, bad).unwrap_err().rule(),
            "gate_block_tag02_prefix"
        );
    }
}

#[test]
fn compact_walker_refusals() {
    let v = load();
    let p = block_payload(&v, "certified_automate");
    assert_eq!(p[52], 0, "decision_id unit source at offset 52");
    let policy = unhex(
        rows(&v, "blocks")
            .iter()
            .find(|b| b["case"] == "certified_automate")
            .unwrap()["seal"]["policy_digest"]
            .as_str()
            .unwrap(),
    );
    let at = p.windows(32).position(|w| w == policy).unwrap();
    let mut bad_source = p.clone();
    bad_source[52] = 5;
    for (why, bytes) in [
        ("inside ask_id", p[..6].to_vec()),
        ("policy_digest", p[..at + 31].to_vec()),
        ("unit_source", bad_source),
    ] {
        assert_eq!(
            compact_answer_facts(&bytes).unwrap_err().rule(),
            "answer_unreadable",
            "{why}"
        );
    }
    let b = block_payload(&v, "business_event_unit");
    assert_eq!(b[52], 1, "business_event_id unit source at offset 52");
    let k = 53 + 32;
    let long_varint = [&b[..k], &[0x80u8; 8][..], &b[k + 1..]].concat();
    let empty_text = [&b[..k], &[0x00u8][..], &b[k + 1..]].concat();
    for (why, bytes) in [("varint", long_varint), ("empty", empty_text)] {
        assert_eq!(
            compact_answer_facts(&bytes).unwrap_err().rule(),
            "answer_unreadable",
            "{why}"
        );
    }
}
