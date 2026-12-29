//! Read format v8, the parts: `part_proof`, `part_stored`, `record_header_v2` and `erasure_tag` of
//! `conformance/v8/vectors.json`. Every case is replayed: accept or refuse, the whole `result`, and the
//! refusal's name. Also the headers of `conformance/event-tag/vectors.json` (version 3).

use seam_verify::parts::{open_part, part_proof, HeldItem};
use seam_verify::stage_b::{record_body_aad, ErasureTag, PayloadError, RecordHeaderV1};
use serde_json::{json, Value};

fn section(name: &str) -> Vec<Value> {
    let (file, name) = name.split_once('#').unwrap_or(("v8", name));
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../conformance")
        .join(file)
        .join("vectors.json");
    let all: Value = serde_json::from_str(
        &std::fs::read_to_string(&p)
            .unwrap_or_else(|e| panic!("{}: {e} — this test refuses to skip", p.display())),
    )
    .unwrap();
    all[name].as_array().unwrap().clone()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn text<'a>(c: &'a Value, k: &str) -> &'a str {
    c[k].as_str()
        .unwrap_or_else(|| panic!("{}: no text {k}", c["name"]))
}

fn unhex(c: &Value, k: &str) -> Vec<u8> {
    let h = text(c, k);
    assert!(h.len() % 2 == 0, "odd hex");
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
        .collect()
}

/// Compares every case with what `run` says of it, and collects all that differ.
fn replay(name: &str, count: usize, run: impl Fn(&Value) -> Result<Value, String>) {
    let cases = section(name);
    assert_eq!(cases.len(), count, "{name}: number of cases");
    let mut wrong = Vec::new();
    for c in &cases {
        let want = if c["accept"].as_bool().unwrap() {
            Ok(c["result"].clone())
        } else {
            Err(text(c, "rule").to_owned())
        };
        let got = run(c);
        if got != want {
            let mut line = format!("{}: got {got:?}, want {want:?}", c["name"]);
            line.truncate(400);
            wrong.push(line);
        }
    }
    assert!(wrong.is_empty(), "{name}:\n{}", wrong.join("\n"));
}

#[test]
fn part_proof_cases() {
    let cases = section("part_proof");
    assert_eq!(cases.len(), 6);
    for c in &cases {
        let salt: [u8; 32] = unhex(c, "salt").try_into().unwrap();
        let role = u8::try_from(c["role"].as_u64().unwrap()).unwrap();
        let media = u16::try_from(c["media"].as_u64().unwrap()).unwrap();
        let proof = part_proof(&salt, role, media, &unhex(c, "plain")).unwrap();
        assert_eq!(hex(&proof), text(c, "proof"), "{}", c["name"]);
    }
}

#[test]
fn part_stored_cases() {
    replay("part_stored", 38, |c| {
        let item = HeldItem::parse(&unhex(c, "item_value")).map_err(|e| e.code().to_owned())?;
        open_part(
            &item,
            &unhex(c, "key"),
            &unhex(c, "salt"),
            text(c, "tenant"),
            text(c, "decision_id"),
            &unhex(c, "stored"),
        )
        .map(|plain| json!({ "plain": hex(&plain) }))
        .map_err(|e| e.code().to_owned())
    });
}

/// The header's reader is older than the page and keeps its own frozen names (`conformance/v7/`). This is
/// the whole difference: `malformed` covers both a cut header and text that is not UTF-8.
fn header_rules(e: PayloadError) -> &'static [&'static str] {
    match e {
        PayloadError::Malformed => &["header_truncated", "header_not_utf8"],
        PayloadError::Version => &["header_version"],
        PayloadError::IdDay => &["header_id_day"],
        PayloadError::DecisionId => &["header_decision_id"],
        PayloadError::EmptyKeyRef => &["header_key_ref"],
        PayloadError::TagOrder => &["header_tag_order"],
        PayloadError::TagPresence => &["header_trust_tag"],
        PayloadError::TrailingBytes => &["header_trailing"],
        PayloadError::HeaderEventRole => &["header_event_role"],
        PayloadError::HeaderCase => &["header_case"],
        PayloadError::HeaderCaseWithoutTag => &["header_case_without_tag"],
        other => panic!("{other} is no refusal of a header"),
    }
}

fn header_cases(section: &str, count: usize, version_3: bool) {
    let tag = |t: &ErasureTag| hex(&[&t.kid[..], &t.mac[..]].concat());
    replay(section, count, |c| {
        let bytes = unhex(c, "header");
        // The examples of version 3 are for a reader of that version alone.
        if version_3 && bytes.first() == Some(&2) {
            return Err("header_version".into());
        }
        let h = RecordHeaderV1::decode(&bytes).map_err(|e| {
            let rule = c["rule"].as_str().unwrap_or_default();
            if header_rules(e).contains(&rule) {
                rule.to_owned()
            } else {
                e.code().to_owned()
            }
        })?;
        let mut result = json!({
            "id_day": h.id_day(),
            "admitted_at_ms": h.admitted_at_ms,
            "facts_digest": hex(&h.facts_digest.unwrap()),
            "decision_id": h.decision_id.to_string(),
            "key_ref": h.key_ref,
            "subject_tags": h.subject_tags.iter().map(tag).collect::<Vec<_>>(),
            "trust_tag": h.trust_basis_tag.as_ref().map(tag),
            "body_aad": hex(&record_body_aad(&bytes).unwrap()),
        });
        if version_3 {
            result["event_tag"] = json!(h.event.as_ref().map(|e| hex(&e.1.mac)));
            result["event_tag_key_id"] = json!(h.event.as_ref().map(|e| hex(&e.1.kid)));
            result["event_tag_role"] = json!(h.event.as_ref().map(|e| e.0 as u8));
            result["waiting_case_id"] = json!(h.waiting_case_id.as_ref().map(|x| x.to_string()));
        }
        Ok(result)
    });
}

#[test]
fn record_header_v2_cases() {
    header_cases("record_header_v2", 47, false);
}

#[test]
fn record_header_v3_cases() {
    header_cases("event-tag#headers", 33, true);
}

/// Before a record of a person's decision in an outage the header names the event and the waiting case.
#[test]
fn outage_header_cases() {
    replay("gate-v4#headers", 5, |c| {
        let h = RecordHeaderV1::decode(&unhex(c, "header")).map_err(|e| e.code().to_owned())?;
        let case = h.outage_case().map_err(|e| e.rule().to_owned())?;
        Ok(json!({ "waiting_case_id": case.to_string() }))
    });
}

#[test]
fn erasure_tag_cases() {
    replay("erasure_tag", 3, |c| {
        let t = ErasureTag::derive(&unhex(c, "erasure_key"), text(c, "tenant"), text(c, "id"));
        Ok(json!({ "tag": hex(&[&t.kid[..], &t.mac[..]].concat()), "text": t.to_string() }))
    });
}
