//! Digest v8 and what it adds to a record, a public form and a bundle: every section of
//! `conformance/v8/vectors.json` that `v8_parts_vectors.rs` does not replay. Accept or refuse and the
//! whole `result` are always compared. The name of a refusal is compared too: the tests list each
//! case where this reader uses another name, with the reason, and fail when that list is not exact.
//!
//! The tokens in `records` and `public_form` have no real certificate and no real `jti` on purpose
//! (spec §7.1), so they are replayed through the two `replay_*_without_binding` steps. The same cases
//! then go through the public functions, which must refuse every one of them.

use std::collections::BTreeMap;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use seam_verify::allocation::decode_allocation_v2;
use seam_verify::bundle::check_part_names_and_withheld;
use seam_verify::commitment::{
    select_commitment_version_in_ext, Commitment, CommitmentDigestVersion, ExplanationEntry,
};
use seam_verify::gate::gate_digest_v2;
use seam_verify::gate_answer::{facts_of, gate_answer_word, AnswerUnit};
use seam_verify::gate_answer_v4::{read_compact_gate_answer_v4, GateAnswerContext, GateAnswerKey};
use seam_verify::gate_v4::decode_gate_body_v4;
use seam_verify::parts::{open_part, HeldItem};
use seam_verify::person::{
    person_decision_content, person_decision_signature_ok, person_decision_signed,
    PersonDecisionSigner,
};
use seam_verify::proof::{
    replay_public_form_without_binding, replay_public_json_without_binding,
    verify_commitment_document, verify_commitment_protobuf, ProofError, ProofReport,
};
use seam_verify::record_v7::{
    replay_record_without_binding, seal_ms_of_token, verify_record_v7_sealed_for, RecordV7,
    SealKeyCertBody,
};
use seam_verify::record_v8::{
    self, check_secret_positions, commitment_digest_v8, content_state, items_hash,
    json_items_and_requester, parse_secrets, requester_hash, ContentState, DigestV8, Item,
    ItemValue, Items, JsonBytes, PartOutcome, ReadAs, Requester, SealedDigest,
};
use seam_verify::stage_b::RecordHeaderV1;
use seam_verify::stamp::{context_digest, context_name, stamp_state};
use seam_verify::took_part::{TookPart, TookPartError};
use serde_json::{json, Value};

const NOW: u64 = 1_790_000_000;

fn vectors() -> Value {
    file("v8/vectors.json")
}

fn file(name: &str) -> Value {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../conformance")
        .join(name);
    serde_json::from_str(
        &std::fs::read_to_string(&p)
            .unwrap_or_else(|e| panic!("{}: {e} — this test refuses to skip", p.display())),
    )
    .unwrap()
}

fn section(name: &str) -> Vec<Value> {
    vectors()[name].as_array().unwrap().clone()
}

fn amounts(name: &str) -> Vec<Value> {
    file("v8/amount-vectors.json")[name]
        .as_array()
        .unwrap()
        .clone()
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

fn text<'a>(c: &'a Value, k: &str) -> &'a str {
    c[k].as_str()
        .unwrap_or_else(|| panic!("{}: no text {k}", c["name"]))
}

fn bytes(c: &Value, k: &str) -> Vec<u8> {
    unhex(text(c, k))
}

fn opt_bytes(c: &Value, k: &str) -> Option<Vec<u8>> {
    c[k].as_str().map(unhex)
}

fn key32(c: &Value, k: &str) -> [u8; 32] {
    bytes(c, k).try_into().unwrap()
}

/// Replays `count` cases, `accepted` of them accepted. A refusal is right when its text has the
/// vector's name, or this reader's name for that one in `names` (vector's name → this reader's).
/// Every pair in `names` must be needed, so the list stays exact.
fn replay(
    cases: &[Value],
    count: usize,
    accepted: usize,
    names: &[(&str, &str)],
    run: impl Fn(&Value) -> Result<Value, String>,
) {
    assert_eq!(cases.len(), count, "number of cases");
    let accepts = |c: &&Value| c["accept"].as_bool().unwrap();
    assert_eq!(cases.iter().filter(accepts).count(), accepted, "accepted");
    let mut used = BTreeMap::new();
    let mut wrong = Vec::new();
    for c in cases {
        let got = run(c);
        let right = match (&got, c["accept"].as_bool().unwrap()) {
            (Ok(v), true) => *v == c["result"],
            (Err(e), false) => {
                let rule = text(c, "rule");
                let words: Vec<&str> = e
                    .split(|x: char| !(x.is_ascii_alphanumeric() || x == '_'))
                    .collect();
                words.contains(&rule)
                    || names.iter().any(|(want, ours)| {
                        let hit = *want == rule && words.contains(ours);
                        if hit {
                            used.insert((*want, *ours), ());
                        }
                        hit
                    })
            }
            _ => false,
        };
        if !right {
            let want = if c["accept"] == true {
                &c["result"]
            } else {
                &c["rule"]
            };
            let mut line = format!("{}: want {want}, got {got:?}", c["name"]);
            line = line.chars().take(500).collect();
            wrong.push(line);
        }
    }
    assert!(
        wrong.is_empty(),
        "{} wrong:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
    let unused: Vec<_> = names
        .iter()
        .filter(|(a, b)| !used.contains_key(&(*a, *b)))
        .collect();
    assert!(
        unused.is_empty(),
        "names that no case needs any more: {unused:?}"
    );
}

fn item_json(i: &Item) -> Value {
    let (kind, mut v) = match i.value() {
        ItemValue::Reference { system, id, hash } => (
            "reference",
            json!({"system": system, "id": id, "hash": hash.map(|h| hex(&h))}),
        ),
        ItemValue::Decision { relation, id, hash } => (
            "decision",
            json!({"relation": relation, "id": id, "hash": hash.map(|h| hex(&h))}),
        ),
        ItemValue::DecidedAmount(d) => (
            "decided_amount",
            json!({"action": d.action, "amount": d.amount.as_ref().map(|a|
                json!({"number": a.number.to_string(), "decimals": a.decimals, "unit": a.unit,
                    "money": a.money()}))}),
        ),
        ItemValue::CustomerBox(x) => ("customer_box", json!({"value": hex(x)})),
        ItemValue::Held(h) => (
            "held",
            json!({"role": h.role, "media": h.media, "message_number": h.message_number,
                "plain_length": h.plain_length, "stored_length": h.stored_length,
                "proof": hex(&h.proof), "stored_hash": hex(&h.stored_hash)}),
        ),
        ItemValue::Unknown(x) => ("unknown", json!({"value": hex(x)})),
        ItemValue::MustRefuse(x) => ("must_refuse", json!({"value": hex(x)})),
    };
    v["type"] = json!(i.item_type());
    v["kind"] = json!(kind);
    v
}

fn items_json(items: &Items) -> Vec<Value> {
    items.list().iter().map(item_json).collect()
}

fn read_items(c: &Value) -> Result<Value, String> {
    let i = Items::parse(&bytes(c, "body")).map_err(|e| e.to_string())?;
    Ok(
        json!({"items": items_json(&i), "unknown_item": i.unknown_item(),
        "items_hash": hex(&i.hash()), "critical_types": i.critical_types()}),
    )
}

#[test]
fn items_cases() {
    replay(&section("items"), 77, 40, &[], read_items);
}

#[test]
fn amount_items_cases() {
    replay(&amounts("items"), 65, 24, &[], read_items);
    let table = file("v8/amount-vectors.json")["currencies"].clone();
    let table = table.as_object().unwrap();
    assert_eq!(table.len(), 165);
    for (code, decimals) in table {
        let ours = record_v8::currency_decimals(code).map(u64::from);
        assert_eq!(ours, decimals.as_u64(), "{code}");
    }
}

#[test]
fn secrets_cases() {
    replay(&section("secrets"), 17, 1, &[], |c| {
        let items = Items::parse(&bytes(c, "items_body")).map_err(|e| e.to_string())?;
        let s = parse_secrets(&bytes(c, "body")).map_err(|e| e.to_string())?;
        check_secret_positions(&s, Some(&items)).map_err(|e| e.to_string())?;
        Ok(s.iter()
            .map(|s| json!({"position": s.position, "key": hex(&s.key), "salt": hex(&s.salt)}))
            .collect())
    });
}

#[test]
fn requester_cases() {
    replay(&section("requester"), 13, 6, &[], |c| {
        let r = Requester::parse(&bytes(c, "body")).map_err(|e| e.to_string())?;
        Ok(json!({"kind": r.kind, "id": r.id, "requester_hash": hex(&r.hash())}))
    });
}

#[test]
fn digest_v8_cases() {
    let names = &[("supersedes_not_binary", "v7_supersedes_not_binary")];
    replay(&section("digest_v8"), 30, 17, names, |case| {
        let c = &case["commitment"];
        let s = |k: &str| c[k].as_str().unwrap().to_owned();
        let explanation = c["explanation"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| ExplanationEntry {
                kind: e["kind"].as_str().unwrap().into(),
                participant: e["participant"].as_str().unwrap().into(),
                proposal_id: e["proposal_id"].as_str().unwrap().into(),
                value: e["value"].as_str().unwrap().into(),
                reason: e["reason"].as_str().unwrap().into(),
                confidence: e["confidence"].as_f64(),
                rationale_ref: e["rationale_ref"].as_str().map(Into::into),
                voter_verification: None,
            })
            .collect();
        let commitment = Commitment {
            id: s("id"),
            action: s("action"),
            authority: s("authority"),
            auth_method: s("auth_method"),
            trust_basis: s("trust_basis"),
            supersedes: c["supersedes"].as_str().map(Into::into),
            committer: s("committer"),
            explanation,
            selection_digest: opt_bytes(c, "selection_digest"),
            certificate_digest: None,
            governing_doc_sha256: opt_bytes(c, "doc_sha256"),
            signed_artifact: String::new(),
        };
        let critical: Vec<u32> = serde_json::from_value(c["critical_types"].clone()).unwrap();
        let own = seam_verify::commitment::explanation_digest(&commitment.explanation)
            .map_err(|e| e.to_string());
        let stated = opt_bytes(c, "explanation_digest");
        if let (Some(stated), Ok(own)) = (&stated, &own) {
            assert_eq!(stated, own, "{}", case["name"]);
        }
        let explanation_digest = stated.map_or_else(|| own.map(Vec::from), Ok)?;
        let out = commitment_digest_v8(&DigestV8 {
            commitment: &commitment,
            explanation_digest: &explanation_digest,
            gate_body: opt_bytes(c, "gate_body").as_deref(),
            env: c["env"].as_str(),
            items: SealedDigest {
                hash: &opt_bytes(c, "items_hash").unwrap_or_default(),
                critical_types: &critical,
            },
            requester_hash: &opt_bytes(c, "requester_hash").unwrap_or_default(),
        })
        .map_err(|e| e.to_string())?;
        Ok(
            json!({"slots": out.slots.iter().map(|s| hex(s)).collect::<Vec<_>>(),
            "commitment_digest": hex(&out.digest)}),
        )
    });
}

fn version_number(v: CommitmentDigestVersion) -> u8 {
    match v {
        CommitmentDigestVersion::V5 => 5,
        CommitmentDigestVersion::V6 => 6,
        CommitmentDigestVersion::V7 => 7,
        CommitmentDigestVersion::V8 => 8,
    }
}

// The names below are the ones this reader has had since v6 or v7; its older vectors pin them.
const STATEMENT_NAMES: &[(&str, &str)] = &[
    ("statement_domain_unknown", "statement_domain_not_v6"),
    ("statement_member_type", "statement_domain_not_v6"),
    (
        "statement_digest_form",
        "statement_digest_not_lowercase_hex",
    ),
    ("statement_doubled_member", "statement_duplicate_member"),
    ("statement_member_set", "statement_missing"),
    ("statement_member_set", "statement_not_object"),
    ("statement_json", "statement_not_json"),
];

#[test]
fn statement_selection_cases() {
    replay(
        &section("statement_selection"),
        23,
        6,
        STATEMENT_NAMES,
        |c| {
            let s = select_commitment_version_in_ext(text(c, "ext").as_bytes())
                .map_err(|e| e.to_string())?;
            Ok(
                json!({"version": version_number(s.version), "commitment_digest": hex(&s.commitment_digest)}),
            )
        },
    );
}

#[test]
fn token_binding_cases() {
    replay(&section("token_binding"), 19, 5, &[], |c| {
        let ms = seal_ms_of_token(
            text(c, "decision_id"),
            c["iat"].as_i64().unwrap(),
            text(c, "jti"),
        )
        .ok_or("decision_binding")?;
        Ok(json!({"sealed_at_ms": ms}))
    });
}

/// The listed certificates as the vectors give them, `(cert, sig)`, unchecked: the library refuses one
/// that cannot be spliced ([`replay_record_without_binding`]).
fn certificate_parts(c: &Value) -> Vec<(Vec<u8>, Vec<u8>)> {
    c["certificates"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| (bytes(x, "cert"), bytes(x, "sig")))
        .collect()
}

/// The listed certificates a resolver can hand out: only those [`SealKeyCertBody::from_parts`] accepts.
fn certificates(c: &Value) -> Vec<SealKeyCertBody> {
    certificate_parts(c)
        .iter()
        .filter_map(|(cert, sig)| SealKeyCertBody::from_parts(cert, sig).ok())
        .collect()
}

fn read_record(c: &Value) -> Result<(CommitmentDigestVersion, [u8; 32], RecordV7), String> {
    replay_record_without_binding(
        &bytes(c, "record"),
        &certificate_parts(c),
        text(c, "decision_id"),
        &key32(c, "signing_key"),
    )
}

const RECORD_NAMES: &[(&str, &str)] = &[
    ("record_trailer_unknown", "record_v7_trailer_unknown"),
    ("record_trailer_order", "record_v7_trailer_order"),
    ("record_trailer_body", "record_v7_trailer_body"),
    ("record_format_id", "record_v7_format_id"),
    ("record_truncated", "record_v7_truncated"),
    ("record_dictionary_unknown", "record_v7_dictionary_unknown"),
    ("record_form_byte", "record_v7_form_byte"),
    ("record_not_canonical", "record_v7_not_canonical"),
    ("record_cert_splice", "record_v7_cert_splice"),
    ("record_cert_ref_missing", "record_v7_cert_ref_missing"),
    // One decoder error covers the bytes past the end of a body.
    ("record_trailer_body", "record_v7_trailing_bytes"),
    // A length or a text that does not read is one error in the decoder.
    ("record_not_canonical", "record_v7_truncated"),
    ("record_not_utf8", "record_v7_truncated"),
    // So is every byte of a form, a confidence too.
    ("confidence", "record_v7_form_byte"),
    // The decoder reads a Gate body v1 with the old rule for its env.
    ("gate_body_version", "gate_env_binding"),
    // The payload is parsed before the statement is selected.
    ("statement_doubled_member", "token_payload"),
    ("statement_json", "token_payload"),
    // The rest is as in the sections above and below.
    ("statement_domain_unknown", "statement_domain_not_v6"),
    ("digest_mismatch", "commitment_digest_mismatch"),
    // One rule for no gate and for another kind; the voter check has its own words.
    (
        "person_decision_without_gate",
        "person_decision_without_route",
    ),
    ("person_decision_malformed", "UnsupportedMethod"),
    ("person_decision_malformed", "Malformed"),
    ("person_decision_window", "Malformed"),
    ("person_decision_signature", "BadSignature"),
];

fn read_whole(c: &Value) -> Result<Value, String> {
    let (version, digest, rec) = read_record(c)?;
    let before = match content_state(Some(&rec), ReadAs::Exported, |_, _| PartOutcome::NotTried) {
        // Parts have to be fetched first; a part over the limits needs no fetch.
        ContentState::NotAvailableNow | ContentState::Missing => Value::Null,
        s => json!(s.as_str()),
    };
    Ok(
        json!({"digest_version": version_number(version), "commitment_digest": hex(&digest),
            "items": rec.items.as_ref().map(items_json).unwrap_or_default(),
            "requester": rec.requester.as_ref().map(|r| json!({"kind": r.kind, "id": r.id})),
            "content_state_before_parts": before}),
    )
}

#[test]
fn records_cases() {
    replay(&section("records"), 200, 30, RECORD_NAMES, read_whole);
}

#[test]
fn amount_records_cases() {
    let names = &[("digest_mismatch", "commitment_digest_mismatch")];
    replay(&amounts("records"), 7, 4, names, read_whole);
}

fn named_record(name: &str) -> Value {
    section("records")
        .into_iter()
        .find(|c| c["name"] == name)
        .unwrap_or_else(|| panic!("no record {name}"))
}

/// audit 185 trap 1: one constant, 16,777,216 bytes. A record longer than that is refused
/// `record_too_long` before any other check (here its first byte is not even a version); a record of
/// exactly that length is not refused for its length.
#[test]
fn a_record_over_sixteen_mib_is_refused_for_its_length_first() {
    assert_eq!(record_v8::RECORD_BYTES_MAX, 16_777_216);
    let c = named_record("certificate_cut_out");
    let certs = certificate_parts(&c);
    let read = |b: &[u8]| {
        replay_record_without_binding(
            b,
            &certs,
            text(&c, "decision_id"),
            &key32(&c, "signing_key"),
        )
        .map(|_| ())
    };
    let mut record = bytes(&c, "record");
    read(&record).expect("the base record is accepted");
    record.resize(record_v8::RECORD_BYTES_MAX, 0);
    let at_max = read(&record).unwrap_err();
    assert!(!at_max.contains("record_too_long"), "{at_max}");
    record.push(0);
    assert!(read(&record).unwrap_err().ends_with("record_too_long"));
    let junk = vec![0xffu8; record_v8::RECORD_BYTES_MAX + 1];
    assert!(read(&junk).unwrap_err().ends_with("record_too_long"));
    assert!(!read(&junk[1..]).unwrap_err().contains("record_too_long"));
}

/// audit 185 trap 7: a certificate the record resolves to, with an empty `cert`, is refused
/// `record_cert_splice` (v8 SPEC "Token form 1"); it is never spliced into the token.
#[test]
fn a_resolved_empty_certificate_is_a_splice_refusal() {
    use sha2::{Digest, Sha256};
    let c = named_record("certificate_cut_out");
    let cert = SealKeyCertBody::from_parts(
        &bytes(&c["certificates"][0], "cert"),
        &bytes(&c["certificates"][0], "sig"),
    )
    .unwrap();
    let mut record = bytes(&c, "record");
    let r = cert.cert_ref();
    let at = record.windows(32).position(|w| w == r).unwrap();
    let empty_ref: [u8; 32] = Sha256::digest([]).into();
    record[at..at + 32].copy_from_slice(&empty_ref);
    let empty = SealKeyCertBody {
        cert: Vec::new(),
        sig: cert.sig,
    };
    let e = RecordV7::decode(&record, &|q| (*q == empty_ref).then(|| empty.clone())).unwrap_err();
    assert_eq!(e.code(), "record_v7_cert_splice");
    // The parts reader of the vectors' certificates: empty cert or a sig that is not 64 bytes.
    let sig = bytes(&c["certificates"][0], "sig");
    for (cert, sig) in [
        (&b""[..], &sig[..]),
        (&b"c"[..], &sig[..63]),
        (&b"c"[..], &[&sig[..], &[0]].concat()[..]),
        (&b"c"[..], &b""[..]),
    ] {
        assert_eq!(
            SealKeyCertBody::from_parts(cert, sig).unwrap_err().code(),
            "record_v7_cert_splice"
        );
    }
}

/// audit 185 trap 7, at the library: a listed certificate with an empty `cert` or a `sig` that is not 64
/// bytes refuses the record `record_v7_cert_splice` in [`replay_record_without_binding`] itself; a
/// caller hands the parts as listed and needs no check of its own.
#[test]
fn the_library_refuses_a_listed_certificate_that_cannot_be_spliced() {
    let c = named_record("certificate_signature_63_bytes");
    let parts = certificate_parts(&c);
    assert_eq!(parts[0].1.len(), 63);
    let read = |p: &[(Vec<u8>, Vec<u8>)]| {
        replay_record_without_binding(
            &bytes(&c, "record"),
            p,
            text(&c, "decision_id"),
            &key32(&c, "signing_key"),
        )
        .map(|_| ())
        .unwrap_err()
    };
    assert!(
        read(&parts).ends_with("record_v7_cert_splice"),
        "{}",
        read(&parts)
    );
    let base = certificate_parts(&named_record("certificate_cut_out"));
    let (cert, sig) = &base[0];
    for bad in [
        (Vec::new(), sig.clone()),
        (cert.clone(), sig[..63].to_vec()),
        (cert.clone(), [&sig[..], &[0]].concat()),
        (cert.clone(), Vec::new()),
    ] {
        let e = read(&[bad]);
        assert!(e.ends_with("record_v7_cert_splice"), "{e}");
    }
}

/// The whole check refuses every record of the vectors: none has a certificate from a pinned issuer.
#[test]
fn the_public_check_refuses_every_record_of_the_vectors() {
    let mut for_the_certificate = 0;
    for c in section("records") {
        let certs = certificates(&c);
        let Ok(rec) = RecordV7::decode(&bytes(&c, "record"), &|r| {
            certs.iter().find(|x| x.cert_ref() == *r).cloned()
        }) else {
            continue;
        };
        let pinned = format!(
            "aid:pubkey:{}",
            URL_SAFE_NO_PAD.encode(key32(&c, "signing_key"))
        );
        let e = verify_record_v7_sealed_for(
            &pinned,
            &rec,
            Some("live"),
            NOW,
            text(&c, "decision_id"),
            1,
        )
        .unwrap_err();
        if c["accept"] == true {
            assert!(e.contains("seal-key"), "{}", c["name"]);
            for_the_certificate += 1;
        }
    }
    assert_eq!(for_the_certificate, 30);
}

fn state_of(c: &Value, records: &[Value]) -> (bool, ContentState) {
    let read_as = match text(c, "read_as") {
        "entry" => ReadAs::Entry,
        "exported" => ReadAs::Exported,
        x => panic!("read_as {x}"),
    };
    let Some(name) = c["record"].as_str() else {
        return (
            false,
            content_state(None, read_as, |_, _| PartOutcome::NotTried),
        );
    };
    let v = records.iter().find(|r| r["name"] == name).unwrap();
    let certs = certificates(v);
    let decoded = RecordV7::decode(&bytes(v, "record"), &|r| {
        certs.iter().find(|x| x.cert_ref() == *r).cloned()
    })
    .unwrap();
    let id = text(v, "decision_id");
    let tenant = id.split(':').nth(1).unwrap();
    let state = content_state(Some(&decoded), read_as, |item, secret| {
        match c["store"][secret.position.to_string()].as_str() {
            None => PartOutcome::NotTried,
            Some("unreachable") => PartOutcome::Unreachable,
            Some("absent") => PartOutcome::Missing,
            Some(stored) => {
                match open_part(item, &secret.key, &secret.salt, tenant, id, &unhex(stored)) {
                    Ok(_) => PartOutcome::Opened,
                    Err(_) => PartOutcome::Missing,
                }
            }
        }
    });
    (read_record(v).is_ok(), state)
}

#[test]
fn content_states_cases() {
    let (cases, records) = (section("content_states"), section("records"));
    assert_eq!(cases.len(), 18);
    for c in &cases {
        let (verified, state) = state_of(c, &records);
        let answer = if state.answer(verified) { "yes" } else { "no" };
        assert_eq!(
            json!({"verified": verified, "content_state": state.as_str(), "answer": answer}),
            json!({"verified": c["verified"], "content_state": c["content_state"], "answer": c["answer"]}),
            "{}",
            c["name"]
        );
        assert_eq!(ContentState::from_word(state.as_str()), Some(state));
    }
}

#[test]
fn a_state_this_reader_does_not_know_is_not_complete() {
    let u = &vectors()["unknown_state"];
    assert_eq!(u["client_reads_it_as"], "not complete");
    assert_ne!(
        ContentState::from_word(text(u, "state")),
        Some(ContentState::Complete)
    );
}

fn form_result(r: Result<ProofReport, ProofError>) -> Result<Value, String> {
    let r = r.map_err(|e| e.to_string())?;
    Ok(json!({"commitment_digest": hex(&r.commitment_digest),
        "content_state": r.content_state.as_str(), "answer": if r.answer { "yes" } else { "no" },
        "requester_not_shown": r.requester_not_shown}))
}

const FORM_NAMES: &[(&str, &str)] = &[
    ("digest_mismatch", "commitment_digest_mismatch"),
    ("digest_length", "slot_length_not_32"),
    ("gate_body_version", "gate_seal_body_unknown_version"),
    ("public_gate_v1", "gate_v1_and_v2"),
    ("gate_body_form", "gate_v2_truncated"),
    ("gate_body_form", "gate_v3_truncated"),
    ("gate_body_form", "gate_v2_trailing_bytes"),
    ("gate_body_form", "gate_v3_not_canonical"),
    // This reader checks the explanation before it reads the Gate body.
    ("gate_body_form", "explanation_digest_mismatch"),
    // One rule for no gate and for another kind; the voter check has its own words.
    (
        "person_decision_without_gate",
        "person_decision_without_route",
    ),
    ("person_decision_malformed", "UnsupportedMethod"),
    ("person_decision_window", "Malformed"),
    ("person_decision_signature", "BadSignature"),
];

#[test]
fn public_form_cases_from_protobuf() {
    replay(&section("public_form"), 128, 32, FORM_NAMES, |c| {
        form_result(replay_public_form_without_binding(
            &bytes(c, "protobuf"),
            &key32(c, "signing_key"),
            c["decision_id"].as_str(),
        ))
    });
}

/// `fields` in the REST form: every byte field as a list of numbers, the two new objects as given.
fn rest_form(c: &Value) -> Value {
    fn list(v: &mut Value) {
        if let Some(h) = v.as_str() {
            *v = json!(unhex(h));
        }
    }
    let mut f = c["fields"].clone();
    f["signed_artifact"] = json!(f["signed_artifact"].as_str().unwrap_or("").as_bytes());
    for k in ["explanation_digest", "governing_doc_sha256"] {
        if f.get(k).is_some() {
            list(&mut f[k]);
        }
    }
    if f["selection"].get("rules_digest").is_some() {
        list(&mut f["selection"]["rules_digest"]);
    }
    for e in f["explanation"].as_array_mut().into_iter().flatten() {
        for k in ["content_digest", "signature", "signer_certificate"] {
            if e["voter_verification"].get(k).is_some() {
                list(&mut e["voter_verification"][k]);
            }
        }
    }
    for k in ["items", "requester"] {
        f.as_object_mut().unwrap().remove(k);
        if let Some(o) = c["new_fields_rest"].get(k) {
            f[k] = o.clone();
        }
    }
    f
}

#[test]
fn public_form_cases_from_json() {
    let all = section("public_form");
    let (json_cases, bytes_only): (Vec<_>, Vec<_>) =
        all.into_iter().partition(|c| c.get("fields").is_some());
    // Faults of the bytes, or of a token that is not text: JSON cannot say them.
    let names: Vec<&str> = bytes_only.iter().map(|c| text(c, "name")).collect();
    assert_eq!(
        names,
        [
            "token_not_ascii",
            "token_not_ascii_but_utf8",
            "wire_explanation_kind_0",
            "wire_explanation_kind_7",
            "wire_confidence_above_1",
            "wire_text_not_utf8",
            "wire_cut_off",
            "wire_group_not_closed",
            "wire_group_closed_with_another_number",
            "wire_field_number_0",
        ]
    );
    // JSON's selection holds a 32-byte array, so a digest of another length ends before the selection rule.
    let names = [FORM_NAMES, &[("selection_body", "proof_malformed")]].concat();
    replay(&json_cases, 118, 32, &names, |c| {
        form_result(replay_public_json_without_binding(
            &rest_form(c),
            &key32(c, "signing_key"),
            c["decision_id"].as_str(),
        ))
    });
}

/// The refusals of spec §12 step 3 (gate, env, explanation digest, selection, a person's route,
/// signature and voter record) that the vectors carry on a public form.
const STEP_3: &[&str] = &[
    "explanation_digest_mismatch",
    "gate_body_form",
    "gate_body_version",
    "gate_v3_person_decided_unit_ref",
    "person_decision_content_mismatch",
    "person_decision_malformed",
    "person_decision_signature",
    "person_decision_window",
    "person_decision_without_gate",
    "person_decision_without_route",
    "person_decisions_too_many",
    "public_env_missing",
    "public_gate_v1",
    "route_without_person",
    "seal_answer_on_escalate",
    "seal_empty_action",
    "seal_person_decided_not_escalate",
    "seal_person_decided_unchecked",
    "seal_person_decided_with_explore",
    "selection_body",
];

/// audit 185 trap 4: content that is not shown (items and requester as hashes only, a held item, an
/// unknown critical item) is a state reported only after everything of step 3 passed. Each step-3
/// refusal of the vectors, given hidden content as well, is refused with that same refusal: never
/// `not_shown`, never accepted, never `unknown_item`.
#[test]
fn hidden_content_never_hides_a_step_3_refusal() {
    let all = section("public_form");
    let hidden = |name: &str| {
        all.iter()
            .find(|c| c["name"] == name)
            .unwrap_or_else(|| panic!("no {name}"))["new_fields_rest"]
            .clone()
    };
    let injections = [
        hidden("hashes_only"),
        hidden("hashes_only_held_content"),
        hidden("hidden_unknown_item"),
    ];
    let mut n = 0;
    for c in all.iter().filter(|c| {
        c["accept"] == false
            && c.get("fields").is_some()
            && STEP_3.contains(&c["rule"].as_str().unwrap_or(""))
    }) {
        let run = |f: &Value| {
            replay_public_json_without_binding(
                f,
                &key32(c, "signing_key"),
                c["decision_id"].as_str(),
            )
            .map_err(|e| e.to_string())
        };
        let base = rest_form(c);
        let refused = run(&base).expect_err(text(c, "name"));
        for inject in &injections {
            let mut f = base.clone();
            for k in ["items", "requester"] {
                f.as_object_mut().unwrap().remove(k);
                if let Some(o) = inject.get(k) {
                    f[k] = o.clone();
                }
            }
            match run(&f) {
                Err(e) => assert_eq!(e, refused, "{}", c["name"]),
                Ok(r) => panic!("{}: accepted as {}", c["name"], r.content_state.as_str()),
            }
        }
        n += 1;
    }
    assert_eq!(n, 44);
}

/// The public functions refuse every case the replay accepts, and for the certificate alone.
#[test]
fn the_public_checks_refuse_every_public_form_of_the_vectors() {
    let mut n = 0;
    for c in section("public_form")
        .iter()
        .filter(|c| c["accept"] == true)
    {
        let pinned = format!(
            "aid:pubkey:{}",
            URL_SAFE_NO_PAD.encode(key32(c, "signing_key"))
        );
        let id = c["decision_id"].as_str();
        for e in [
            verify_commitment_protobuf(&bytes(c, "protobuf"), &pinned, id, None, NOW),
            verify_commitment_document(&rest_form(c).to_string(), &pinned, id, None, NOW),
        ] {
            let e = e.unwrap_err().to_string();
            assert!(e.contains("seal-key"), "{}", c["name"]);
        }
        n += 1;
    }
    assert_eq!(n, 32);
}

#[test]
fn public_json_cases() {
    replay(&section("public_json"), 39, 14, &[], |c| {
        let form = match text(c, "form") {
            "rest" => JsonBytes::Rest,
            "bundle" => JsonBytes::Bundle,
            x => panic!("form {x}"),
        };
        let (items, requester) =
            json_items_and_requester(&c["fields"], form).map_err(|e| e.to_string())?;
        let mut out = json!({});
        if let Some(i) = items {
            out["items"] = json!({"digest": hex(&i.digest), "critical_types": i.critical_types});
            if let Some(raw) = i.raw {
                out["items"]["raw"] = json!(hex(&raw));
            }
        }
        if let Some(r) = requester {
            out["requester"] = json!({"digest": hex(&r.digest)});
            if let Some(raw) = r.raw {
                out["requester"]["raw"] = json!(hex(&raw));
            }
        }
        Ok(out)
    });
}

#[test]
fn bundle_manifest_cases() {
    replay(&section("bundle_manifest"), 19, 5, &[], |c| {
        let files: Vec<&str> = c["files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f.as_str().unwrap())
            .collect();
        let commitment = files.contains(&"commitment.json").then_some(&c["fields"]);
        check_part_names_and_withheld(files.iter().copied(), c.get("withheld"), commitment)
            .map_err(|e| e.to_string())?;
        Ok(Value::Null)
    });
}

/// The refusals of the writer's door are a server's answers. This verifier runs offline and calls no
/// server, so it has nothing that classifies them; only the list itself is pinned.
#[test]
fn the_errors_are_only_a_list_here() {
    let codes: Vec<_> = section("errors")
        .iter()
        .map(|e| {
            assert_eq!(e["means_seam_is_away"], false);
            (e["reason_code"].clone(), e["http"].as_u64().unwrap())
        })
        .collect();
    assert_eq!(
        json!(codes),
        json!([
            ["entry_too_large", 413],
            ["text_budget", 413],
            ["too_many_messages", 413],
            ["part_too_large", 413],
            ["too_many_items", 413],
            ["no_content_store", 409],
            [null, 429]
        ])
    );
}

#[test]
fn the_constants_and_limits_are_the_vectors() {
    let v = vectors();
    let k = &v["constants"];
    assert_eq!(text(k, "items_hash_none"), hex(&items_hash(&[])));
    assert_eq!(text(k, "requester_hash_none"), hex(&requester_hash(&[])));
    assert_eq!(
        text(k, "digest_domain").as_bytes(),
        seam_verify::commitment::COMMITMENT_DIGEST_DOMAIN_V8
    );
    assert_eq!(text(k, "critical_types_none"), hex(&0u64.to_be_bytes()));
    // The strict Ed25519 check is the dalek one: it must take none of these as a key.
    let small = k["ed25519_small_order_y"].as_array().unwrap();
    assert_eq!(small.len(), 5);
    for y in small {
        for sign in [0u8, 0x80] {
            let mut key: [u8; 32] = unhex(y.as_str().unwrap()).try_into().unwrap();
            key[31] |= sign;
            assert!(ed25519_dalek::VerifyingKey::from_bytes(&key)
                .map(|k| k.is_weak())
                .unwrap_or(true));
        }
    }
    let l = &v["reader_limits"];
    assert_eq!(l["items"], record_v8::ITEMS_MAX);
    assert_eq!(l["items_body"], record_v8::ITEMS_BODY_MAX);
    assert_eq!(l["plain_max"], seam_verify::parts::PART_PLAIN_MAX);
    assert_eq!(l["stored_max"], seam_verify::parts::PART_STORED_MAX);
    let own = |plain: u32, stored: u32| {
        let mut v = vec![1, 0, 1];
        v.extend(1u32.to_be_bytes());
        v.extend(plain.to_be_bytes());
        v.extend(stored.to_be_bytes());
        v.extend([0; 64]);
        HeldItem::parse(&v).is_ok()
    };
    assert_eq!(
        (l["plain_min"].as_u64(), l["stored_min"].as_u64()),
        (Some(1), Some(42))
    );
    assert_eq!([own(1, 42), own(0, 42), own(1, 41)], [true, false, false]);
}

fn of(name: &str, part: &str) -> Vec<Value> {
    file(name)[part].as_array().unwrap().clone()
}

#[test]
fn allocation_v2_cases() {
    replay(
        &of("allocation-v2/vectors.json", "bodies"),
        48,
        13,
        &[],
        |c| {
            let a = decode_allocation_v2(&bytes(c, "body"))?;
            let (kind, rules) = a.case_kind.unzip();
            let (experiment, snapshot) = a.test.unzip();
            let unit = a.unit.as_ref();
            Ok(
                json!({"mode": a.mode, "option": a.option, "option_version": a.option_version,
            "share_bp": a.share_bp, "decision_point": a.decision_point, "case_kind": kind,
            "case_kind_rules_version": rules, "no_unit": unit.is_none(),
            "unit_tag": unit.map(|u| hex(&u.tag)), "bucket_version": unit.map(|u| u.bucket_version),
            "unit_key_id": unit.map(|u| hex(&u.key_id)), "experiment_id": experiment,
            "snapshot_id": snapshot}),
            )
        },
    );
}

const GATE_V4: &str = "gate-v4/vectors.json";

#[test]
fn gate_v4_body_cases() {
    replay(&of(GATE_V4, "bodies"), 51, 12, &[], |c| {
        let raw = bytes(c, "body");
        let g = decode_gate_body_v4(&raw).map_err(|e| e.rule())?;
        Ok(
            json!({"seal_kind": 7, "reason": g.reason, "outage_since_ms": g.outage_since_ms,
            "given_up_at_ms": g.given_up_at_ms, "settings_confirmed_at_ms": g.settings_confirmed_at_ms,
            "terms_rev": g.terms_rev, "settings_digest": hex(&g.settings_digest),
            "case_digest": hex(&g.case_digest),
            "expired_answer_digest": g.expired_answer_digest.map(|d| hex(&d)), "domain": g.domain,
            "gate_digest": hex(&gate_digest_v2(&raw))}),
        )
    });
}

#[test]
fn gate_v4_person_cases() {
    replay(&of(GATE_V4, "person"), 8, 2, &[], |c| {
        let e = &c["entry"];
        let ms = |k: &str| e[k].as_u64().unwrap();
        let content = person_decision_content(
            text(e, "tenant"),
            text(e, "namespace"),
            text(c, "decision_id"),
            &key32(c, "case_digest"),
            text(c, "action"),
        );
        if hex(&content) != text(e, "content_digest") {
            return Err("person_decision_content_mismatch".into());
        }
        let signer = PersonDecisionSigner {
            issuer: text(e, "issuer"),
            audience: text(e, "audience"),
            voter_aid: text(e, "principal"),
            participant: text(e, "participant"),
            issued_at_ms: ms("issued_at_ms"),
            expires_at_ms: ms("expires_at_ms"),
            reason: text(e, "reason"),
        };
        let signed = person_decision_signed(&signer, &content);
        if !person_decision_signature_ok(signer.voter_aid, &signed, &bytes(e, "signature")) {
            return Err("person_decision_signature".into());
        }
        Ok(json!({"content": hex(&content), "signed": hex(&signed)}))
    });
}

#[test]
fn gate_v4_records_cases() {
    let names = &[
        ("digest_mismatch", "commitment_digest_mismatch"),
        ("record_trailer_body", "record_v7_trailer_body"),
        ("person_decision_malformed", "UnsupportedMethod"),
        ("person_decision_window", "Malformed"),
        ("person_decision_signature", "BadSignature"),
    ];
    replay(&of(GATE_V4, "records"), 31, 5, names, |c| {
        let (version, digest, rec) = replay_record_without_binding(
            &bytes(c, "record"),
            &[] as &[(Vec<u8>, Vec<u8>)],
            text(c, "decision_id"),
            &key32(c, "signing_key"),
        )?;
        let (gate, _) = rec.gate_v2.as_ref().ok_or("no gate")?;
        let mut entries = rec.commitment.explanation.iter();
        let person = entries.rfind(|e| e.kind == "person_decision");
        Ok(
            json!({"digest_version": version_number(version), "commitment_digest": hex(&digest),
            "seal_kind": gate.seal_kind().map(|k| k.byte()), "action": rec.commitment.action,
            "participant": person.map(|e| &e.participant),
            "case_digest": gate.v4().map(|g| hex(&g.case_digest))}),
        )
    });
}

const TOOK_PART: &str = "v8/took-part-vectors.json";

fn took_part_json(t: &TookPart) -> Value {
    json!({"participants": t.participants, "senders": t.senders().collect::<Vec<_>>(),
        "schema_version": t.schema_version, "non_promotable": t.non_promotable,
        "policy_rules_digest": t.policy_rules_digest.map(|d| hex(&d))})
}

#[test]
fn took_part_cases() {
    replay(&of(TOOK_PART, "took_part"), 14, 5, &[], |c| {
        TookPart::decode(&bytes(c, "body"))
            .map(|t| took_part_json(&t))
            .map_err(|e| match e {
                TookPartError::Version => "record_trailer_unknown".into(),
                TookPartError::Malformed => "record_trailer_body".into(),
            })
    });
}

#[test]
fn took_part_records_cases() {
    let names = &[
        ("record_trailer_order", "record_v7_trailer_order"),
        ("record_trailer_body", "record_v7_trailer_body"),
    ];
    replay(&of(TOOK_PART, "took_part_records"), 10, 6, names, |c| {
        let mut out = read_whole(c)?;
        let (_, _, rec) = read_record(c)?;
        out["took_part"] = rec.took_part.as_ref().map_or(Value::Null, took_part_json);
        Ok(out)
    });
}

const STAMPS: &str = "v8/stamp-vectors.json";

#[test]
fn context_names_and_their_digest() {
    let names = of(STAMPS, "context_hash");
    assert_eq!(names.len(), 5);
    for c in &names {
        assert_eq!(context_name(&bytes(c, "content")), text(c, "ctx_ref"));
    }
    let digests = of(STAMPS, "context_digest");
    assert_eq!(digests.len(), 7);
    for c in &digests {
        let contexts: Vec<_> = c["contexts"].as_array().unwrap().iter().collect();
        let contexts: Vec<_> = contexts
            .iter()
            .map(|x| {
                (
                    text(x, "ctx_ref"),
                    text(x, "fidelity"),
                    text(x, "classification"),
                )
            })
            .collect();
        assert_eq!(hex(&context_digest(&contexts)), text(c, "context_digest"));
    }
}

#[test]
fn stamp_state_cases() {
    replay(&of(STAMPS, "stamp_state"), 21, 15, &[], |c| {
        let names: Option<Vec<String>> = serde_json::from_value(c["contexts"].clone()).unwrap();
        let state = stamp_state(names.as_deref(), opt_bytes(c, "envelope").as_deref())?;
        Ok(json!(state.as_str()))
    });
}

#[test]
fn stamp_records_cases() {
    let names = &[
        ("digest_mismatch", "commitment_digest_mismatch"),
        ("record_trailer_body", "record_v7_trailer_body"),
    ];
    replay(&of(STAMPS, "stamp_records"), 8, 6, names, |c| {
        let (_, digest, rec) = read_record(c)?;
        let contexts = rec.selection.as_ref().map(|s| s.context_names());
        let stamp = stamp_state(contexts.as_deref(), opt_bytes(c, "envelope").as_deref())?;
        Ok(
            json!({"commitment_digest": hex(&digest), "contexts": contexts, "stamp": stamp.as_str()}),
        )
    });
}

// ----- whole records of every seal kind (section 17 of the page) -------------------------------------

/// A whole record beside its clear header: every value of `result` but the seal reason, which this reader checks
/// and does not show. The answer's own signature is checked as well, without the key's time window.
fn read_kind(c: &Value) -> Result<Value, String> {
    let header = RecordHeaderV1::decode(&bytes(c, "header")).map_err(|e| e.to_string())?;
    let id = header.decision_id.to_string();
    let (version, digest, rec) = replay_record_without_binding(
        &bytes(c, "record"),
        &[] as &[(Vec<u8>, Vec<u8>)],
        &id,
        &key32(c, "signing_key"),
    )?;
    let gate = rec.gate_v2.as_ref().map(|(g, _)| g);
    let outage = gate.and_then(|g| g.v4());
    if outage.is_some() {
        header.outage_case().map_err(|e| e.rule().to_owned())?;
    }
    let facts = gate.and_then(facts_of);
    assert_eq!(gate_answer_word(gate), facts.as_ref().map(|_| "read"));
    let answer_terms_rev = gate.and_then(|g| g.block()).map(|(_, compact)| {
        let key = &file("answer-v4/vectors.json")["keys"][0];
        let key = GateAnswerKey {
            key_id: text_of(&key["key_id"]),
            public_key: unhex(key["public_key"].as_str().unwrap())
                .try_into()
                .unwrap(),
            not_before_ms: 0,
            not_after_ms: None,
        };
        let context = GateAnswerContext {
            tenant: header.decision_id.tenant(),
            env: "live",
            flow_id: header.decision_id.flow_id(),
            domain: "loans",
            attempt_id: &id,
        };
        let read = read_compact_gate_answer_v4(compact, &context, &[key]);
        read.expect("the answer in the record").answer["limits"]["version"].clone()
    });
    let (role, tag) = header.event.expect("an event tag");
    let kind = gate.map(|g| g.seal_kind().map_or(2, |k| k.byte()));
    let person = rec
        .commitment
        .explanation
        .iter()
        .find(|e| e.kind == "person_decision");
    let case_digest = outage
        .map(|o| o.case_digest)
        .or(facts.as_ref().map(|f| f.inputs_hash));
    Ok(json!({
        "event_tag": hex(&tag.mac), "event_tag_key_id": hex(&tag.kid), "event_tag_role": role as u8,
        "waiting_case_id": header.waiting_case_id.as_ref().map(ToString::to_string),
        "digest_version": version_number(version), "commitment_digest": hex(&digest),
        "seal_kind": kind, "action": rec.commitment.action,
        "participant": person.map(|e| &e.participant),
        "case_digest": case_digest.map(|d| hex(&d)),
        "unit_digest": facts.as_ref().map(|f| match &f.unit {
            AnswerUnit::DecisionId { digest } | AnswerUnit::BusinessEvent { digest, .. } => hex(digest),
        }),
        "unit_ref": gate.and_then(|g| g.unit_ref()).map(ToString::to_string),
        "governing_doc_sha256": rec.commitment.governing_doc_sha256.as_deref().map(hex),
        "terms_rev": outage.map(|o| o.terms_rev), "answer_terms_rev": answer_terms_rev,
        "items": rec.items.as_ref().map(items_json).unwrap_or_default(),
        "requester": rec.requester.as_ref().map(|r| json!({"kind": r.kind, "id": r.id})),
        "contexts": rec.selection.as_ref().map(|s| s.context_names()),
        "allocation": rec.allocation.as_ref().map(|a| json!({
            "mode": a.mode, "option": a.option, "option_version": a.option_version, "share_bp": a.share_bp,
            "decision_point": a.decision_point, "case_kind": a.case_kind.as_ref().map(|k| &k.0),
            "case_kind_rules_version": a.case_kind.as_ref().map(|k| &k.1), "no_unit": a.unit.is_none(),
            "unit_tag": a.unit.as_ref().map(|u| hex(&u.tag)),
            "bucket_version": a.unit.as_ref().map(|u| u.bucket_version),
            "unit_key_id": a.unit.as_ref().map(|u| hex(&u.key_id)),
            "experiment_id": a.test.as_ref().map(|t| &t.0), "snapshot_id": a.test.as_ref().map(|t| &t.1),
        })),
        "took_part": rec.took_part.as_ref().map(took_part_json),
    }))
}

fn text_of(v: &Value) -> String {
    v.as_str().unwrap().to_owned()
}

#[test]
fn whole_records_of_every_seal_kind() {
    let mut cases = file("v8/kind-vectors.json")["records"]
        .as_array()
        .unwrap()
        .clone();
    for c in &mut cases {
        if let Some(result) = c["result"].as_object_mut() {
            result.remove("seal_reason").expect("a seal reason or null");
        }
    }
    let names = &[
        ("digest_mismatch", "commitment_digest_mismatch"),
        ("record_trailer_body", "record_v7_trailer_body"),
    ];
    replay(&cases, 27, 13, names, read_kind);
}
