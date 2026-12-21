//! The Record payload header, version 2: `02 | be32 id_day | be64 admitted_at_ms | facts_digest[32] |
//! P(decision_id) | P(key_ref) | be32 n | n x tag(36) | trust tag`.
//!
//! Every case here is built by hand from that layout; the frozen version 2 vectors are replayed in
//! `v8_parts_vectors.rs`. The decision id is the frozen version 1 vectors'; nothing here was written by the
//! runtime's own encoder.

use std::path::Path;

use seam_verify::stage_b::{record_body_aad, PayloadError, RecordHeaderV1, RecordV1};
use serde_json::Value;

const FACTS: [u8; 32] = [0xfa; 32];
const ADMITTED: u64 = 1_785_000_000_123;

fn vectors() -> Value {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../conformance/v7/entry_record_header_vectors.json");
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

fn id() -> (String, u32) {
    let v = vectors();
    let c = &v["cases"][0];
    (
        c["decision_id"].as_str().unwrap().to_owned(),
        u32::try_from(c["id_day"].as_u64().unwrap()).unwrap(),
    )
}

/// Tag number `i`; ascending in `i`.
fn tag(i: u16) -> [u8; 36] {
    let mut t = [0x11; 36];
    t[4..6].copy_from_slice(&i.to_be_bytes());
    t
}

fn frame(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&u32::try_from(b.len()).unwrap().to_le_bytes());
    out.extend_from_slice(b);
}

struct Header {
    version: u8,
    day_offset: u32,
    id: Option<String>,
    key_ref: &'static str,
    tags: Vec<[u8; 36]>,
    trust: Vec<u8>,
}

impl Header {
    fn new(tags: Vec<[u8; 36]>, trust: Vec<u8>) -> Self {
        Self {
            version: 2,
            day_offset: 0,
            id: None,
            key_ref: "kr-1",
            tags,
            trust,
        }
    }
    fn bytes(&self) -> Vec<u8> {
        let (did, day) = id();
        let mut b = vec![self.version];
        b.extend_from_slice(&(day + self.day_offset).to_be_bytes());
        b.extend_from_slice(&ADMITTED.to_be_bytes());
        if self.version == 2 {
            b.extend_from_slice(&FACTS);
        }
        frame(&mut b, self.id.as_deref().unwrap_or(&did).as_bytes());
        frame(&mut b, self.key_ref.as_bytes());
        b.extend_from_slice(&u32::try_from(self.tags.len()).unwrap().to_be_bytes());
        for t in &self.tags {
            b.extend_from_slice(t);
        }
        b.extend_from_slice(&self.trust);
        b
    }
}

fn payload(header: &[u8], body: &[u8]) -> Vec<u8> {
    let mut b = header.to_vec();
    frame(&mut b, body);
    b
}

fn full(t: [u8; 36]) -> Vec<u8> {
    [&[1u8][..], &t].concat()
}

/// The three decoders agree on a refusal: the header alone, the payload, and the payload's header only.
fn refused(header: &[u8], want: PayloadError, name: &str) {
    assert_eq!(RecordHeaderV1::decode(header), Err(want), "{name}: header");
    let p = payload(header, b"sealed");
    assert_eq!(RecordV1::decode(&p), Err(want), "{name}: payload");
    assert_eq!(
        RecordV1::decode_header(&p),
        Err(want),
        "{name}: header only"
    );
}

#[test]
fn every_trust_tag_form_decodes() {
    let two = vec![tag(1), tag(2)];
    let none = Header::new(two.clone(), vec![0]);
    let inline = Header::new(two.clone(), full(tag(9)));
    let index = Header::new(two, vec![2, 1]);
    for (name, h, want) in [
        ("none", none, None),
        ("inline", inline, Some(tag(9))),
        ("index", index, Some(tag(2))),
    ] {
        let b = h.bytes();
        let got = RecordHeaderV1::decode(&b).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(got.decision_id.to_string(), id().0, "{name}");
        assert_eq!(got.id_day(), id().1, "{name}");
        assert_eq!(got.admitted_at_ms, ADMITTED, "{name}");
        assert_eq!(got.key_ref, "kr-1", "{name}");
        assert_eq!(got.subject_tags.len(), 2, "{name}");
        let trust = got.trust_basis_tag.map(|t| {
            let mut x = [0u8; 36];
            x[..4].copy_from_slice(&t.kid);
            x[4..].copy_from_slice(&t.mac);
            x
        });
        assert_eq!(trust, want, "{name}");
        let p = payload(&b, b"sealed");
        let rec = RecordV1::decode(&p).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!((&rec.header, &rec.body[..]), (&got, &b"sealed"[..]));
        assert_eq!(RecordV1::decode_header(&p).as_ref(), Ok(&got), "{name}");
    }
}

#[test]
fn the_facts_digest_is_carried_by_v2_only() {
    let mut h = Header::new(vec![], vec![0]);
    let v2 = RecordHeaderV1::decode(&h.bytes()).unwrap();
    assert_eq!(v2.facts_digest, Some(FACTS));
    h.version = 1;
    let v1 = RecordHeaderV1::decode(&h.bytes()).unwrap();
    assert_eq!(v1.facts_digest, None);
}

#[test]
fn a_trust_tag_has_one_encoding() {
    let two = vec![tag(1), tag(2)];
    let e = PayloadError::TagPresence;
    for (name, trust) in [
        ("a subject tag in full", full(tag(2))),
        ("index out of range", vec![2, 2]),
        ("byte 3", vec![3]),
    ] {
        refused(&Header::new(two.clone(), trust).bytes(), e, name);
    }
    refused(&Header::new(vec![], vec![2, 0]).bytes(), e, "no tag at all");
    // A one-byte index reaches 256 tags. The 256th must be an index; the 257th cannot be one.
    let many: Vec<_> = (0..257).map(tag).collect();
    refused(
        &Header::new(many.clone(), full(tag(255))).bytes(),
        e,
        "tag 255 in full",
    );
    for trust in [vec![2, 255], full(tag(256))] {
        RecordHeaderV1::decode(&Header::new(many.clone(), trust).bytes()).unwrap();
    }
    // Version 1 has no index form, and may repeat a subject tag in full.
    let mut v1 = Header::new(two, vec![2, 1]);
    v1.version = 1;
    refused(&v1.bytes(), e, "v1 index");
    v1.trust = full(tag(2));
    RecordHeaderV1::decode(&v1.bytes()).unwrap();
}

#[test]
fn every_other_header_rule_holds_in_v2() {
    let mut h = Header::new(vec![tag(2), tag(1)], vec![0]);
    refused(&h.bytes(), PayloadError::TagOrder, "descending tags");
    h.tags = vec![tag(1), tag(1)];
    refused(&h.bytes(), PayloadError::TagOrder, "a repeated tag");
    h.tags.clear();
    h.day_offset = 1;
    refused(&h.bytes(), PayloadError::IdDay, "id day");
    h.day_offset = 0;
    h.key_ref = "";
    refused(&h.bytes(), PayloadError::EmptyKeyRef, "key ref");
    h.key_ref = "kr-1";
    h.id = Some("dec:x:y".into());
    refused(&h.bytes(), PayloadError::DecisionId, "decision id");
    h.id = None;

    let good = h.bytes();
    for n in 0..good.len() {
        let e = RecordHeaderV1::decode(&good[..n]);
        assert_eq!(e, Err(PayloadError::Malformed), "prefix {n}");
    }
    let long = [&good[..], &[0]].concat();
    assert_eq!(
        RecordHeaderV1::decode(&long),
        Err(PayloadError::TrailingBytes)
    );
    // The tag count overruns the bytes: refused before any tag is read.
    let mut n = good.clone();
    let at = n.len() - 5;
    n[at..at + 4].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(RecordHeaderV1::decode(&n), Err(PayloadError::Malformed));

    let empty = payload(&good, b"");
    assert_eq!(RecordV1::decode(&empty), Err(PayloadError::EmptyBody));
    assert_eq!(
        RecordV1::decode_header(&empty),
        Err(PayloadError::EmptyBody)
    );
    let long = [&payload(&good, b"x")[..], &[0]].concat();
    assert_eq!(RecordV1::decode(&long), Err(PayloadError::TrailingBytes));
    assert_eq!(
        RecordV1::decode_header(&long),
        Err(PayloadError::TrailingBytes)
    );
}

#[test]
fn a_v1_payload_labelled_2_is_the_wrong_version() {
    let mut h = Header::new(vec![tag(1)], vec![0]);
    h.version = 1;
    let mut b = h.bytes();
    b[0] = 2;
    refused(&b, PayloadError::Version, "v1 bytes labelled 2");
    // Any other version byte is the wrong version too.
    for v in [0, 3, 255] {
        b[0] = v;
        refused(&b, PayloadError::Version, "unknown version");
    }
    // A broken v2 header that is no v1 header either keeps its own refusal.
    let broken = Header::new(vec![tag(1)], vec![3]).bytes();
    refused(&broken, PayloadError::TagPresence, "broken v2");
}

#[test]
fn only_a_version_2_header_gives_the_body_aad() {
    let mut header = vec![2; 13];
    assert_eq!(
        record_body_aad(&header).unwrap(),
        b"seam.record-body.v1\x01"
    );
    assert_eq!(record_body_aad(&header[..12]), None);
    header[0] = 1;
    assert_eq!(record_body_aad(&header), None);
}
