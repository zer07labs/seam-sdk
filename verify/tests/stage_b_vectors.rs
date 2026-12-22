//! Stage B F1 identifiers, entry envelope v1 and entry payloads v1 against the hub-vendored vectors
//! (`conformance/v7/`, seamd-v0.162.0):
//!
//! * `session_uuid_v7_vectors.json`, `decision_id_v2_vectors.json`, `reserved_flow_id_vectors.json`;
//! * `entry_control_vectors.json`, `entry_record_header_vectors.json`, `entry_record_vectors.json`;
//! * `commitment_digest_v7_signed_vector.json` for the record bodies and the seal-key certificate
//!   entry, so [`verify_record_entry_v7`] runs end to end over real vectors.
//!
//! Every mutated vector is also re-derived here from its base case and its stated mutation, so a
//! refusal row cannot silently drift from what it claims to be. The files are vendored byte-for-byte by
//! the golden gate; they are not edited here.

use seam_verify::record_v7::RecordV7;
use seam_verify::stage_b::{
    entry_digest, entry_preimage, id_day, is_reserved_flow_id, open_window_ok, valid_flow_id,
    verify_record_entry_v7, ChainEnv, ChainKey, ControlEntry, ControlKind, ControlV1, DecisionIdV2,
    DecisionIdV2Error, EntryEnvelope, EntryError, EntryKind, PayloadError, RecordHeaderV1,
    RecordV1, SessionUuidV7, DAY_MS, DECISION_ID_V2_MAX, DECISION_ID_V2_PARTS_MAX, OPEN_WINDOW_MS,
    RESERVED_FLOW_IDS,
};
use serde_json::Value;
use sha2::{Digest, Sha256};

fn load(name: &str) -> Value {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../conformance/v7")
        .join(name);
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

fn rows<'a>(v: &'a Value, k: &str) -> &'a Vec<Value> {
    let r = v[k].as_array().unwrap_or_else(|| panic!("no {k}"));
    assert!(!r.is_empty(), "{k} is empty");
    r
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or_else(|| panic!("no string {k}"))
}

fn chain(v: &Value) -> ChainKey {
    ChainKey::new(
        s(v, "tenant"),
        s(v, "flow_id"),
        ChainEnv::parse(s(v, "env")).unwrap(),
        u32::try_from(v["version"].as_u64().unwrap()).unwrap(),
        u32::try_from(v["stripe"].as_u64().unwrap()).unwrap(),
    )
    .unwrap()
}

fn case<'a>(v: &'a Value, k: &str, name: &str) -> &'a Value {
    rows(v, k)
        .iter()
        .find(|c| c["name"] == name)
        .unwrap_or_else(|| panic!("no {k} {name}"))
}

/// Apply a vector's stated mutation to its base bytes.
fn mutate(base: &[u8], m: &Value) -> Vec<u8> {
    let mut b = base.to_vec();
    match s(m, "op") {
        "truncate" => {
            b.pop();
        }
        "append" => b.extend(unhex(s(m, "bytes_hex"))),
        "replace" => {
            let at = usize::try_from(m["at"].as_u64().unwrap()).unwrap();
            let with = unhex(s(m, "bytes_hex"));
            b[at..at + with.len()].copy_from_slice(&with);
        }
        op => panic!("unknown mutation {op}"),
    }
    b
}

/// `01 ‖ kind ‖ P(request_id) ‖ form ‖ P(body)`, u32le frames.
fn control_payload(kind: u8, request_id: &[u8], form: u8, body: &[u8]) -> Vec<u8> {
    let mut b = vec![1, kind];
    b.extend_from_slice(&u32::try_from(request_id.len()).unwrap().to_le_bytes());
    b.extend_from_slice(request_id);
    b.push(form);
    b.extend_from_slice(&u32::try_from(body.len()).unwrap().to_le_bytes());
    b.extend_from_slice(body);
    b
}

/// A clock inside every signed vector TCT's `[iat, exp]`.
const NOW: u64 = 1_800_000_000;

// ---------------------------------------------------------------------------------------------------
// Identifiers

#[test]
fn session_uuid_v7_vectors() {
    let v = load("session_uuid_v7_vectors.json");
    assert_eq!(v["open_window_ms"].as_u64(), Some(OPEN_WINDOW_MS));
    assert_eq!(v["day_ms"].as_u64(), Some(DAY_MS));
    let (mut acc, mut rej) = (0, 0);
    for u in rows(&v, "uuids") {
        let input = s(u, "input");
        match SessionUuidV7::parse(input) {
            Ok(id) => {
                assert_eq!(u["accept"], true, "{input} accepted");
                assert_eq!(Some(id.unix_ms()), u["unix_ms"].as_u64(), "{input}");
                assert_eq!(
                    Some(u64::from(id.id_day())),
                    u["id_day"].as_u64(),
                    "{input}"
                );
                assert_eq!(id.to_string(), input, "round trip");
                acc += 1;
            }
            Err(e) => {
                assert_eq!(u["accept"], false, "{input} refused: {e}");
                assert_eq!(e.code(), s(u, "error"), "{input}");
                rej += 1;
            }
        }
    }
    assert!(acc > 0 && rej > 0);
    for w in rows(&v, "open_window") {
        let (id, now) = (
            w["id_ms"].as_u64().unwrap(),
            w["leader_now_ms"].as_u64().unwrap(),
        );
        assert_eq!(Some(open_window_ok(id, now)), w["ok"].as_bool(), "{w}");
    }
    for d in rows(&v, "id_day") {
        assert_eq!(
            Some(u64::from(id_day(d["ms"].as_u64().unwrap()))),
            d["day"].as_u64(),
            "{d}"
        );
    }
}

#[test]
fn decision_id_v2_vectors() {
    let v = load("decision_id_v2_vectors.json");
    for a in rows(&v, "accept") {
        let input = s(a, "input");
        let id = DecisionIdV2::parse(input).unwrap_or_else(|e| panic!("{input}: {e}"));
        assert_eq!(id.tenant(), s(a, "tenant"));
        assert_eq!(id.flow_id(), s(a, "flow_id"));
        assert_eq!(id.placement().to_string(), s(a, "placement"));
        assert_eq!(id.session().to_string(), s(a, "uuid"));
        assert_eq!(id.to_string(), input, "round trip");
    }
    for r in rows(&v, "refuse") {
        let input = s(r, "input");
        let e = DecisionIdV2::parse(input).expect_err(input);
        assert_eq!(e.code(), s(r, "error"), "{}: {input}", s(r, "name"));
    }
}

/// The hub's `decision_id_cap` vectors (`conformance/v7/decision_ref_vectors.json`).
#[test]
fn decision_id_cap_vectors() {
    let v = load("decision_ref_vectors.json");
    let cap = &v["decision_id_cap"];
    assert_eq!((DECISION_ID_V2_PARTS_MAX, DECISION_ID_V2_MAX), (85, 128));
    assert_eq!(
        cap["parts_max"].as_u64(),
        Some(DECISION_ID_V2_PARTS_MAX as u64)
    );
    assert_eq!(cap["id_max"].as_u64(), Some(DECISION_ID_V2_MAX as u64));
    let cases = rows(cap, "cases");
    assert_eq!(cases.len(), 4);
    for c in cases {
        let (name, id) = (s(c, "name"), s(c, "decision_id"));
        assert_eq!(Some(id.len() as u64), c["id_len"].as_u64(), "{name}");
        match s(c, "expect") {
            "accept" => {
                let d = DecisionIdV2::parse(id).unwrap_or_else(|e| panic!("{name}: {e}"));
                assert_eq!((d.tenant(), d.flow_id()), (s(c, "tenant"), s(c, "flow_id")));
            }
            "decision_id_too_long" => {
                let e = DecisionIdV2::parse(id).expect_err(name);
                assert_eq!(e, DecisionIdV2Error::TooLong, "{name}");
                assert!(e.to_string().contains("decision_id_too_long"), "{name}");
            }
            other => panic!("{name}: unknown expect {other}"),
        }
    }
}

/// The cap is checked last: an over-long id that is also wrong elsewhere gets the earlier refusal.
#[test]
fn decision_id_cap_is_checked_last() {
    let long = "f".repeat(80);
    let bad = DecisionIdV2::parse(&format!("dec:{}:{long}:l:not-a-uuid", "a".repeat(10)));
    assert!(matches!(bad, Err(DecisionIdV2Error::Uuid(_))), "{bad:?}");
    let reserved = DecisionIdV2::parse(&format!(
        "dec:{}:_x{long}:l:0193a5b2-7c4e-7d10-8f00-000000000001",
        "a".repeat(10)
    ));
    assert_eq!(reserved, Err(DecisionIdV2Error::ReservedFlowId));
}

#[test]
fn reserved_flow_id_vectors() {
    let v = load("reserved_flow_id_vectors.json");
    let listed: Vec<&str> = rows(&v, "reserved_flow_ids")
        .iter()
        .map(|x| x.as_str().unwrap())
        .collect();
    assert_eq!(listed, RESERVED_FLOW_IDS);
    for c in rows(&v, "cases") {
        let f = s(c, "flow_id");
        assert_eq!(Some(valid_flow_id(f)), c["grammar_ok"].as_bool(), "{f}");
        assert_eq!(Some(is_reserved_flow_id(f)), c["reserved"].as_bool(), "{f}");
    }
}

// ---------------------------------------------------------------------------------------------------
// Entry envelope + Control payload

fn check_envelope(c: &Value, kind: EntryKind) -> EntryEnvelope {
    let name = s(c, "name");
    let bytes = unhex(s(c, "envelope_hex"));
    let e = EntryEnvelope::decode(&bytes).unwrap_or_else(|x| panic!("{name}: {x}"));
    assert_eq!(e.kind, kind, "{name}");
    assert_eq!(e.chain, chain(&c["chain"]), "{name}");
    assert_eq!(Some(e.flow_seq), c["flow_seq"].as_u64(), "{name}");
    assert_eq!(hex(&e.payload), s(c, "payload_hex"), "{name}");
    assert_eq!(e.encode(), bytes, "{name}: canonical");
    assert_eq!(
        hex(&entry_preimage(&e)),
        s(c, "entry_preimage_hex"),
        "{name}"
    );
    assert_eq!(
        hex(&entry_digest(&e)),
        s(c, "entry_digest_sha256"),
        "{name}"
    );
    e
}

#[test]
fn entry_control_vectors() {
    let v = load("entry_control_vectors.json");
    assert_eq!(s(&v, "entry_domain"), "seam-entry:v1");
    assert_eq!(v["kind_byte"].as_u64(), Some(4));
    for c in rows(&v, "cases") {
        let name = s(c, "name");
        let e = check_envelope(c, EntryKind::Control);
        let p = &c["payload"];
        let ctl = ControlEntry::decode(&e.payload).unwrap_or_else(|x| panic!("{name}: {x}"));
        assert_eq!(ctl.kind_name(), s(p, "control_kind"), "{name}");
        assert_eq!(
            Some(u64::from(unhex(s(c, "payload_hex"))[1])),
            p["control_kind_byte"].as_u64()
        );
        // `payload_version` is stated on the v2 cases; a v1 case leaves it out.
        assert_eq!(
            u64::from(ctl.version()),
            p["payload_version"].as_u64().unwrap_or(1),
            "{name}"
        );
        assert_eq!(ctl.request_id(), s(p, "request_id"), "{name}");
        assert_eq!(hex(ctl.body()), s(p, "body_hex"), "{name}");
        let form = if ctl.sealed() { "sealed" } else { "plain" };
        assert_eq!(form, s(p, "body_form"), "{name}");
        // v1 keeps refusing every v2 payload by its version byte (the seal-key certificate path).
        if ctl.version() == 2 {
            assert_eq!(
                ControlV1::decode(&e.payload).err().map(|x| x.code()),
                Some("payload_version"),
                "{name}"
            );
        }
        let b = &p["body"];
        match &ctl {
            ControlEntry::V1(_) => {}
            ControlEntry::Audit { body, .. } => {
                assert_eq!(body.action, s(b, "action"), "{name}");
                assert_eq!(body.entry_id, s(b, "entry_id"), "{name}");
                assert_eq!(body.subject, s(b, "subject"), "{name}");
                assert_eq!(body.reason, s(b, "reason"), "{name}");
                assert_eq!(
                    Some(body.occurred_at_ms),
                    b["occurred_at_ms"].as_u64(),
                    "{name}"
                );
                assert_eq!(body.actor.as_deref(), b["actor"].as_str(), "{name}");
                assert_eq!(Some(u64::from(body.count)), b["count"].as_u64(), "{name}");
                assert_eq!(hex(&body.ids_digest), s(b, "ids_digest_hex"), "{name}");
                assert_eq!(
                    hex(&body.domain_digest),
                    s(b, "domain_digest_hex"),
                    "{name}"
                );
            }
            ControlEntry::Certificate { body, .. } => {
                assert_eq!(body.request_id, s(b, "request_id"), "{name}");
                assert_eq!(hex(&body.certificate), s(b, "certificate_hex"), "{name}");
            }
        }
    }
    for r in rows(&v, "refusals") {
        let name = s(r, "name");
        let base = case(&v, "cases", s(r, "of"));
        let payload = unhex(s(r, "payload_hex"));
        assert_eq!(
            payload,
            mutate(&unhex(s(base, "payload_hex")), &r["mutation"]),
            "{name}: the stated mutation"
        );
        // The refusal is at the payload layer: the envelope carrying it is well-formed.
        let env = EntryEnvelope::decode(&unhex(s(r, "envelope_hex")))
            .unwrap_or_else(|x| panic!("{name}: envelope {x}"));
        assert_eq!(env.payload, payload, "{name}");
        let e = ControlEntry::decode(&payload).expect_err(name);
        assert_eq!(e.code(), s(r, "refused"), "{name}");
    }
}

#[test]
fn envelope_failures() {
    let v = load("entry_control_vectors.json");
    let base = unhex(s(
        case(&v, "cases", "control_chain_erasure"),
        "envelope_hex",
    ));
    let digest = s(
        case(&v, "cases", "control_chain_erasure"),
        "entry_digest_sha256",
    );
    // Wrong envelope version.
    let mut b = base.clone();
    b[0] = 2;
    assert_eq!(EntryEnvelope::decode(&b), Err(EntryError::Version));
    // Unknown kind.
    let mut b = base.clone();
    b[1] = 6;
    assert_eq!(EntryEnvelope::decode(&b), Err(EntryError::Kind));
    // Every proper prefix is malformed; one extra byte is trailing.
    for n in 0..base.len() {
        assert_eq!(
            EntryEnvelope::decode(&base[..n]),
            Err(EntryError::Malformed),
            "prefix {n}"
        );
    }
    let mut b = base.clone();
    b.push(0);
    assert_eq!(EntryEnvelope::decode(&b), Err(EntryError::TrailingBytes));
    // A tampered payload byte still decodes, but the entry digest no longer matches the vector.
    let mut b = base.clone();
    let last = b.len() - 1;
    b[last] ^= 1;
    let e = EntryEnvelope::decode(&b).unwrap();
    assert_ne!(hex(&entry_digest(&e)), digest);
    // The control chain on another env is a chain refusal.
    let mut b = base;
    // 01 04 | P(acme)=8 | P(_control)=12 → env byte at 22.
    assert_eq!(b[22], 0);
    b[22] = 2;
    assert!(matches!(
        EntryEnvelope::decode(&b),
        Err(EntryError::Chain(_))
    ));
}

// ---------------------------------------------------------------------------------------------------
// Record header + Record payload

#[test]
fn entry_record_header_vectors() {
    let v = load("entry_record_header_vectors.json");
    let tag_bytes = v["layout"]["tag_bytes"].as_u64().unwrap();
    assert_eq!(tag_bytes, 36);
    for c in rows(&v, "cases") {
        let name = s(c, "name");
        let bytes = unhex(s(c, "header_hex"));
        assert_eq!(
            hex(&Sha256::digest(&bytes)),
            s(c, "header_sha256"),
            "{name}"
        );
        let h = RecordHeaderV1::decode_for_chain(&bytes, &chain(&c["chain"]))
            .unwrap_or_else(|x| panic!("{name}: {x}"));
        assert_eq!(h.decision_id.to_string(), s(c, "decision_id"), "{name}");
        assert_eq!(Some(u64::from(h.id_day())), c["id_day"].as_u64(), "{name}");
        assert_eq!(
            Some(h.admitted_at_ms),
            c["admitted_at_ms"].as_u64(),
            "{name}"
        );
        assert_eq!(h.key_ref, s(c, "key_ref"), "{name}");
        let tags: Vec<String> = h.subject_tags.iter().map(ToString::to_string).collect();
        let want: Vec<&str> = c["subject_tags"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t.as_str().unwrap())
            .collect();
        assert_eq!(tags, want, "{name}");
        assert_eq!(
            h.trust_basis_tag.map(|t| t.to_string()).as_deref(),
            c["trust_basis_tag"].as_str(),
            "{name}"
        );
        // The layout offsets the vectors name.
        let l = &v["layout"];
        let at = |k: &str| usize::try_from(l[k].as_u64().unwrap()).unwrap();
        assert_eq!(bytes[at("payload_version_offset")], 1);
        let day = u32::from_be_bytes(bytes[at("id_day_offset")..][..4].try_into().unwrap());
        assert_eq!(day, h.id_day());
        let adm = u64::from_be_bytes(
            bytes[at("admitted_at_ms_offset")..][..8]
                .try_into()
                .unwrap(),
        );
        assert_eq!(adm, h.admitted_at_ms);
        let o = at("decision_id_frame_offset");
        let n = u32::from_le_bytes(bytes[o..o + 4].try_into().unwrap()) as usize;
        assert_eq!(&bytes[o + 4..o + 4 + n], s(c, "decision_id").as_bytes());
    }
    for r in rows(&v, "refusals") {
        let name = s(r, "name");
        let base = case(&v, "cases", s(r, "of"));
        let bytes = unhex(s(r, "header_hex"));
        assert_eq!(
            bytes,
            mutate(&unhex(s(base, "header_hex")), &r["mutation"]),
            "{name}: the stated mutation"
        );
        let e = RecordHeaderV1::decode(&bytes).expect_err(name);
        assert_eq!(e.code(), s(r, "refused"), "{name}");
    }
    for r in rows(&v, "chain_refusals") {
        let name = s(r, "name");
        let bytes = unhex(s(r, "header_hex"));
        assert_eq!(bytes, unhex(s(case(&v, "cases", s(r, "of")), "header_hex")));
        RecordHeaderV1::decode(&bytes).unwrap_or_else(|x| panic!("{name}: {x}"));
        let e = RecordHeaderV1::decode_for_chain(&bytes, &chain(&r["chain"])).expect_err(name);
        assert_eq!(e.code(), s(r, "refused"), "{name}");
    }
}

#[test]
fn record_header_failures() {
    let v = load("entry_record_header_vectors.json");
    let base = unhex(s(case(&v, "cases", "sandbox_tagged"), "header_hex"));
    // Every proper prefix past the version byte is refused, never accepted.
    for n in 0..base.len() {
        let e = RecordHeaderV1::decode(&base[..n]).expect_err(&format!("prefix {n}"));
        assert_eq!(e, PayloadError::Malformed, "prefix {n}");
    }
    // A tag count that overruns the bytes is malformed before any tag is read.
    let mut b = base.clone();
    // 01 | id_day 4 | admitted 8 | P(decision_id) | P(key_ref) | be32 n.
    let mut p = 13;
    for _ in 0..2 {
        p += 4 + u32::from_le_bytes(b[p..p + 4].try_into().unwrap()) as usize;
    }
    assert_eq!(&b[p..p + 4], &2u32.to_be_bytes());
    b[p..p + 4].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(RecordHeaderV1::decode(&b), Err(PayloadError::Malformed));
    // An empty key ref.
    let live = unhex(s(case(&v, "cases", "live_bare"), "header_hex"));
    let mut q = 13;
    q += 4 + u32::from_le_bytes(live[q..q + 4].try_into().unwrap()) as usize;
    let klen = u32::from_le_bytes(live[q..q + 4].try_into().unwrap()) as usize;
    let mut b = live[..q].to_vec();
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&live[q + 4 + klen..]);
    assert_eq!(RecordHeaderV1::decode(&b), Err(PayloadError::EmptyKeyRef));
}

/// audit 185 trap 7, the entry reader: a certificate ENTRY whose body holds an empty `cert`, or a `sig`
/// that is not 64 bytes, is a malformed certificate entry, `record_v7_cert_entry`, as the runtime answers
/// (its `SealKeyCertBody::decode` returns `None`, which `verify_record_entry_v7` maps to `CertEntry`). The
/// splice refusal belongs to a record that resolves a listed certificate (`record_v8_vectors.rs`).
#[test]
fn a_certificate_entry_with_an_empty_cert_or_a_short_sig_is_a_cert_entry_refusal() {
    let v = load("entry_record_vectors.json");
    let signed = load("commitment_digest_v7_signed_vector.json");
    let aid = s(&signed, "issuer_aid");
    let body = unhex(s(
        &rows(&signed, "seal_key_cert_entries")[0],
        "control_body",
    ));
    let e = check_envelope(&rows(&v, "cases")[0], EntryKind::Record);
    let cert_len = u32::from_le_bytes(body[1..5].try_into().unwrap()) as usize;
    let sig = &body[5 + cert_len..];
    assert_eq!(sig.len(), 64);
    let refusal = |b: &[u8]| {
        verify_record_entry_v7(
            aid,
            &e.payload,
            &control_payload(7, b"cert-0001", 0, b),
            NOW,
        )
        .unwrap_err()
        .code()
    };
    let empty_cert = [&[1u8][..], &0u32.to_le_bytes(), sig].concat();
    assert_eq!(refusal(&empty_cert), "record_v7_cert_entry", "empty cert");
    assert_eq!(
        refusal(&body[..body.len() - 1]),
        "record_v7_cert_entry",
        "63-byte sig"
    );
    assert_eq!(
        refusal(&[&body[..], &[0]].concat()),
        "record_v7_cert_entry",
        "65-byte sig"
    );
    assert_eq!(
        refusal(&body[..5 + cert_len]),
        "record_v7_cert_entry",
        "no sig"
    );
    let mut v2 = body.clone();
    v2[0] = 2;
    assert_eq!(refusal(&v2), "record_v7_cert_entry", "version byte");
    assert_eq!(refusal(&body[..4]), "record_v7_cert_entry", "cut length");
    let mut long = body.clone();
    long[1..5].copy_from_slice(&u32::try_from(body.len()).unwrap().to_le_bytes());
    assert_eq!(refusal(&long), "record_v7_cert_entry", "cert past the end");
}

#[test]
fn entry_record_vectors_verify_end_to_end() {
    let v = load("entry_record_vectors.json");
    let signed = load("commitment_digest_v7_signed_vector.json");
    let aid = s(&signed, "issuer_aid");
    // `control_body` is the Control kind 7 *body*; frame it into a Control payload v1 the way the
    // entry_control vector's `control_chain_seal_key_cert` case does (kind 7, plain form).
    let cert = &rows(&signed, "seal_key_cert_entries")[0];
    let cert_body = unhex(s(cert, "control_body"));
    let cert_entry = control_payload(7, b"cert-0001", 0, &cert_body);
    let ctl = ControlV1::decode(&cert_entry).unwrap();
    assert_eq!(ctl.kind, ControlKind::SealKeyCert);
    assert_eq!(
        hex(&seam_verify::record_v7::SealKeyCertBody::decode(&ctl.body)
            .unwrap()
            .cert_ref()),
        s(cert, "cert_ref")
    );
    assert_eq!(v["kind_byte"].as_u64(), Some(1));
    for c in rows(&v, "cases") {
        let name = s(c, "name");
        let e = check_envelope(c, EntryKind::Record);
        let p = &c["payload"];
        let rec = RecordV1::decode_for_chain(&e.payload, &e.chain)
            .unwrap_or_else(|x| panic!("{name}: {x}"));
        let hl = usize::try_from(c["header_len"].as_u64().unwrap()).unwrap();
        assert_eq!(hex(&e.payload[..hl]), s(c, "header_hex"), "{name}");
        assert_eq!(
            RecordHeaderV1::decode(&e.payload[..hl]).unwrap(),
            rec.header
        );
        assert_eq!(rec.header.decision_id.to_string(), s(p, "decision_id"));
        assert_eq!(Some(u64::from(rec.header.id_day())), p["id_day"].as_u64());
        assert_eq!(
            Some(rec.header.admitted_at_ms),
            p["admitted_at_ms"].as_u64()
        );
        assert_eq!(rec.header.key_ref, s(p, "key_ref"));
        let tags: Vec<String> = rec
            .header
            .subject_tags
            .iter()
            .map(ToString::to_string)
            .collect();
        let want: Vec<&str> = p["subject_tags"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t.as_str().unwrap())
            .collect();
        assert_eq!(tags, want, "{name}");
        assert_eq!(
            rec.header.trust_basis_tag.map(|t| t.to_string()).as_deref(),
            p["trust_basis_tag"].as_str()
        );
        assert_eq!(Some(rec.body.len() as u64), p["body_len"].as_u64());
        assert_eq!(
            hex(&Sha256::digest(&rec.body)),
            s(p, "body_sha256"),
            "{name}"
        );
        // The body is the named signed v7 record, byte for byte.
        let body_case = case(&signed, "v7_signed", s(&p["body_of"], "case"));
        assert_eq!(hex(&rec.body), s(body_case, "record_v7"), "{name}");

        let ok = verify_record_entry_v7(aid, &e.payload, &cert_entry, NOW)
            .unwrap_or_else(|x| panic!("{name}: {x}"));
        assert_eq!(ok.decision_id.to_string(), s(body_case, "decision_id"));
        assert_eq!(
            Some(ok.sealed_at_ms),
            body_case["seal_ms"].as_u64(),
            "{name}"
        );
        assert_eq!(ok.admitted_at_ms, rec.header.admitted_at_ms);
        assert_eq!(
            ok.decision_id.placement().env().as_str(),
            s(body_case, "env"),
            "{name}: env from the placement"
        );

        // Failure: another issuer.
        let other = "aid:pubkey:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        assert_eq!(
            verify_record_entry_v7(other, &e.payload, &cert_entry, NOW)
                .unwrap_err()
                .code(),
            "record_v7_signature",
            "{name}"
        );
        // Failure: the header names another session (same length, same day): the jti binds another.
        let id = s(p, "decision_id");
        let other_id = format!("{}c", &id[..id.len() - 1]);
        assert!(DecisionIdV2::parse(&other_id).is_ok());
        let at = e
            .payload
            .windows(id.len())
            .position(|w| w == id.as_bytes())
            .unwrap();
        let mut moved = e.payload.clone();
        moved[at..at + id.len()].copy_from_slice(other_id.as_bytes());
        assert_eq!(
            verify_record_entry_v7(aid, &moved, &cert_entry, NOW)
                .unwrap_err()
                .code(),
            "record_v7_decision_binding",
            "{name}"
        );
        // Failure: the cert entry is a well-formed Control of another kind.
        let erasure = unhex(s(
            case(
                &load("entry_control_vectors.json"),
                "cases",
                "control_chain_erasure",
            ),
            "payload_hex",
        ));
        assert_eq!(
            verify_record_entry_v7(aid, &e.payload, &erasure, NOW)
                .unwrap_err()
                .code(),
            "record_v7_cert_entry"
        );
        // Failure: a malformed cert entry.
        assert_eq!(
            verify_record_entry_v7(aid, &e.payload, &cert_entry[..cert_entry.len() - 1], NOW)
                .unwrap_err()
                .code(),
            "record_v7_cert_entry"
        );
        // Failure: a malformed Record entry payload.
        assert_eq!(
            verify_record_entry_v7(aid, &e.payload[..hl], &cert_entry, NOW)
                .unwrap_err()
                .code(),
            "record_entry_payload"
        );
        // Failure: a tampered body byte (the commitment id) no longer verifies.
        let mut tampered = e.payload.clone();
        tampered[hl + 4 + 4] ^= 1;
        assert!(verify_record_entry_v7(aid, &tampered, &cert_entry, NOW).is_err());
    }
    for r in rows(&v, "refusals") {
        let name = s(r, "name");
        let base = case(&v, "cases", "ungoverned_live");
        let payload = unhex(s(r, "payload_hex"));
        if let Some(of) = r["of"].as_str() {
            assert_eq!(of, "ungoverned_live");
        }
        assert_eq!(
            payload,
            mutate(&unhex(s(base, "payload_hex")), &r["mutation"]),
            "{name}: the stated mutation"
        );
        let e = RecordV1::decode(&payload).expect_err(name);
        assert_eq!(e.code(), s(r, "refused"), "{name}");
    }
    for r in rows(&v, "body_refusals") {
        let name = s(r, "name");
        assert_eq!(s(r, "entry_layer"), "accepted");
        let env = EntryEnvelope::decode(&unhex(s(r, "envelope_hex"))).unwrap();
        let rec = RecordV1::decode_for_chain(&env.payload, &env.chain)
            .unwrap_or_else(|x| panic!("{name}: the entry layer accepts it: {x}"));
        let sk = seam_verify::record_v7::SealKeyCertBody::decode(&cert_body).unwrap();
        let e = RecordV7::decode(&rec.body, &|r| (*r == sk.cert_ref()).then(|| sk.clone()))
            .expect_err(name);
        assert_eq!(e.code(), s(r, "refused"), "{name}");
        let e = verify_record_entry_v7(aid, &env.payload, &cert_entry, NOW).unwrap_err();
        assert_eq!(e.code(), s(r, "refused"), "{name}");
    }
}
