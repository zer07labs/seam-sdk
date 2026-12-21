//! Record format v7, `seam-commitment-digest:v7` and the Gate body v2 against the hub-vendored vectors
//! (`conformance/v7/`, Stage B F1, seamd-v0.162.0):
//!
//! * `commitment_digest_v7_vector.json` — `cases` (the digest, field 4 and field 6), `negatives` and
//!   `statement_selection`;
//! * `commitment_digest_v7_signed_vector.json` — real records v7 sealed under real TCTs: the v6 records
//!   re-expressed in format v7 (verify under v6, chain env ignored) and the v7 records (verify under v7
//!   with their chain env, and only with it);
//! * `gate_block_v2_vector.json` — `cases` and `refusals`.
//!
//! The files are vendored byte-for-byte by the golden gate; they are not edited here.

use seam_verify::commitment::{
    select_commitment_version, select_commitment_version_in_ext, Commitment,
    CommitmentDigestVersion as V,
};
use seam_verify::gate::{
    decode_gate_body_v2, gate_digest_v2, on_outage_word, reason_word, GateResultV2,
};
use seam_verify::record_v7::{
    bound_seal_ms, commitment_digest_v7_record, commitment_digest_v7_with, v7_field_4, v7_field_6,
    verify_record_v7, verify_record_v7_sealed_for, RecordV7, RecordV7Error, SealKeyCertBody,
};
use serde_json::Value;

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

fn h32(v: &Value) -> Option<[u8; 32]> {
    v.as_str().map(|s| unhex(s).try_into().unwrap())
}

fn rows<'a>(v: &'a Value, k: &str) -> &'a Vec<Value> {
    let r = v[k].as_array().unwrap_or_else(|| panic!("no {k}"));
    assert!(!r.is_empty(), "{k} is empty");
    r
}

fn commitment(v: &Value, governing: Option<[u8; 32]>) -> Commitment {
    let s = |k: &str| v[k].as_str().unwrap_or("").to_owned();
    Commitment {
        id: s("id"),
        action: s("action"),
        authority: s("authority"),
        supersedes: v["supersedes"].as_str().map(str::to_owned),
        auth_method: s("auth_method"),
        trust_basis: s("trust_basis"),
        committer: s("committer"),
        explanation: Vec::new(),
        selection_digest: None,
        certificate_digest: None,
        governing_doc_sha256: governing.map(|d| d.to_vec()),
        signed_artifact: String::new(),
    }
}

/// A clock inside every signed vector TCT's `[iat, exp]` (1767225600 .. 4920825600).
const NOW: u64 = 1_800_000_000;

// ----- the digest ---------------------------------------------------------------------------------

#[test]
fn every_v7_digest_case_matches_with_its_fields() {
    let v = load("commitment_digest_v7_vector.json");
    assert_eq!(v["commitment_digest_domain"], "seam-commitment-digest:v7");
    assert_eq!(v["gate_digest_domain"], "seam-gate-digest:v2");
    for row in rows(&v, "cases") {
        let name = row["name"].as_str().unwrap();
        let c = commitment(&row["commitment"], h32(&row["governing_doc_sha256"]));
        let gate = row["gate_body"].as_str().map(|b| {
            let body = unhex(b);
            decode_gate_body_v2(&body).unwrap_or_else(|r| panic!("{name}: gate body: {r}"));
            gate_digest_v2(&body)
        });
        assert_eq!(gate, h32(&row["gate_digest_v2"]), "{name}: gate digest v2");
        assert_eq!(
            hex(&v7_field_4(c.supersedes.as_deref()).unwrap()),
            row["field_4"],
            "{name}: field 4"
        );
        assert_eq!(
            hex(&v7_field_6(&c.trust_basis, &c.committer)),
            row["field_6"],
            "{name}: field 6"
        );
        let got = commitment_digest_v7_with(
            &c,
            &h32(&row["explanation_digest"]).unwrap(),
            h32(&row["selection_digest"]).as_ref(),
            gate.as_ref(),
            row["env"].as_str(),
        )
        .unwrap_or_else(|r| panic!("{name}: {r}"));
        assert_eq!(hex(&got), row["commitment_digest"], "{name}");
    }
}

#[test]
fn every_v7_digest_negative_is_refused_with_its_rule() {
    let v = load("commitment_digest_v7_vector.json");
    for row in rows(&v, "negatives") {
        let name = row["name"].as_str().unwrap();
        let c = commitment(&row["commitment"], h32(&row["governing_doc_sha256"]));
        let got = commitment_digest_v7_with(&c, &[0; 32], None, None, row["env"].as_str());
        let r = got.expect_err(name);
        assert_eq!(r.rule, row["rule"].as_str().unwrap(), "{name}");
    }
}

#[test]
fn every_v7_statement_selection_row_matches() {
    let v = load("commitment_digest_v7_vector.json");
    for row in rows(&v, "statement_selection") {
        let name = row["name"].as_str().unwrap();
        let got = match (row.get("statement"), row.get("ext")) {
            (Some(s), None) => select_commitment_version(s.as_str().unwrap().as_bytes()),
            (None, Some(e)) => select_commitment_version_in_ext(e.as_str().unwrap().as_bytes()),
            _ => panic!("{name}: neither statement nor ext"),
        };
        // The vector's example of an unknown domain is v8, which is known by now: it selects v8, never v7.
        if name == "domain_v8" {
            assert_eq!(got.map(|s| s.version), Ok(V::V8));
            continue;
        }
        match row["expect"].as_str().unwrap() {
            "v6" => assert_eq!(got.map(|s| s.version), Ok(V::V6), "{name}"),
            "v7" => assert_eq!(got.map(|s| s.version), Ok(V::V7), "{name}"),
            "refused" => assert_eq!(
                got.expect_err(name).rule,
                row["rule"].as_str().unwrap(),
                "{name}"
            ),
            other => panic!("{name}: unexpected expect {other}"),
        }
    }
}

// ----- the Gate body v2 ---------------------------------------------------------------------------

#[test]
fn every_gate_v2_case_decodes_and_digests() {
    let v = load("gate_block_v2_vector.json");
    assert_eq!(v["max_block_payload_len"], 65536);
    for row in rows(&v, "cases") {
        let name = row["name"].as_str().unwrap();
        let body = unhex(row["gate_body"].as_str().unwrap());
        let g = decode_gate_body_v2(&body).unwrap_or_else(|r| panic!("{name}: {r}"));
        let d = &row["decoded"];
        assert_eq!(g.timeout_ms, d["timeout_ms"].as_u64().unwrap(), "{name}");
        assert_eq!(
            on_outage_word(g.on_outage),
            d["on_outage"].as_str(),
            "{name}"
        );
        assert_eq!(
            g.requested_at_ms,
            d["requested_at_ms"].as_u64().unwrap(),
            "{name}"
        );
        match (&g.result, d["status"].as_str().unwrap()) {
            (GateResultV2::Answered { tag, payload }, "answered") => {
                assert_eq!(u64::from(*tag), d["block_tag"].as_u64().unwrap(), "{name}");
                assert_eq!(
                    payload.len() as u64,
                    d["block_payload_len"].as_u64().unwrap(),
                    "{name}"
                );
            }
            (
                GateResultV2::Unavailable {
                    reason,
                    given_up_at_ms,
                },
                "unavailable",
            ) => {
                assert_eq!(reason_word(*reason), d["reason"].as_str(), "{name}");
                assert_eq!(
                    *given_up_at_ms,
                    d["given_up_at_ms"].as_u64().unwrap(),
                    "{name}"
                );
            }
            (r, s) => panic!("{name}: decoded {r:?}, vector says {s}"),
        }
        assert_eq!(hex(&gate_digest_v2(&body)), row["gate_digest_v2"], "{name}");
    }
}

#[test]
fn every_gate_v2_refusal_is_refused_with_its_rule() {
    let v = load("gate_block_v2_vector.json");
    for row in rows(&v, "refusals") {
        let name = row["name"].as_str().unwrap();
        let body = match (row["gate_body"].as_str(), row["gate_body_prefix"].as_str()) {
            (Some(b), None) => unhex(b),
            (None, Some(p)) => {
                let mut b = unhex(p);
                b.resize(b.len() + row["zero_fill"].as_u64().unwrap() as usize, 0);
                b
            }
            _ => panic!("{name}: no body"),
        };
        let r = decode_gate_body_v2(&body).expect_err(name);
        assert_eq!(r.rule(), row["rule"].as_str().unwrap(), "{name}");
    }
}

// ----- the signed records -------------------------------------------------------------------------

struct Signed {
    issuer: String,
    certs: Vec<SealKeyCertBody>,
    v: Value,
}

impl Signed {
    fn load() -> Self {
        let v = load("commitment_digest_v7_signed_vector.json");
        let certs: Vec<SealKeyCertBody> = rows(&v, "seal_key_cert_entries")
            .iter()
            .map(|e| {
                let body = SealKeyCertBody::decode(&unhex(e["control_body"].as_str().unwrap()))
                    .expect("control_body is a seal_key_cert body v1");
                assert_eq!(
                    hex(&body.cert_ref()),
                    e["cert_ref"],
                    "cert_ref = SHA-256(cert)"
                );
                body
            })
            .collect();
        Self {
            issuer: v["issuer_aid"].as_str().unwrap().to_owned(),
            certs,
            v,
        }
    }

    fn decode(&self, bytes: &[u8]) -> Result<RecordV7, RecordV7Error> {
        RecordV7::decode(bytes, &|r| {
            self.certs.iter().find(|c| &c.cert_ref() == r).cloned()
        })
    }
}

fn other_env(e: &str) -> &'static str {
    if e == "live" {
        "sandbox"
    } else {
        "live"
    }
}

#[test]
fn every_v7_record_rebuilds_its_tct_and_verifies_under_its_chain_env_only() {
    let s = Signed::load();
    for row in rows(&s.v, "v7_signed") {
        let name = row["name"].as_str().unwrap();
        assert_eq!(row["expect"], "v7", "{name}");
        let bytes = unhex(row["record_v7"].as_str().unwrap());
        assert_eq!(bytes.len() as u64, row["record_v7_len"].as_u64().unwrap());
        let rec = s.decode(&bytes).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(
            rec.signed_artifact,
            row["signed_artifact"].as_str().unwrap().as_bytes(),
            "{name}: the rebuilt compact JWS is the signed artifact, byte for byte"
        );
        assert!(rec.env.is_none(), "{name}: a v7 record carries no env");
        let env = row["env"].as_str().unwrap();
        assert_eq!(
            verify_record_v7(&s.issuer, &rec, Some(env), NOW),
            Ok(V::V7),
            "{name}"
        );
        // The env comes from the chain: the same bytes on the other env's chain, or a chain with no
        // env, do not verify.
        for wrong in [Some(other_env(env)), None] {
            let e = verify_record_v7(&s.issuer, &rec, wrong, NOW).expect_err(name);
            assert!(e.contains("commitment_digest_mismatch"), "{name}: {e}");
        }
        // Bound to the record it seals.
        let id = row["decision_id"].as_str().unwrap();
        let ms = row["seal_ms"].as_u64().unwrap();
        assert_eq!(
            verify_record_v7_sealed_for(&s.issuer, &rec, Some(env), NOW, id, ms),
            Ok(V::V7),
            "{name}"
        );
        assert!(
            verify_record_v7_sealed_for(&s.issuer, &rec, Some(env), NOW, id, ms + 1).is_err(),
            "{name}: another seal ms"
        );
        assert_eq!(
            bound_seal_ms(&s.issuer, &rec, Some(env), NOW, id),
            Ok(Some(ms)),
            "{name}"
        );
        assert_eq!(
            bound_seal_ms(&s.issuer, &rec, Some(env), NOW, "dec:other"),
            Ok(None),
            "{name}"
        );
        // The certificate reference a record stores, read without resolving it.
        assert_eq!(
            RecordV7::cert_ref(&bytes).unwrap().map(|r| hex(&r)),
            Some(hex(&s.certs[0].cert_ref())),
            "{name}"
        );
        // A wrong issuer pin.
        assert!(
            verify_record_v7(
                "aid:pubkey:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                &rec,
                Some(env),
                NOW
            )
            .is_err(),
            "{name}: another pin"
        );
    }
}

#[test]
fn every_v6_record_re_expressed_verifies_under_v6_whatever_the_chain_env() {
    let s = Signed::load();
    for row in rows(&s.v, "v6_reexpressed") {
        let name = row["name"].as_str().unwrap();
        let bytes = unhex(row["record_v7"].as_str().unwrap());
        assert_eq!(bytes.len() as u64, row["record_v7_len"].as_u64().unwrap());
        let rec = s.decode(&bytes).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(
            rec.signed_artifact,
            row["signed_artifact"].as_str().unwrap().as_bytes(),
            "{name}"
        );
        assert_eq!(
            hex(&rec.v6_trailers),
            row["tail_v6"],
            "{name}: the v6 trailer run"
        );
        assert_eq!(
            RecordV7::cert_ref(&bytes).unwrap().map(|r| hex(&r)),
            row["cert_ref"].as_str().map(str::to_owned),
            "{name}"
        );
        for chain_env in [None, Some("live"), Some("sandbox")] {
            assert_eq!(
                verify_record_v7(&s.issuer, &rec, chain_env, NOW),
                Ok(V::V6),
                "{name} on {chain_env:?}"
            );
        }
        // The v7 digest refuses a record that carries its env, or a Gate body v1.
        if rec.env.is_some() || rec.gate_v1.is_some() {
            assert!(commitment_digest_v7_record(&rec, None).is_err(), "{name}");
        }
    }
}

// ----- failure cases over the real records --------------------------------------------------------

fn first_v7(s: &Signed, name: &str) -> (Vec<u8>, String) {
    let row = rows(&s.v, "v7_signed")
        .iter()
        .find(|r| r["name"] == name)
        .unwrap_or_else(|| panic!("no {name}"));
    (
        unhex(row["record_v7"].as_str().unwrap()),
        row["env"].as_str().unwrap().to_owned(),
    )
}

#[test]
fn a_tampered_record_fails_the_digest_not_the_decode() {
    let s = Signed::load();
    let (bytes, env) = first_v7(&s, "v7_ungoverned_live");
    // Byte 4 is inside the first V string (the commitment id) after its length byte.
    let mut t = bytes.clone();
    t[4] ^= 0x01;
    let rec = s.decode(&t).expect("a flipped id byte still decodes");
    let e = verify_record_v7(&s.issuer, &rec, Some(&env), NOW).unwrap_err();
    assert!(e.contains("commitment_digest_mismatch"), "{e}");
}

#[test]
fn a_tampered_digest_input_is_a_mismatch_under_the_digest_function() {
    let s = Signed::load();
    let (bytes, env) = first_v7(&s, "v7_governed_sandbox");
    let rec = s.decode(&bytes).unwrap();
    let good = commitment_digest_v7_record(&rec, Some(&env)).unwrap();
    let mut edited = rec.clone();
    edited.commitment.action.push('!');
    assert_ne!(
        commitment_digest_v7_record(&edited, Some(&env)).unwrap(),
        good
    );
    let e = verify_record_v7(&s.issuer, &edited, Some(&env), NOW).unwrap_err();
    assert!(e.contains("commitment_digest_mismatch"), "{e}");
}

#[test]
fn a_wrong_format_id_or_dictionary_is_refused() {
    let s = Signed::load();
    let (bytes, _) = first_v7(&s, "v7_ungoverned_live");
    for (at, byte, want) in [
        (0, 0x06, RecordV7Error::FormatId),
        (0, 0x08, RecordV7Error::FormatId),
        (1, 0x01, RecordV7Error::Dictionary),
    ] {
        let mut t = bytes.clone();
        t[at] = byte;
        assert_eq!(s.decode(&t).unwrap_err(), want);
    }
}

/// Every proper prefix is refused: by the decoder (truncated mid-field), or — a prefix that ends exactly
/// on a trailer boundary is a well-formed record with fewer trailers — by the digest the TCT signs.
#[test]
fn every_truncation_of_a_real_record_is_refused_and_never_panics() {
    let s = Signed::load();
    for name in [
        "v7_gate_answered_live",
        "v7_governed_sandbox",
        "v7_ungoverned_live",
    ] {
        let (bytes, env) = first_v7(&s, name);
        let mut on_boundary = 0;
        for n in 0..bytes.len() {
            if let Ok(rec) = s.decode(&bytes[..n]) {
                on_boundary += 1;
                assert!(
                    verify_record_v7(&s.issuer, &rec, Some(&env), NOW).is_err(),
                    "{name}: a {n}-byte prefix verified"
                );
            }
        }
        assert!(on_boundary <= 2, "{name}: {on_boundary} prefixes decoded");
    }
}

#[test]
fn a_missing_certificate_or_a_wrong_one_is_refused() {
    let s = Signed::load();
    let (bytes, env) = first_v7(&s, "v7_ungoverned_live");
    assert_eq!(
        RecordV7::decode(&bytes, &|_| None).unwrap_err(),
        RecordV7Error::CertRefMissing
    );
    // A resolver that hands back a different certificate: the splice succeeds, the signature over the
    // payload fails.
    let mut other = s.certs[0].clone();
    other.sig[0] ^= 1;
    let rec = RecordV7::decode(&bytes, &|_| Some(other.clone())).unwrap();
    assert!(verify_record_v7(&s.issuer, &rec, Some(&env), NOW).is_err());
}

#[test]
fn a_trailing_byte_after_the_last_trailer_is_refused() {
    let s = Signed::load();
    let (bytes, _) = first_v7(&s, "v7_gate_answered_live");
    let mut t = bytes.clone();
    t.push(0x00);
    // A lone marker byte smaller than the last marker breaks the order before anything else.
    assert_eq!(s.decode(&t).unwrap_err(), RecordV7Error::TrailerOrder);
    // The body is read before the marker is dispatched: a bare unknown marker is truncated, one with
    // a body is unknown.
    let mut t = bytes.clone();
    t.push(0x7f);
    assert_eq!(s.decode(&t).unwrap_err(), RecordV7Error::Truncated);
    let mut t = bytes;
    t.extend_from_slice(&[0x7f, 0x00]);
    assert_eq!(s.decode(&t).unwrap_err(), RecordV7Error::TrailerUnknown);
}
