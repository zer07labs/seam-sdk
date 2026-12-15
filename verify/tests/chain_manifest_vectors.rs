//! `CHAIN_MANIFEST` domain v3 (S-3 history boundary, seam-runtime#2039) and v2 (Flows W5, D-163,
//! seam-runtime#1910) against the runtime's `conformance/chain/chain_manifest_vectors.json`, copied byte for
//! byte from seam-runtime `fixtures/chain/` at `1a98cc4e0` (re-cut without `seq`, `tenant_seq` and
//! `chain`, seam-runtime#2821):
//!
//! * each `manifest` row (v3 `manifest_every_state`, v2 `manifest_v2_before_the_boundary`) decoded from BOTH projections (same event), its signed preimage, signed digest,
//!   entry digest and Ed25519 signature under the vector's TEST issuer;
//! * every `manifest_refusal` row refused by its rule name (structure before signature);
//! * the walk refuses the manifest event (`OLD CHAIN SIGNING`): the format stays, the chain signing that
//!   appended it is deleted (seam-runtime#2817), so no manifest is walked.

use seam_verify::manifest::{
    check_structure, entry_digest, signed_digest, signed_preimage, verify_signature,
};
use seam_verify::verify::{chain, hex};
use seam_verify::wire::{ChainManifestEntryPb, ChainManifestPb, Event};
use serde_json::Value;

fn load(name: &str) -> Value {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../conformance/chain")
        .join(name);
    serde_json::from_str(
        &std::fs::read_to_string(&p)
            .unwrap_or_else(|e| panic!("{}: {e} — this test refuses to skip", p.display())),
    )
    .unwrap()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// A manifest from a vector row's `fields` (heads in the JSON projection's base64) and `signature_hex`.
fn from_fields(f: &Value, signature_hex: &str) -> ChainManifestPb {
    ChainManifestPb {
        stream_id: f["stream_id"].as_str().unwrap().into(),
        tenant: f["tenant"].as_str().unwrap().into(),
        governing_doc_sha256: unhex(f["governing_doc_sha256_hex"].as_str().unwrap()),
        governing_generated_at: f["governing_generated_at"].as_u64().unwrap(),
        manifest_at: f["manifest_at"].as_u64().unwrap(),
        chains: f["chains"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| ChainManifestEntryPb {
                flow_id: c["flow_id"].as_str().unwrap().into(),
                env: c["env"].as_str().unwrap().into(),
                len: c["len"].as_u64().unwrap(),
                head: unhex(c["head_hex"].as_str().unwrap()),
                state: c["state"].as_u64().unwrap() as u32,
                version: c["version"].as_u64().unwrap() as u32,
                batch_boundary: c["batch_boundary"].as_u64(),
            })
            .collect(),
        issuer_aid: f["issuer_aid"].as_str().unwrap().into(),
        digest_schema: f["digest_schema"].as_u64().unwrap() as u32,
        signature: unhex(signature_hex),
        tenant_len: f["tenant_len"].as_u64().unwrap(),
        tenant_head: unhex(f["tenant_head_hex"].as_str().unwrap()),
        manifest_version: f["manifest_version"].as_u64().unwrap_or(0) as u32,
        tenant_batch_boundary: f["tenant_batch_boundary"].as_u64(),
    }
}

fn manifest_row<'a>(v: &'a Value, name: &str) -> &'a Value {
    v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["type"] == "manifest" && c["name"] == name)
        .unwrap_or_else(|| panic!("the vectors carry manifest row {name}"))
}

/// The v3 manifest row (the runtime writes v3 only).
fn the_manifest_row(v: &Value) -> &Value {
    manifest_row(v, "manifest_every_state")
}

/// The vector's v3 manifest event, decoded from both projections.
fn manifest_event(v: &Value) -> Event {
    event_of(the_manifest_row(v))
}

fn event_of(row: &Value) -> Event {
    let j = Event::parse(row["event"]["json"].as_str().unwrap()).unwrap();
    let p = Event::parse(row["event"]["pb_b64"].as_str().unwrap()).unwrap();
    assert_eq!(j.bytes, p.bytes, "JSON and pb decode to the same event");
    assert_eq!(j.manifest, p.manifest, "tag 30 in both projections");
    j
}

#[test]
fn the_manifest_row_matches_byte_for_byte() {
    let v = load("chain_manifest_vectors.json");
    assert_eq!(v["bundle_version"], 2);
    for (name, domain) in [
        ("manifest_every_state", "seam.audit.chain-manifest.v3"),
        (
            "manifest_v2_before_the_boundary",
            "seam.audit.chain-manifest.v2",
        ),
    ] {
        manifest_row_matches(&v, name, domain);
    }
}

fn manifest_row_matches(v: &Value, name: &str, domain: &str) {
    let row = manifest_row(v, name);
    let out = &row["out"];
    let e = event_of(row);
    assert_eq!(e.kind, "CHAIN_MANIFEST");
    let m = e.manifest.as_ref().expect("the event carries tag 30");

    // The decoded payload is the row's `fields`, fields 10/11 included.
    let f = &row["fields"];
    assert_eq!(*m, from_fields(f, out["signature_hex"].as_str().unwrap()));
    assert_eq!(m.tenant_len, 3);

    assert_eq!(hex(&signed_preimage(m)), out["preimage_hex"]);
    let mut framed = (domain.len() as u32).to_le_bytes().to_vec();
    framed.extend_from_slice(domain.as_bytes());
    assert!(signed_preimage(m).starts_with(&framed), "{name}");
    assert_eq!(hex(&signed_digest(m)), out["signed_digest_hex"]);
    assert_eq!(hex(&entry_digest(m)), out["entry_digest_hex"]);
    assert_eq!(e.digest.as_deref(), Some(&entry_digest(m)[..]));
    check_structure(m).unwrap();
    verify_signature(v["issuer"]["aid"].as_str().unwrap(), m).unwrap();
}

/// Fields 10 and 11 are signed: moving either one, or verifying under another pin, fails.
#[test]
fn the_tenant_head_is_signed() {
    let v = load("chain_manifest_vectors.json");
    let e = manifest_event(&v);
    let aid = v["issuer"]["aid"].as_str().unwrap();
    let m = e.manifest.unwrap();

    let mut moved = m.clone();
    moved.tenant_len += 1;
    assert!(verify_signature(aid, &moved)
        .unwrap_err()
        .contains("signature_invalid"));
    let mut other = m.clone();
    other.tenant_head[0] ^= 1;
    assert!(verify_signature(aid, &other)
        .unwrap_err()
        .contains("signature_invalid"));
    assert_ne!(entry_digest(&moved), entry_digest(&m));

    let other_pin = "aid:pubkey:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    assert!(verify_signature(other_pin, &m)
        .unwrap_err()
        .contains("you pinned"));
}

#[test]
fn every_refusal_row_refuses_by_its_rule() {
    let v = load("chain_manifest_vectors.json");
    let aid = v["issuer"]["aid"].as_str().unwrap();
    let mut n = 0;
    for row in v["cases"].as_array().unwrap() {
        if row["type"] != "manifest_refusal" {
            continue;
        }
        n += 1;
        let name = row["name"].as_str().unwrap();
        let rule = row["rule"].as_str().unwrap();
        let m = from_fields(&row["fields"], row["signature_hex"].as_str().unwrap());
        if rule == "signature_invalid" {
            check_structure(&m).unwrap_or_else(|r| panic!("{name}: {r}"));
            let err = verify_signature(aid, &m).unwrap_err();
            assert!(err.contains("signature_invalid"), "{name}: {err}");
        } else {
            assert_eq!(check_structure(&m), Err(rule), "{name}");
            let err = verify_signature(aid, &m).unwrap_err();
            assert!(err.contains(rule), "{name}: {err}");
        }
    }
    assert_eq!(n, 8);
}

/// The old chain signing is deleted (seam-runtime#2817): the vector's manifest event, a genuine
/// runtime-signed one, is refused by the walk (`OLD CHAIN SIGNING`), never walked or reported verified.
#[test]
fn the_walk_refuses_the_manifest_event() {
    let v = load("chain_manifest_vectors.json");
    let e = manifest_event(&v);
    let err = chain(&[e]).err().expect("refused");
    assert!(err.contains("OLD CHAIN SIGNING"), "{err}");
}
