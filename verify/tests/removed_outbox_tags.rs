//! seam-runtime#2821 (1a98cc4e0): `SeamEvent.seq` (tag 3), `tenant_seq` (tag 25) and `chain` (tag 29,
//! `ChainRef`) are deleted from seam-event.v1 and reserved, as is `EventRedriven.original_seq` (tag 3). An
//! event's position is `chain_locator` (tag 34); its dedup identity is `event_id` plus `chain_locator`
//! (verify/DECISIONS.md, "Tag 34 is part of seam-verify's dedup identity").
//!
//! So a reader holds those tags as unknown fields: ignored on both transports and never part of the
//! canonical identity. A copy that carries one is the same event as a copy that does not. A
//! `CHAIN_MANIFEST` event (old chain signing, deleted in seam-runtime#2817) is refused, by its payload
//! or by its kind (spec §Chain artifacts v2: `OLD CHAIN SIGNING`). The runtime's own re-cut goldens
//! (no `seq` key) verify, stream order being the only order.

use std::process::Command;

use base64::Engine;
use sha2::{Digest, Sha256};

use seam_verify::verify;
use seam_verify::wire::Event;

const VERIFIED: i32 = 0;
const FAILED: i32 = 2;
const ISSUER: &str = "aid:pubkey:6kpsY-KcUgq-9VB7Ey7F-ZVHdq6-vnuSQh7qaRRG0iw";

const AZ_PB: &[u8] = include_bytes!("goldens/authorize_evaluated.pb");

/// The runtime's re-cut goldens at 1a98cc4e0, by the sha256 of its own bytes.
const RECUT: [(&str, &str); 6] = [
    (
        "attested_chain.jsonl",
        "8c9e2c34e0448a7dae5cc9c73e45df6d846d0d97565393add3dd5ef06c754794",
    ),
    (
        "fabricated_chain.jsonl",
        "c36296042eb3fa8aa74884c8efed45caba29f66f39b924a6be58ee6b91ce4b9d",
    ),
    (
        "payload_rewrite.jsonl",
        "989524da3ede69fae94cb3b33ecccdb760fab378c2505142157866809da3ab43",
    ),
    (
        "two_tenant_chain.jsonl",
        "f857e747813990051434ecbe1a49eca00cab6e5e71a5262cc597778013688f03",
    ),
    (
        "authorize_evaluated.json",
        "82dde783d836c99bb2a27def191d1979f7a4891d36d882fc6d23030152e19c84",
    ),
    (
        "authorize_evaluated.pb",
        "fc639599c22989fdc585d0a2dac98f43dae026a7029a307d8dc78e3e515d263f",
    ),
];

fn golden_path(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/goldens")
        .join(name)
}

fn golden(name: &str) -> String {
    std::fs::read_to_string(golden_path(name)).expect("golden must exist")
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn b64e(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

fn run(name: &str, body: &str, args: &[&str]) -> (i32, String) {
    let path = std::env::temp_dir().join(format!("rot-{name}-{}.jsonl", std::process::id()));
    std::fs::write(&path, body).unwrap();
    let mut a: Vec<&str> = vec!["chain", path.to_str().unwrap()];
    a.extend_from_slice(args);
    let out = Command::new(env!("CARGO_BIN_EXE_seam-verify"))
        .args(&a)
        .output()
        .expect("run seam-verify");
    let _ = std::fs::remove_file(&path);
    let mut s = String::from_utf8_lossy(&out.stdout).into_owned();
    s.push_str(&String::from_utf8_lossy(&out.stderr));
    (out.status.code().unwrap(), s)
}

/// Add the deleted envelope keys to every line of a JSON stream.
fn with_deleted_json_keys(jsonl: &str) -> String {
    jsonl
        .lines()
        .enumerate()
        .map(|(i, l)| {
            let mut v: serde_json::Value = serde_json::from_str(l).unwrap();
            let o = v.as_object_mut().unwrap();
            o.insert("seq".into(), serde_json::json!(1000 + i));
            o.insert("tenant_seq".into(), serde_json::json!(7 + i));
            o.insert(
                "chain".into(),
                serde_json::json!({"flow_id": "f", "env": "live", "seq": i, "kind": 2, "version": 0}),
            );
            serde_json::to_string(&v).unwrap()
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn the_recut_goldens_are_the_runtimes_bytes() {
    for (name, sha) in RECUT {
        let bytes = std::fs::read(golden_path(name)).unwrap();
        assert_eq!(hex(&Sha256::digest(&bytes)), sha, "{name}");
        assert!(
            !String::from_utf8_lossy(&bytes).contains("\"seq\":"),
            "{name}: the re-cut carries no seq"
        );
    }
}

/// Tags 3, 25 and 29 appended to the runtime's own protobuf golden are unknown fields: the event decodes
/// to the identity it has without them.
#[test]
fn deleted_tags_on_the_protobuf_wire_are_ignored() {
    let plain = Event::parse(&b64e(AZ_PB)).expect("the golden parses");
    let mut raw = AZ_PB.to_vec();
    raw.extend_from_slice(&[0x18, 0x2c]); // tag 3 (seq) = 44
    raw.extend_from_slice(&[0xc8, 0x01, 0x05]); // tag 25 (tenant_seq) = 5
    raw.extend_from_slice(&[0xea, 0x01, 0x04, 0x18, 0x03, 0x20, 0x02]); // tag 29 {seq 3, kind 2}
    let stamped = Event::parse(&b64e(&raw)).expect("unknown tags never fail a decode");
    assert_eq!(
        stamped.bytes, plain.bytes,
        "tags 3, 25 and 29 are not part of the identity"
    );
    let (kept, dups) = verify::dedup(vec![plain, stamped]).unwrap();
    assert_eq!((kept.len(), dups), (1, 1), "one event, not two");
}

/// The same on the JSON projection: `seq`, `tenant_seq` and `chain` are unknown keys.
#[test]
fn deleted_keys_on_the_json_projection_are_ignored() {
    let line = golden("authorize_evaluated.json");
    let plain = Event::parse(line.trim()).unwrap();
    let stamped = Event::parse(&with_deleted_json_keys(line.trim())).unwrap();
    assert_eq!(stamped.bytes, plain.bytes);
    assert_eq!(
        Event::parse(&b64e(AZ_PB)).unwrap().bytes,
        plain.bytes,
        "one event, two transports"
    );
}

/// A chained event delivered twice, once with a tag-29 `ChainRef` and once without, is one event, not an
/// impostor wearing a real id: tag 29 names nothing any more.
#[test]
fn a_chained_copy_differing_only_in_tag_29_is_a_duplicate() {
    let stream = golden("attested_chain.jsonl");
    let first = stream.lines().next().unwrap();
    let a = Event::parse(first).unwrap();
    let b = Event::parse(&with_deleted_json_keys(first)).unwrap();
    assert!(a.is_link());
    let (kept, dups) = verify::dedup(vec![a, b]).expect("not an impostor");
    assert_eq!((kept.len(), dups), (1, 1));
}

/// A stream carrying the deleted keys verifies exactly as the stream without them, `--issuer` included:
/// a tag-29 stamp no longer makes the stream chain-keyed.
#[test]
fn the_recut_goldens_verify_with_or_without_the_deleted_keys() {
    let attested = golden("attested_chain.jsonl");
    let (code, out) = run("att", &attested, &["--issuer", ISSUER]);
    assert_eq!(code, VERIFIED, "{out}");
    let (code, out) = run(
        "att-stamped",
        &with_deleted_json_keys(&attested),
        &["--issuer", ISSUER],
    );
    assert_eq!(code, VERIFIED, "{out}");

    let (code, out) = run("two", &golden("two_tenant_chain.jsonl"), &[]);
    assert_eq!(code, VERIFIED, "{out}");
    let (code, out) = run(
        "fab",
        &golden("fabricated_chain.jsonl"),
        &["--issuer", ISSUER],
    );
    assert_eq!(code, FAILED, "{out}");
    let (code, out) = run(
        "rw",
        &golden("payload_rewrite.jsonl"),
        &["--issuer", ISSUER],
    );
    assert_eq!(code, FAILED, "{out}");
    assert!(out.contains("does NOT match its own digest"), "{out}");
}

/// No outbox position: the walk takes the file's order. A swapped pair is a broken chain, not resorted.
#[test]
fn stream_order_is_the_only_order() {
    let attested = golden("attested_chain.jsonl");
    let mut lines: Vec<&str> = attested.lines().collect();
    lines.swap(0, 1);
    let (code, out) = run("swap", &lines.join("\n"), &[]);
    assert_eq!(code, FAILED, "{out}");
    assert!(
        out.contains("NON-GENESIS FIRST LINK") || out.contains("BROKEN CHAIN"),
        "{out}"
    );
}

/// A `CHAIN_MANIFEST` is refused, by its kind or its payload, never walked.
#[test]
fn a_chain_manifest_event_is_refused_as_old_chain_signing() {
    let attested = golden("attested_chain.jsonl");
    let mut v: serde_json::Value = serde_json::from_str(attested.lines().next().unwrap()).unwrap();
    v["kind"] = serde_json::json!("CHAIN_MANIFEST");
    let e = Event::parse(&serde_json::to_string(&v).unwrap()).unwrap();
    let err = verify::chain(&[e]).err().expect("refused");
    assert!(err.contains("OLD CHAIN SIGNING"), "{err}");

    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../conformance/chain/chain_manifest_v1_event.json");
    let raw = std::fs::read_to_string(&p).unwrap();
    let m = Event::parse(raw.trim()).unwrap();
    assert!(m.manifest.is_some());
    let err = verify::chain(&[m]).err().expect("refused");
    assert!(err.contains("OLD CHAIN SIGNING"), "{err}");
}

/// A refusal names an event by its `event_id`; there is no `seq` to name it by.
#[test]
fn a_refusal_names_the_event_id() {
    let attested = golden("attested_chain.jsonl");
    let mut lines: Vec<String> = attested.lines().map(str::to_owned).collect();
    let mut v: serde_json::Value = serde_json::from_str(&lines[1]).unwrap();
    v["prev_checksum"] = serde_json::json!(b64e(&[9u8; 32]));
    let id = v["event_id"].as_str().unwrap().to_owned();
    lines[1] = serde_json::to_string(&v).unwrap();
    let (code, out) = run("named", &lines.join("\n"), &[]);
    assert_eq!(code, FAILED, "{out}");
    assert!(out.contains(&format!("event {id}")), "{out}");
    assert!(!out.contains("seq 1"), "{out}");
}
