//! `AUTHORIZE_EVALUATED` tags 12/13 (R5, seam-runtime#2076) against the runtime's own golden.
//!
//! `tests/goldens/authorize_evaluated.{json,pb}` are copied byte for byte from seam-runtime
//! `1a98cc4e0:fixtures/seam-event.v1/` (seam-runtime#2821, re-cut without `seq`/`tenant_seq`; first
//! vendored at `363d45fbd`, seam-runtime#2166), written by the runtime's encoder with
//! `outcome: "approved"` and `record_stored: true`. They are pinned here by the sha256 the runtime's own
//! `corpus-index.json` records at that commit, so a silent edit turns the suite red.
//!
//! The payload is advisory and unsealed: what tags 12/13 must do in this verifier is reach the dedup
//! identity on BOTH transports, so the one event arriving as JSON and as protobuf is one event, and two
//! events differing only in either field are two.

use base64::Engine;
use prost::Message;
use seam_verify::wire::{Event, SeamEventPb};
use sha2::{Digest, Sha256};

const JSON: &str = include_str!("goldens/authorize_evaluated.json");
const PB: &[u8] = include_bytes!("goldens/authorize_evaluated.pb");
// seam-runtime 1a98cc4e0:fixtures/seam-event.v1/corpus-index.json
const JSON_SHA256: &str = "82dde783d836c99bb2a27def191d1979f7a4891d36d882fc6d23030152e19c84";
const PB_SHA256: &str = "fc639599c22989fdc585d0a2dac98f43dae026a7029a307d8dc78e3e515d263f";

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn pb_line(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

#[test]
fn the_goldens_are_the_runtimes_bytes() {
    assert_eq!(hex(&Sha256::digest(JSON.as_bytes())), JSON_SHA256);
    assert_eq!(hex(&Sha256::digest(PB)), PB_SHA256);
}

#[test]
fn tags_12_and_13_decode_on_both_transports_to_one_identity() {
    let from_json = Event::parse(JSON).expect("the runtime's JSON golden parses");
    let from_pb = Event::parse(&pb_line(PB)).expect("the runtime's protobuf golden parses");
    for e in [&from_json, &from_pb] {
        let a = e
            .authorize
            .as_ref()
            .expect("an AUTHORIZE_EVALUATED payload");
        assert_eq!(a.outcome.as_deref(), Some("approved"), "tag 12 decoded");
        assert!(a.record_stored, "tag 13 decoded");
    }
    assert_eq!(
        from_json.bytes, from_pb.bytes,
        "one event, two transports: outcome and record_stored must reach the same identity"
    );
}

#[test]
fn tags_12_and_13_are_identity_and_additive() {
    let base = Event::parse(&pb_line(PB)).unwrap().bytes;
    let mut pb = SeamEventPb::decode(PB).unwrap();
    let az = pb.authorize_evaluated.as_mut().unwrap();

    az.outcome = Some("rejected".into());
    let other_outcome = Event::parse(&pb_line(&pb.encode_to_vec())).unwrap().bytes;
    assert_ne!(base, other_outcome, "outcome must reach the dedup identity");

    let az = pb.authorize_evaluated.as_mut().unwrap();
    az.outcome = Some("approved".into());
    az.record_stored = false;
    let unstored = Event::parse(&pb_line(&pb.encode_to_vec())).unwrap().bytes;
    assert_ne!(
        base, unstored,
        "record_stored must reach the dedup identity"
    );

    // Unset, both fields are absent from the JSON and put no bytes on the wire: a pre-R5 row keeps its
    // identity, and its JSON and protobuf forms still agree.
    let az = pb.authorize_evaluated.as_mut().unwrap();
    az.outcome = None;
    let unset_pb = Event::parse(&pb_line(&pb.encode_to_vec())).unwrap();
    let unset_json = JSON.replace(r#","outcome":"approved","record_stored":true"#, "");
    assert_ne!(
        unset_json, JSON,
        "the golden carries both keys in this order"
    );
    let unset_json = Event::parse(&unset_json).unwrap();
    assert_eq!(unset_pb.bytes, unset_json.bytes);
    let a = unset_pb.authorize.as_ref().unwrap();
    assert_eq!((a.outcome.as_deref(), a.record_stored), (None, false));
}
