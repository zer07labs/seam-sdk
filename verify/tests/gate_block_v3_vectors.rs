//! Every row of `conformance/v7/gate_block_v3_vector.json` (`seam-gate-block.v3.md`): each case decodes to its
//! fields and digests as `seam-gate-digest:v2` over the whole body; each refusal is refused with its rule
//! (as a v3 body and as a Gate seal body); the v2-only reader refuses a v3 body. A v3 body also rides a
//! record format v7 `0x05` trailer (see `src/record_v7.rs`).

use seam_verify::gate::{
    decode_gate_body_v2, gate_digest_v2, on_outage_word, GATE_DIGEST_DOMAIN_V2,
};
use seam_verify::gate_v3::{decode_gate_body_v3, GateSealBody, SealKind};
use serde_json::Value;

fn load() -> Value {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../conformance/v7/gate_block_v3_vector.json");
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

fn body_of(r: &Value) -> Vec<u8> {
    match r.get("gate_body").and_then(Value::as_str) {
        Some(h) => unhex(h),
        None => {
            let mut b = unhex(r["gate_body_prefix"].as_str().expect("a prefix"));
            b.resize(b.len() + r["zero_fill"].as_u64().unwrap() as usize, 0);
            b
        }
    }
}

#[test]
fn the_header_is_the_runtime_s() {
    let v = load();
    assert_eq!(
        v["gate_digest_domain"].as_str().unwrap().as_bytes(),
        GATE_DIGEST_DOMAIN_V2
    );
    let kinds = v["seal_kinds"].as_object().unwrap();
    assert_eq!(kinds.len(), 5);
    for (b, w) in kinds {
        let k = SealKind::from_byte(b.parse().unwrap()).unwrap();
        assert_eq!(k.as_str(), w.as_str().unwrap());
    }
}

#[test]
fn every_case_decodes_and_digests() {
    let v = load();
    let cases = v["cases"].as_array().unwrap();
    assert!(!cases.is_empty());
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let body = body_of(c);
        let d = &c["decoded"];
        let g = decode_gate_body_v3(&body).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(g.timeout_ms, d["timeout_ms"].as_u64().unwrap(), "{name}");
        assert_eq!(
            Some(on_outage_word(g.on_outage).unwrap()),
            d["on_outage"].as_str(),
            "{name}"
        );
        assert_eq!(
            g.requested_at_ms,
            d["requested_at_ms"].as_u64().unwrap(),
            "{name}"
        );
        assert_eq!(
            g.seal_kind.as_str(),
            d["seal_kind"].as_str().unwrap(),
            "{name}"
        );
        assert_eq!(
            g.unit_ref.as_ref().map(ToString::to_string).as_deref(),
            d["unit_ref"].as_str(),
            "{name}"
        );
        assert_eq!(u64::from(g.tag), d["block_tag"].as_u64().unwrap(), "{name}");
        assert_eq!(
            g.payload.len() as u64,
            d["block_payload_len"].as_u64().unwrap(),
            "{name}"
        );
        assert_eq!(
            hex(&gate_digest_v2(&body)),
            c["gate_digest_v2"].as_str().unwrap(),
            "{name}"
        );
        let s = GateSealBody::decode(&body).unwrap();
        assert_eq!(s.seal_kind(), Some(g.seal_kind), "{name}");
        assert_eq!(s.unit_ref(), g.unit_ref.as_ref(), "{name}");
        assert!(s.v2().is_none(), "{name}");
    }
}

#[test]
fn every_refusal_is_refused_with_its_rule() {
    let v = load();
    let refusals = v["refusals"].as_array().unwrap();
    assert!(refusals.len() >= 20);
    for r in refusals {
        let name = r["name"].as_str().unwrap();
        let rule = r["rule"].as_str().unwrap();
        let body = body_of(r);
        assert_eq!(
            decode_gate_body_v3(&body).map(|_| ()).map_err(|e| e.rule()),
            Err(rule),
            "{name}"
        );
        // Through the dispatcher, a body that is not 0x03 is another version's (or none).
        let via = GateSealBody::decode(&body)
            .map(|_| ())
            .map_err(|e| e.rule());
        if body.first() == Some(&0x03) {
            assert_eq!(via, Err(rule), "{name}");
        } else {
            assert!(via.is_err(), "{name}");
        }
    }
}

#[test]
fn a_v2_only_reader_refuses_a_v3_body() {
    let v = load();
    let r = &v["v2_reader_refuses"];
    let body = body_of(r);
    assert_eq!(
        decode_gate_body_v2(&body).map(|_| ()).map_err(|e| e.rule()),
        Err(r["rule"].as_str().unwrap())
    );
    assert!(GateSealBody::decode(&body).is_ok());
}
