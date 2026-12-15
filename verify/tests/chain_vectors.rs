//! `chain_bundle` v2 (W4 train 1, seam#264) against the runtime's chain vectors, copied byte for byte from
//! seam-runtime `fixtures/chain/` into `conformance/chain/`:
//!
//! * `chain_genesis_vectors.json` — every `genesis` row (preimage and digest), every `key_refusal` row, and
//!   the `genesis_mismatch` row (a claimed zero genesis is not `genesis(K)`); each refusal by its rule name;
//! * `../conformance/flow_ref_unsealed_vectors.json` case f — the FlowRef version rule.
//!
//! `chain_link_vectors.json` is no longer walked here. Its rows are chain-keyed chains, keyed by the
//! deleted tag 29 (`chain`, seam-runtime#2821), and seam-verify walks per tenant only, as the runtime's
//! own verifier does since that change (it deleted its chain-keyed walk). The S-3 batch rules those rows
//! also exercised are covered on the per-tenant walk by `src/verify.rs`'s unit tests.

use seam_verify::chain_key::ChainKey;
use seam_verify::verify::hex;
use seam_verify::wire::Event;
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

fn key(k: &Value) -> Result<ChainKey, &'static str> {
    ChainKey::new(
        k["kind"].as_u64().unwrap() as u32,
        k["stream_id"].as_str().unwrap(),
        k["tenant"].as_str().unwrap(),
        k["flow_id"].as_str().unwrap(),
        k["env"].as_str().unwrap(),
        k["version"].as_u64().unwrap() as u32,
    )
}

#[test]
fn every_genesis_row_matches() {
    let v = load("chain_genesis_vectors.json");
    assert_eq!(v["bundle_version"], 2);
    let cases = v["cases"].as_array().unwrap();
    let (mut genesis, mut refusals, mut mismatch) = (0, 0, 0);
    for row in cases {
        let name = row["name"].as_str().unwrap();
        match row["type"].as_str().unwrap() {
            "genesis" => {
                genesis += 1;
                let k = key(&row["key"]).unwrap_or_else(|r| panic!("{name}: {r}"));
                assert_eq!(hex(&k.genesis_preimage()), row["preimage_hex"], "{name}");
                assert_eq!(hex(&k.genesis()), row["genesis_hex"], "{name}");
            }
            "key_refusal" => {
                refusals += 1;
                assert_eq!(
                    key(&row["key"]),
                    Err(row["rule"].as_str().unwrap()),
                    "{name}"
                );
            }
            "genesis_mismatch" => {
                mismatch += 1;
                let k = key(&row["key"]).unwrap_or_else(|r| panic!("{name}: {r}"));
                assert_ne!(
                    hex(&k.genesis()),
                    row["claimed_genesis_hex"].as_str().unwrap(),
                    "{name}: the claimed genesis must not be accepted"
                );
            }
            other => panic!("{name}: unknown type {other}"),
        }
    }
    assert_eq!((genesis, refusals, mismatch), (5, 18, 1));
}

/// `flow_ref_unsealed_vectors.json` case f: `FlowRef.version ≥ 1` exactly when env = sandbox; live may
/// carry 0 or a promoted version. Each ref stamped on a real event and decoded through the JSON reader.
#[test]
fn the_flow_ref_version_rule_matches_case_f() {
    use seam_verify::wire::FLOW_REF_SANDBOX_VERSION_MISSING;
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../conformance/flow_ref_unsealed_vectors.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    let f = v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["type"] == "flow_ref_version_rule")
        .unwrap();
    let golden =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/goldens/attested_chain.jsonl");
    let base: Value = serde_json::from_str(
        std::fs::read_to_string(golden)
            .unwrap()
            .lines()
            .next()
            .unwrap(),
    )
    .unwrap();
    let mut n = 0;
    for r in f["refs"].as_array().unwrap() {
        n += 1;
        let mut l = base.clone();
        l["flow_ref"] = r["flow_ref"].clone();
        let got = Event::parse(&l.to_string());
        match r["refusal"].as_str() {
            None => assert_eq!(
                got.unwrap().flow_ref.unwrap().version as u64,
                r["flow_ref"]["version"].as_u64().unwrap()
            ),
            Some(rule) => {
                assert_eq!(rule, FLOW_REF_SANDBOX_VERSION_MISSING);
                assert!(got.err().unwrap().starts_with(rule));
            }
        }
    }
    assert_eq!(n, 4);
}
