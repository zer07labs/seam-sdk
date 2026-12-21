//! `conformance/tct_exp_extended.json`: when a commitment token has expired, and which `exp` is no time at
//! all. The same file the other five languages replay.

use seam_verify::commitment::{verify_commitment_tct, Commitment};
use serde_json::Value;

#[test]
fn every_exp_case_gets_the_answer_every_language_gives_it() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../conformance/tct_exp_extended.json"
    );
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let text = |k: &str| v["commitment"][k].as_str().unwrap().to_owned();
    let mut wrong = Vec::new();
    let mut accepted = 0;
    let cases = v["cases"].as_array().unwrap();
    for case in cases {
        let c = Commitment {
            id: text("id"),
            action: text("action"),
            authority: text("authority"),
            supersedes: None,
            auth_method: text("auth_method"),
            trust_basis: text("trust_basis"),
            committer: text("committer"),
            explanation: Vec::new(),
            selection_digest: None,
            certificate_digest: None,
            governing_doc_sha256: None,
            signed_artifact: case["jws"].as_str().unwrap().to_owned(),
        };
        let now = case["now_s"]
            .as_u64()
            .expect("a clock this reader can take");
        let got = verify_commitment_tct(v["issuer_aid"].as_str().unwrap(), &c, &[], now);
        accepted += usize::from(got.is_ok());
        if got.is_ok() != case["expect"].as_bool().unwrap() {
            wrong.push(format!("{}: {got:?}", case["name"]));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    assert!(
        accepted > 0 && accepted < cases.len(),
        "both answers are present"
    );
}
