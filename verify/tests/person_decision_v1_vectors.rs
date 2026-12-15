//! Every case of `conformance/person_decision_v1_vector.json` (`person-decision.v1.md`): the content digest
//! and the signed bytes rebuild byte for byte, and the signature (Ed25519 strict, or P-256 ES256 low-S, by
//! the voter AID) then the window give `expect.offline` and, with the admission default lifetime at
//! `now = accepted_at_ms`, `expect.admission_default`. `bad_signature` is checked before the lifetime.
//! Then the same record through the voter check (`src/voter.rs`), as a sealed `person_decision` entry.

use seam_verify::commitment::{ExplanationEntry, VoterVerification};
use seam_verify::person::{
    person_decision_admission_window_holds, person_decision_content,
    person_decision_offline_window_holds, person_decision_signature_ok, person_decision_signed,
    PersonDecisionSigner, PERSON_DECISION_CONTEXT, PERSON_DECISION_MAX_LIFETIME_MS_DEFAULT,
    PERSON_DECISION_SKEW_MS,
};
use seam_verify::voter::{verify_record, VoterFailure};
use serde_json::Value;

fn load() -> Value {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../conformance/person_decision_v1_vector.json");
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
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn every_case_rebuilds_and_verifies_as_expected() {
    let v = load();
    assert_eq!(
        v["domain"].as_str().unwrap().as_bytes(),
        PERSON_DECISION_CONTEXT
    );
    assert_eq!(v["skew_ms"].as_u64(), Some(PERSON_DECISION_SKEW_MS));
    assert_eq!(
        v["admission_max_lifetime_ms_default"].as_u64(),
        Some(PERSON_DECISION_MAX_LIFETIME_MS_DEFAULT)
    );
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 30);
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let f = &c["fields"];
        let s = |k: &str| f[k].as_str().unwrap();
        let n = |k: &str| f[k].as_u64().unwrap();
        let case: [u8; 32] = unhex(s("case_digest").strip_prefix("sha256:").unwrap())
            .try_into()
            .unwrap();
        let content = person_decision_content(
            s("tenant"),
            s("namespace"),
            s("decision_id"),
            &case,
            s("action"),
        );
        assert_eq!(
            hex(&content),
            c["content_hex"].as_str().unwrap(),
            "{name}: content"
        );
        let signer = PersonDecisionSigner {
            issuer: s("issuer"),
            audience: s("audience"),
            voter_aid: s("voter_aid"),
            participant: s("participant"),
            issued_at_ms: n("issued_at_ms"),
            expires_at_ms: n("expires_at_ms"),
            reason: s("reason"),
        };
        let signed = person_decision_signed(&signer, &content);
        assert_eq!(
            hex(&signed),
            c["signed_hex"].as_str().unwrap(),
            "{name}: signed"
        );
        let sig = unhex(c["signature_hex"].as_str().unwrap());
        let sig_ok = person_decision_signature_ok(s("voter_aid"), &signed, &sig);
        let (i, e, a) = (n("issued_at_ms"), n("expires_at_ms"), n("accepted_at_ms"));
        let offline = if !sig_ok {
            "bad_signature"
        } else if !person_decision_offline_window_holds(i, e, a) {
            "lifetime"
        } else {
            "ok"
        };
        let admission = if !sig_ok {
            "bad_signature"
        } else if !person_decision_admission_window_holds(
            i,
            e,
            a,
            PERSON_DECISION_MAX_LIFETIME_MS_DEFAULT,
        ) {
            "lifetime"
        } else {
            "ok"
        };
        assert_eq!(
            offline,
            c["expect"]["offline"].as_str().unwrap(),
            "{name}: offline"
        );
        assert_eq!(
            admission,
            c["expect"]["admission_default"].as_str().unwrap(),
            "{name}: admission"
        );

        // The same record, sealed as a `person_decision` entry, through the voter check.
        let entry = ExplanationEntry {
            kind: "person_decision".into(),
            participant: s("participant").into(),
            proposal_id: String::new(),
            value: s("action").into(),
            reason: s("reason").into(),
            confidence: None,
            rationale_ref: None,
            voter_verification: Some(VoterVerification {
                method: "pop".into(),
                principal: s("voter_aid").into(),
                content_digest: content.to_vec(),
                issued_at_ms: i,
                expires_at_ms: e,
                signature: sig.clone(),
                signer_certificate: Vec::new(),
                tenant: s("tenant").into(),
                namespace: s("namespace").into(),
                session_id: String::new(),
                opened_at_millis: 0,
                issuer: s("issuer").into(),
                audience: s("audience").into(),
                accepted_at_ms: a,
            }),
        };
        let want = match offline {
            "ok" => Ok(()),
            "bad_signature" => Err(VoterFailure::BadSignature),
            // The voter check tests the window first and reports it as a malformed record.
            _ => Err(VoterFailure::Malformed),
        };
        assert_eq!(verify_record(&entry), want, "{name}: voter check");
    }
}
