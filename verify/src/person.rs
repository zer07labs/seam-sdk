//! A person's decision on a routed case (seam-runtime `docs/specs/person-decision.v1.md`): the
//! `seam-person-decision-v1` framing, its signature under an Ed25519 or P-256 voter AID, and the reader rule
//! for a `person_decided` seal (Gate body v3 kind 6) and for one while the model was out (Gate body v4
//! kind 7), [`check_person_route`].
//!
//! Pinned by `conformance/person_decision_v1_vector.json` (the framing, the signatures and the windows) and
//! `conformance/v7/person_decision_records.json` (whole records, through the `commitment` subcommand). An
//! independent reading: it links none of the runtime's code.
//!
//! ```text
//! F(x)    = u32_LE(len(x)) ‖ x
//! content = SHA-256( F("seam-person-decision-v1") ‖ F(tenant) ‖ F(namespace) ‖ F(decision_id)
//!                    ‖ case_digest[32] ‖ F(action) )
//! signed  = F("seam-person-decision-v1") ‖ F(issuer) ‖ F(audience) ‖ F(voter_aid) ‖ F(participant)
//!           ‖ content[32] ‖ be64(issued_at_ms) ‖ be64(expires_at_ms) ‖ F(reason)
//! ```
//!
//! What a record proves: the holder of the key the voter AID embeds signed this decision id, case, action
//! and reason. **Distinct keys, not distinct parties.**

use sha2::{Digest, Sha256};

use crate::commitment::{Commitment, ExplanationEntry};
use crate::gate_answer::{check_seal_kind, facts_of, InstructionKind, SealKindError};
use crate::gate_v3::{GateSealBody, SealKind};
use crate::stage_b::DecisionIdV2;

/// The domain tag both framings open with.
pub const PERSON_DECISION_CONTEXT: &[u8] = b"seam-person-decision-v1";
/// The explanation kind word.
pub const PERSON_DECISION_KIND: &str = "person_decision";
/// How far ahead of acceptance a decision may be issued (the voter PoP skew, 60 s).
pub const PERSON_DECISION_SKEW_MS: u64 = 60 * 1000;
/// The admission default for `expires − issued` (offline readers apply no maximum lifetime).
pub const PERSON_DECISION_MAX_LIFETIME_MS_DEFAULT: u64 = 15 * 60 * 1000;
/// Every person decision signature is exactly 64 bytes (Ed25519 `R‖S`, or P-256 JOSE `R‖S`).
pub const PERSON_DECISION_SIGNATURE_LEN: usize = 64;

fn put(m: &mut Vec<u8>, x: &[u8]) {
    let n = u32::try_from(x.len()).unwrap_or(u32::MAX);
    m.extend_from_slice(&n.to_le_bytes());
    m.extend_from_slice(x);
}

/// The content digest a person signs.
pub fn person_decision_content(
    tenant: &str,
    namespace: &str,
    decision_id: &str,
    case_digest: &[u8; 32],
    action: &str,
) -> [u8; 32] {
    let mut m = Vec::new();
    put(&mut m, PERSON_DECISION_CONTEXT);
    put(&mut m, tenant.as_bytes());
    put(&mut m, namespace.as_bytes());
    put(&mut m, decision_id.as_bytes());
    m.extend_from_slice(case_digest);
    put(&mut m, action.as_bytes());
    Sha256::digest(&m).into()
}

/// Who signed, for whom, when and why: the signed input's other fields.
#[derive(Clone, Copy, Debug)]
pub struct PersonDecisionSigner<'a> {
    pub issuer: &'a str,
    pub audience: &'a str,
    pub voter_aid: &'a str,
    pub participant: &'a str,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub reason: &'a str,
}

/// The exact bytes a person signs.
pub fn person_decision_signed(s: &PersonDecisionSigner<'_>, content: &[u8]) -> Vec<u8> {
    let mut m = Vec::new();
    put(&mut m, PERSON_DECISION_CONTEXT);
    put(&mut m, s.issuer.as_bytes());
    put(&mut m, s.audience.as_bytes());
    put(&mut m, s.voter_aid.as_bytes());
    put(&mut m, s.participant.as_bytes());
    m.extend_from_slice(content);
    m.extend_from_slice(&s.issued_at_ms.to_be_bytes());
    m.extend_from_slice(&s.expires_at_ms.to_be_bytes());
    put(&mut m, s.reason.as_bytes());
    m
}

/// The key a voter AID embeds, selected by the AID's own form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VoterKey {
    /// `aid:pubkey:ed25519:<43>` or the untagged `aid:pubkey:<43>`: 32 raw bytes.
    Ed25519([u8; 32]),
    /// `aid:pubkey:p256:<44>`: a 33-byte SEC1 compressed point (`0x02`/`0x03` first).
    P256([u8; 33]),
}

/// Parse a voter AID as AITP does: `aid:pubkey:ed25519:` (43 base64url chars), `aid:pubkey:p256:` (44,
/// a compressed point), or the untagged `aid:pubkey:` (43, Ed25519). An untagged identifier holding `:` names
/// an unsupported method. Base64url is strict (no padding, canonical trailing bits).
pub fn voter_key(aid: &str) -> Option<VoterKey> {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let strict = |s: &str, len: usize| -> Option<Vec<u8>> {
        if s.len() != len
            || !s
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return None;
        }
        b64.decode(s).ok()
    };
    if let Some(id) = aid.strip_prefix("aid:pubkey:ed25519:") {
        return strict(id, 43)?.try_into().ok().map(VoterKey::Ed25519);
    }
    if let Some(id) = aid.strip_prefix("aid:pubkey:p256:") {
        let raw: [u8; 33] = strict(id, 44)?.try_into().ok()?;
        return matches!(raw[0], 0x02 | 0x03).then_some(VoterKey::P256(raw));
    }
    let id = aid.strip_prefix("aid:pubkey:")?;
    if id.contains(':') {
        return None;
    }
    strict(id, 43)?.try_into().ok().map(VoterKey::Ed25519)
}

/// The one spelling that names `aid`'s key: `aid:pubkey:<id>` is `aid:pubkey:ed25519:<id>`, every other text is
/// itself. Of two AIDs that [`voter_key`] parses, the results are equal exactly when the keys are, because its
/// base64url is strict. Text that is no key stays distinct text.
pub fn canonical_spelling(aid: &str) -> String {
    match aid.strip_prefix("aid:pubkey:") {
        Some(id) if !id.contains(':') => format!("aid:pubkey:ed25519:{id}"),
        _ => aid.to_owned(),
    }
}

/// Verify a 64-byte signature under the key `voter_aid` embeds: strict Ed25519, or P-256 ECDSA over
/// SHA-256(`signed`) with `R`/`S` in `1..n` and **high-S refused** (RFC-AITP-0001 §5.4.7). The algorithm is
/// the AID's, never the signature's.
///
/// This checks one signature only. A `true` here is not a verified record or commitment and says
/// nothing of its content; the yes of v8 SPEC §10 is the `answer` of a full verification.
pub fn person_decision_signature_ok(voter_aid: &str, signed: &[u8], signature: &[u8]) -> bool {
    let Ok(sig) = <[u8; PERSON_DECISION_SIGNATURE_LEN]>::try_from(signature) else {
        return false;
    };
    match voter_key(voter_aid) {
        Some(VoterKey::Ed25519(k)) => ed25519_dalek::VerifyingKey::from_bytes(&k)
            .is_ok_and(|vk| crate::verify::ed25519_verify_strict(&vk, signed, &sig)),
        Some(VoterKey::P256(k)) => {
            use p256::ecdsa::signature::hazmat::PrehashVerifier;
            let Ok(vk) = p256::ecdsa::VerifyingKey::from_sec1_bytes(&k) else {
                return false;
            };
            let Ok(s) = p256::ecdsa::Signature::from_slice(&sig) else {
                return false;
            };
            // ecdsa 0.16: `normalize_s` is `Some` exactly when S is high.
            if s.normalize_s().is_some() {
                return false;
            }
            let d: [u8; 32] = Sha256::digest(signed).into();
            vk.verify_prehash(&d, &s).is_ok()
        }
        None => false,
    }
}

/// The offline window, at the sealed acceptance time: `issued ≤ expires`, `issued ≤ accepted + 60 s`,
/// `accepted ≤ expires`. No maximum lifetime (that is an admission rule).
pub fn person_decision_offline_window_holds(
    issued_at_ms: u64,
    expires_at_ms: u64,
    accepted_at_ms: u64,
) -> bool {
    issued_at_ms <= expires_at_ms
        && issued_at_ms <= accepted_at_ms.saturating_add(PERSON_DECISION_SKEW_MS)
        && accepted_at_ms <= expires_at_ms
}

/// The admission window: the offline window at `now_ms`, and `expires − issued ≤ max_lifetime_ms`.
pub fn person_decision_admission_window_holds(
    issued_at_ms: u64,
    expires_at_ms: u64,
    now_ms: u64,
    max_lifetime_ms: u64,
) -> bool {
    person_decision_offline_window_holds(issued_at_ms, expires_at_ms, now_ms)
        && expires_at_ms - issued_at_ms <= max_lifetime_ms
}

/// What [`check_person_route`] found: no person route, or a person's decision that rebuilt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PersonRoute {
    None,
    /// The model said that a person decides, and one did.
    PersonDecided,
    /// A person decided and there is no answer of the model. That it was out is the server's statement.
    PersonDecidedInOutage,
}

impl PersonRoute {
    /// The JSON `route` word.
    pub fn word(self) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::PersonDecided => Some("person_decided"),
            Self::PersonDecidedInOutage => Some("person_decided_in_outage"),
        }
    }
}

/// Why a record fails the reader rule for a person's decision. [`Self::rule`] is the spec's name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PersonRouteError {
    /// A `person_decided` seal read without a decision id bound to the record, or over an answer this reader
    /// cannot read.
    Unchecked,
    SealKind(SealKindError),
    RouteWithoutPerson,
    TooMany,
    WithoutRoute,
    Malformed,
    ContentMismatch,
}

impl PersonRouteError {
    pub fn rule(self) -> &'static str {
        match self {
            Self::Unchecked => "seal_person_decided_unchecked",
            Self::SealKind(e) => e.rule(),
            Self::RouteWithoutPerson => "route_without_person",
            Self::TooMany => "person_decisions_too_many",
            Self::WithoutRoute => "person_decision_without_route",
            Self::Malformed => "person_decision_malformed",
            Self::ContentMismatch => "person_decision_content_mismatch",
        }
    }

    /// The rule name, then why (the CLI's error text).
    pub fn explain(self) -> String {
        let why = match self {
            Self::Unchecked => {
                "a person's decision (seal kind 6 or 7) is read only with the decision id its TCT names (pass \
                 --decision <ID>), and kind 6 only with an answer this verifier can read"
            }
            Self::SealKind(_) => "the Gate seal kind does not fit the answer it seals",
            Self::RouteWithoutPerson => {
                "a seal of a person's decision (kind 6 or 7) carries no person_decision entry: a case sealed \
                 without the person's signed decision"
            }
            Self::TooMany => "the seal of a person's decision carries more than one person_decision entry",
            Self::WithoutRoute => {
                "a person_decision entry on a record that is not a person's decision (seal kind 6 or 7)"
            }
            Self::Malformed => {
                "the person_decision entry is not the record's action, sets a proposal, confidence or \
                 rationale, or carries no voter record"
            }
            Self::ContentMismatch => {
                "the person signed another decision, case, action, tenant or namespace than this \
                 record's: its content does not rebuild from the record, the bound decision id and the \
                 case (the answer's inputs_hash, or the case digest of an outage)"
            }
        };
        format!("{}: {why}", self.rule())
    }
}

impl std::fmt::Display for PersonRouteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.rule())
    }
}

/// The reader rule for a person's decision, in the runtime's order (seam-trust-aitp `person_reader.rs`):
///
/// 1. Not a `person_decided` seal: any `person_decision` entry is `person_decision_without_route`; an `answer`
///    seal over a readable `escalate` answer is `seal_answer_on_escalate`; else no route.
/// 2. A `person_decided` seal needs the Gate body, the bound decision id (a decision id v2) and a readable
///    tag-`0x04` answer (`seal_person_decided_unchecked`), then passes [`check_seal_kind`].
/// 3. Exactly one `person_decision` entry (`route_without_person`, `person_decisions_too_many`), with a record,
///    its value the record's action and no proposal, confidence or rationale (`person_decision_malformed`).
/// 4. Its record's tenant and session are the decision's, and its `content_digest` rebuilds from the record's
///    tenant and namespace, the decision id, the answer's `inputs_hash` and the action
///    (`person_decision_content_mismatch`).
///
/// While the model was out (kind 7) there is no answer: step 2 needs the decision id and an action
/// (`seal_empty_action`), and the case is the body's own `case_digest`.
///
/// `decision_id` must be the decision the record is **bound to** (a TCT `jti` names it, or an export's
/// header), never the Commitment's id. The signature is the voter check's ([`crate::voter`]), not this rule's.
///
/// **SDK addition.** `expected_namespace`, when given, must equal the record's namespace, else
/// `person_decision_content_mismatch`: the content digest frames the namespace the record states, so without
/// it a reader learns which namespace the person signed for but not that it is the one it expected.
pub fn check_person_route(
    gate: Option<&GateSealBody>,
    commitment: &Commitment,
    decision_id: Option<&str>,
    expected_namespace: Option<&str>,
) -> Result<PersonRoute, PersonRouteError> {
    let entries: Vec<&ExplanationEntry> = commitment
        .explanation
        .iter()
        .filter(|e| e.kind == PERSON_DECISION_KIND)
        .collect();
    let kind = gate.and_then(GateSealBody::seal_kind);
    if !matches!(
        kind,
        Some(SealKind::PersonDecided | SealKind::PersonDecidedInOutage)
    ) {
        if !entries.is_empty() {
            return Err(PersonRouteError::WithoutRoute);
        }
        if kind == Some(SealKind::Answer) {
            if let Some(f) = gate.and_then(facts_of) {
                if f.instruction == InstructionKind::Escalate {
                    return Err(PersonRouteError::SealKind(SealKindError::AnswerOnEscalate));
                }
            }
        }
        return Ok(PersonRoute::None);
    }
    let gate = gate.ok_or(PersonRouteError::Unchecked)?;
    let id = decision_id
        .and_then(|d| DecisionIdV2::parse(d).ok())
        .ok_or(PersonRouteError::Unchecked)?;
    let (route, case_digest) = if let Some(outage) = gate.v4() {
        if commitment.action.is_empty() {
            return Err(PersonRouteError::SealKind(SealKindError::EmptyAction));
        }
        (PersonRoute::PersonDecidedInOutage, outage.case_digest)
    } else {
        let facts = facts_of(gate).ok_or(PersonRouteError::Unchecked)?;
        check_seal_kind(
            SealKind::PersonDecided,
            Some(&id),
            gate.unit_ref(),
            &commitment.action,
            &facts,
        )
        .map_err(PersonRouteError::SealKind)?;
        (PersonRoute::PersonDecided, facts.inputs_hash)
    };
    let e = match entries.as_slice() {
        [] => return Err(PersonRouteError::RouteWithoutPerson),
        [e] => *e,
        _ => return Err(PersonRouteError::TooMany),
    };
    let r = e
        .voter_verification
        .as_ref()
        .ok_or(PersonRouteError::Malformed)?;
    if e.value != commitment.action
        || !e.proposal_id.is_empty()
        || e.confidence.is_some()
        || e.rationale_ref.is_some()
    {
        return Err(PersonRouteError::Malformed);
    }
    let decision_text = id.to_string();
    let content = person_decision_content(
        &r.tenant,
        &r.namespace,
        &decision_text,
        &case_digest,
        &commitment.action,
    );
    if r.tenant != id.tenant()
        || r.session_id != id.session().to_string()
        || r.content_digest[..] != content[..]
    {
        return Err(PersonRouteError::ContentMismatch);
    }
    if expected_namespace.is_some_and(|ns| ns != r.namespace) {
        return Err(PersonRouteError::ContentMismatch);
    }
    Ok(route)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commitment::VoterVerification;

    const ID: &str = "dec:acme:flow_1:l:019b0c4e-8f00-7abc-8def-0123456789ab";
    const SESSION: &str = "019b0c4e-8f00-7abc-8def-0123456789ab";

    // Two compact forms of `conformance/answer-v4/vectors.json`: `certificate_asks_a_person` and `agent_chooses`.
    // They are here because this file ships without that folder.
    const ASKS_A_PERSON: &str = "\
        d2040064019b6b1c6b017d108f000000000000a177ebd535d69216fa84b73b55b6590f9e99eaca29115fc5a2\
        415b1415d69a51f500b28559616434dd90055e8daa30fba6ceada37aaf45cff60dc1213ef3e3e6bcb1020202\
        000007617070726f76653fe00000000000003fec000000000000ae02fbb1537b3c0bc7d05e87ffb90549dd5f\
        5ae91f05a27fb07a67fa0136dd9eebcd8ce2f706d64710ac51417beb89a408c02143867192851f519c0e061e\
        d25a002abb0c7504942892f45cc77ff56274d5a24d0ebd8b1bcfff5e2604218c33c785653d089599e2b17930\
        e4579044928ba7d9d77927b35f3fccbd491d80de41cef1d30280c6ffd6ac34b0ea010305012900000001037d\
        a4e6eb1ec4924e5ebdbd5ab968d8cfe465d8cbb6e6a3a6c16d863bfc56326be77cb182b15d84feef71d1761f\
        4f15ffc8f9e9219a05177f57f0e7b33a99a5bfcac026f3b1558a0a\
        ";
    const AGENT_CHOOSES: &str = "\
        d2040068019b6b1c6b017d108f000000000000a177ebd535d69216fa84b73b55b6590f9e99eaca29115fc5a2\
        415b1415d69a51f500b28559616434dd90055e8daa30fba6ceada37aaf45cff60dc1213ef3e3e6bcb1010200\
        00020007617070726f76653fee0000000000003fec000000000000ae02fbb1537b3c0bc7d05e87ffb90549dd\
        5f5ae91f05a27fb07a67fa0136dd9eebcd8ce2f706d64710ac51417beb89a408c02143867192851f519c0e06\
        1ed25a002abb0c7504942892f45cc77ff56274d5a24d0ebd8b1bcfff5e2604218c33c785653d089599e2b179\
        30e4579044928ba7d9d77927b35f3fccbd491d80de41cef1d30080c6ffd6ac34b0ea0103010000000001037d\
        a4e6eb1ec4924e137f9e321b80576aa217da37cf8483810714f8f7f90ed3df571f7dc9eb20a8b4f0b1a8597c\
        0b8defc01506a0acf698d1a2c0488020f967e086bed3895d9b150f\
        ";

    /// An example with another `inputs_hash`. Its signature does not hold then, and no rule of a record asks
    /// for it.
    fn compact(hex: &str, inputs_hash: [u8; 32]) -> Vec<u8> {
        let mut b = crate::proof::hex_decode(hex).unwrap();
        b[20..52].copy_from_slice(&inputs_hash);
        b
    }

    fn gate(kind: u8, block: &[u8]) -> GateSealBody {
        let mut b = vec![0x03, 1];
        b.extend_from_slice(&800u64.to_be_bytes());
        b.push(3);
        b.extend_from_slice(&7u64.to_be_bytes());
        b.push(kind);
        b.push(0);
        b.push(0x04);
        b.extend_from_slice(block);
        GateSealBody::decode(&b).unwrap()
    }

    fn answer_v2(block: &[u8]) -> GateSealBody {
        let mut b = vec![0x02, 1];
        b.extend_from_slice(&800u64.to_be_bytes());
        b.push(3);
        b.extend_from_slice(&7u64.to_be_bytes());
        b.push(0x04);
        b.extend_from_slice(block);
        GateSealBody::decode(&b).unwrap()
    }

    fn entry(action: &str, content: [u8; 32]) -> ExplanationEntry {
        ExplanationEntry {
            kind: PERSON_DECISION_KIND.into(),
            participant: "reviewer".into(),
            proposal_id: String::new(),
            value: action.into(),
            reason: "why".into(),
            confidence: None,
            rationale_ref: None,
            voter_verification: Some(VoterVerification {
                method: "pop".into(),
                principal: String::new(),
                content_digest: content.to_vec(),
                issued_at_ms: 0,
                expires_at_ms: 0,
                signature: Vec::new(),
                signer_certificate: Vec::new(),
                tenant: "acme".into(),
                namespace: "default".into(),
                session_id: SESSION.into(),
                opened_at_millis: 0,
                issuer: String::new(),
                audience: String::new(),
                accepted_at_ms: 0,
            }),
        }
    }

    fn commitment(entries: Vec<ExplanationEntry>) -> Commitment {
        Commitment {
            id: "c".into(),
            action: "loan.declined".into(),
            authority: "gate".into(),
            supersedes: None,
            auth_method: "aitp".into(),
            trust_basis: "verified".into(),
            committer: "agent".into(),
            explanation: entries,
            selection_digest: None,
            certificate_digest: None,
            governing_doc_sha256: None,
            signed_artifact: String::new(),
        }
    }

    #[test]
    fn every_route_rule_in_order() {
        let h = [9u8; 32];
        let good = person_decision_content("acme", "default", ID, &h, "loan.declined");
        let esc = compact(ASKS_A_PERSON, h);
        let rule = |g: Option<&GateSealBody>, c: &Commitment, d: Option<&str>, ns: Option<&str>| {
            check_person_route(g, c, d, ns).map_err(PersonRouteError::rule)
        };
        let ok = commitment(vec![entry("loan.declined", good)]);
        let six = gate(6, &esc);
        assert_eq!(
            rule(Some(&six), &ok, Some(ID), None),
            Ok(PersonRoute::PersonDecided)
        );
        assert_eq!(
            rule(Some(&six), &ok, Some(ID), Some("default")),
            Ok(PersonRoute::PersonDecided)
        );
        assert_eq!(
            rule(Some(&six), &ok, Some(ID), Some("other")),
            Err("person_decision_content_mismatch")
        );
        assert_eq!(
            rule(Some(&six), &ok, None, None),
            Err("seal_person_decided_unchecked")
        );
        assert_eq!(
            rule(Some(&gate(6, &[0xD2, 0x04, 0])), &ok, Some(ID), None),
            Err("seal_person_decided_unchecked")
        );
        assert_eq!(
            rule(
                Some(&gate(6, &compact(AGENT_CHOOSES, h))),
                &ok,
                Some(ID),
                None
            ),
            Err("seal_person_decided_not_escalate")
        );
        assert_eq!(
            rule(Some(&six), &commitment(vec![]), Some(ID), None),
            Err("route_without_person")
        );
        let two = commitment(vec![
            entry("loan.declined", good),
            entry("loan.declined", good),
        ]);
        assert_eq!(
            rule(Some(&six), &two, Some(ID), None),
            Err("person_decisions_too_many")
        );
        let other = commitment(vec![entry("loan.approved", good)]);
        assert_eq!(
            rule(Some(&six), &other, Some(ID), None),
            Err("person_decision_malformed")
        );
        let mut bare = entry("loan.declined", good);
        bare.voter_verification = None;
        assert_eq!(
            rule(Some(&six), &commitment(vec![bare]), Some(ID), None),
            Err("person_decision_malformed")
        );
        let swapped = commitment(vec![entry("loan.declined", [1; 32])]);
        assert_eq!(
            rule(Some(&six), &swapped, Some(ID), None),
            Err("person_decision_content_mismatch")
        );
        // Not kind 6.
        let delegate = answer_v2(&compact(AGENT_CHOOSES, h));
        assert_eq!(
            rule(Some(&delegate), &ok, Some(ID), None),
            Err("person_decision_without_route")
        );
        assert_eq!(
            rule(None, &ok, Some(ID), None),
            Err("person_decision_without_route")
        );
        assert_eq!(
            rule(Some(&answer_v2(&esc)), &commitment(vec![]), None, None),
            Err("seal_answer_on_escalate")
        );
        assert_eq!(
            rule(Some(&delegate), &commitment(vec![]), None, None),
            Ok(PersonRoute::None)
        );
        assert_eq!(
            rule(None, &commitment(vec![]), None, None),
            Ok(PersonRoute::None)
        );
    }

    #[test]
    fn voter_aids_parse_as_aitp_does() {
        let k43 = "IBLLkMpg6OXY2vZuInLSIz4EhtVX6MZhQe2JIBd9frc";
        assert!(matches!(
            voter_key(&format!("aid:pubkey:ed25519:{k43}")),
            Some(VoterKey::Ed25519(_))
        ));
        assert!(matches!(
            voter_key(&format!("aid:pubkey:{k43}")),
            Some(VoterKey::Ed25519(_))
        ));
        assert_eq!(voter_key(&format!("aid:pubkey:x:{k43}")), None);
        assert_eq!(voter_key(&format!("aid:pubkey:ed25519:{k43}=")), None);
        let p = format!("aid:pubkey:p256:A{}", "A".repeat(43));
        assert_eq!(
            voter_key(&p),
            None,
            "a first byte of 0x00 is not a compressed point"
        );
        assert_eq!(voter_key("aid:other:x"), None);
    }

    #[test]
    fn the_offline_window_has_no_lifetime_and_admission_has_one() {
        assert!(person_decision_offline_window_holds(0, u64::MAX, 0));
        assert!(!person_decision_admission_window_holds(
            0,
            u64::MAX,
            0,
            900_000
        ));
        assert!(person_decision_offline_window_holds(60_000, 70_000, 0));
        assert!(!person_decision_offline_window_holds(60_001, 70_000, 0));
        assert!(!person_decision_offline_window_holds(2, 1, 1));
        assert!(!person_decision_offline_window_holds(0, 10, 11));
        assert!(person_decision_offline_window_holds(
            u64::MAX,
            u64::MAX,
            u64::MAX
        ));
    }
}
