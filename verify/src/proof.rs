//! One sealed record, verified from the pinned issuer AID alone: the `commitment` subcommand's library.
//!
//! Two inputs, one rule set:
//!
//! * **seamd's REST proof JSON** (`GET /v1/decisions/{id}/proof`, `CommitmentOut`: bytes as integer arrays or
//!   base64, `gate_v2` the exact Gate body as an array, lowercase hex or `{"body": …}`, `selection` an object), optionally wrapped as
//!   `{"commitment": …, "issuer_aid": …}`. The TCT's statement selects the digest version: a v7 statement
//!   takes its Gate body from `gate_v2` and its chain env from `env`; a v5/v6 statement takes `gate` (body v1)
//!   and `env` as its `0x05`/`0x06` trailers, and refuses `gate_v2`. A proof names no decision of its own: the
//!   caller's `--decision` binds only when the verified TCT's `jti` names it, and is refused otherwise.
//! * **A single-record export** (`{"record_export": {version, entry, seal_key_cert, inclusion}}`), verified by
//!   [`crate::stage_b::verify_record_entry_v7`]; its header's decision id is the bound decision. Its inclusion
//!   under a chain head (and so `admitted_at_ms`) is not checked offline.
//!
//! Then, on both: the reader rule for a person's decision ([`crate::person::check_person_route`]) under the
//! bound decision, the voter records ([`crate::voter::verify_commitment_voters_with_person`]) scoped to that
//! decision's session, the Gate seal kind against its answer, and option selection when a block is carried. The route rule runs **before** the
//! voter check, so a person's decision signed for another decision reports
//! `person_decision_content_mismatch` (the runtime's REST path reports the voter check's prose first).
//!
//! Nothing inside a Gate block is verified beyond what those rules read (decision-api's signature and anchor
//! are not checked): the JSON `gate_v2` word is `bound_not_inspected`, as the runtime's.

use crate::commitment::{
    explanation_digest, parse_no_duplicate_keys, select_from_ext, served_commitment_trailers,
    verify_tct_envelope, Commitment, CommitmentDigestVersion, ExplanationEntry, VoterVerification,
};
use crate::gate_v3::GateSealBody;
use crate::person::{check_person_route, PersonRoute};
use crate::record_v7::{bound_seal_ms_tct, verify_record_v7_tct, RecordV7};
use crate::selection::{encode_body, selection_digest, SelectionBlock};
use crate::stage_b::{verify_record_entry_v7, DecisionIdV2, RecordEntryV7Refusal};
use crate::voter::ContentContext;
use serde_json::Value;

/// Why a record did not verify. The split is the CLI's exit code: `Usage` is 1, `Failed` is 2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProofError {
    /// Not a document this tool can read (not JSON), or the pinned AID is unusable.
    Usage(String),
    /// Refused: the message leads with the rule name where one exists.
    Failed(String),
}

impl std::fmt::Display for ProofError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Usage(m) | Self::Failed(m) => f.write_str(m),
        }
    }
}

/// Which input a record came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofInput {
    Proof,
    RecordExport,
}

impl ProofInput {
    pub fn word(self) -> &'static str {
        match self {
            Self::Proof => "proof",
            Self::RecordExport => "record_export",
        }
    }
}

/// A verified record.
#[derive(Debug, Clone)]
pub struct ProofReport {
    pub input: ProofInput,
    pub commitment: Commitment,
    pub version: CommitmentDigestVersion,
    pub explanation_digest: [u8; 32],
    pub env: Option<String>,
    /// The sealed Gate body (v2 or v3), bound by the TCT; its answer is read only by the route rule.
    pub gate_v2: Option<GateSealBody>,
    /// The decision the record is bound to (a TCT `jti` named it, or the export's header), if any.
    pub decision_id: Option<String>,
    /// The seal millisecond the binding recovered.
    pub sealed_at_ms: Option<u64>,
    pub route: PersonRoute,
    pub voters_verified: usize,
    /// `(winner_proposal_id, votes_linked)` when an option-selection block is carried.
    pub selection: Option<(String, usize)>,
}

fn failed(m: impl Into<String>) -> ProofError {
    ProofError::Failed(m.into())
}

/// A member of the wrong JSON type, spelling or range.
fn malformed(m: impl std::fmt::Display) -> ProofError {
    ProofError::Failed(format!("proof_malformed: {m}"))
}

/// Verify one record document (`raw`, JSON) against the pinned issuer `pinned`. `decision` is the caller's
/// `--decision`, `namespace` the expected namespace a person's decision must name (SDK addition), `now_secs`
/// the time the TCT's expiry is checked at.
pub fn verify_commitment_document(
    raw: &str,
    pinned: &str,
    decision: Option<&str>,
    namespace: Option<&str>,
    now_secs: u64,
) -> Result<ProofReport, ProofError> {
    let root: Value = parse_no_duplicate_keys(raw.as_bytes())
        .map_err(|e| ProofError::Usage(format!("proof_malformed: not strict JSON: {e}")))?;
    crate::verify::aid_to_key(pinned).map_err(|e| {
        ProofError::Usage(format!(
            "seal_key_cert_unverified: --issuer is not a usable AID: {e}"
        ))
    })?;
    match root.get("record_export") {
        Some(export) => verify_export(export, pinned, decision, namespace, now_secs),
        None => verify_proof(&root, pinned, decision, namespace, now_secs),
    }
}

/// The `(tenant, session)` a decision id v2 names, for the voter check.
fn decision_session(decision_id: &str) -> Option<(String, String)> {
    let d = DecisionIdV2::parse(decision_id).ok()?;
    Some((d.tenant().to_owned(), d.session().to_string()))
}

/// What [`check_record`] found: the route, the voter records verified, and option selection's
/// `(winner_proposal_id, votes_linked)`.
type Checked = (PersonRoute, usize, Option<(String, usize)>);

/// The route rule, the voters under the bound decision's session, the Gate seal kind, then option selection.
fn check_record(
    c: &Commitment,
    gate: Option<&GateSealBody>,
    pinned: &str,
    bound: Option<&str>,
    namespace: Option<&str>,
    selection_block: Option<&crate::selection::SelectionBlock>,
) -> Result<Checked, ProofError> {
    let route = check_person_route(gate, c, bound, namespace).map_err(|e| failed(e.explain()))?;
    let session = bound.and_then(decision_session);
    let voters = crate::voter::verify_commitment_voters_with_person(
        &c.explanation,
        pinned,
        session.as_ref().map(|(t, s)| (t.as_str(), s.as_str())),
    )
    .map_err(|e| {
        // The variant token beside the prose: the runtime's reader reports the variant (`Record(BadSignature)`)
        // and the fixtures name either.
        let prose = match e.failure {
            crate::voter::VoterFailure::BadSignature => {
                "does not verify: the entry or the record was altered after the voter signed it"
            }
            crate::voter::VoterFailure::WrongDecision => {
                "names another tenant or session than this decision — a transplanted proof"
            }
            _ => "",
        };
        failed(format!(
            "voter verification: explanation[{}]: {:?}: {}{}{prose}",
            e.index,
            e.failure,
            e.failure,
            if prose.is_empty() { "" } else { "; it " }
        ))
    })?;
    crate::gate_answer::check_record_seal_kind(gate, bound, &c.action)
        .map_err(|e| failed(e.to_string()))?;
    let selection = match selection_block {
        None => None,
        Some(block) => {
            let v = crate::selection::verify_selection(block, &c.explanation, &c.action)
                .map_err(|e| failed(format!("{}: option selection: {e}", e.name())))?;
            Some((v.winner_proposal_id, v.votes_linked))
        }
    };
    Ok((route, voters, selection))
}

// ----- the single-record export ----------------------------------------------------------------------

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok())
        .collect()
}

fn verify_export(
    export: &Value,
    pinned: &str,
    decision: Option<&str>,
    namespace: Option<&str>,
    now_secs: u64,
) -> Result<ProofReport, ProofError> {
    if export.get("version").and_then(Value::as_u64) != Some(1) {
        return Err(failed("record_export.version is not 1"));
    }
    let hex = |k: &str| {
        export
            .get(k)
            .and_then(Value::as_str)
            .and_then(hex_decode)
            .ok_or_else(|| failed(format!("record_export.{k} is not lowercase hex")))
    };
    let entry = hex("entry")?;
    let cert = hex("seal_key_cert")?;
    let v = verify_record_entry_v7(pinned, &entry, &cert, now_secs).map_err(|e| match e {
        RecordEntryV7Refusal::PersonRoute(r) => failed(r.explain()),
        RecordEntryV7Refusal::PersonVoter(ref f) => {
            failed(format!("{}: voter verification: {f:?}: {f}", e.code()))
        }
        _ => failed(format!("{}: {e:?}", e.code())),
    })?;
    let decision_id = v.decision_id.to_string();
    if let Some(d) = decision {
        if d != decision_id {
            return Err(failed(format!(
                "record_v7_decision_binding: the export's header names decision {decision_id:?}, not \
                 --decision {d:?}"
            )));
        }
    }
    let rec = v.record;
    let version = verify_record_v7_tct(
        pinned,
        &rec,
        Some(v.decision_id.placement().env().as_str()),
        now_secs,
    )
    .map_err(|e| failed(format!("record_v7_signature: {e}")))?;
    let explanation = explanation_digest(&rec.commitment.explanation).map_err(failed)?;
    let gate = rec.gate_v2.as_ref().map(|(g, _)| g);
    let (route, voters_verified, selection) = check_record(
        &rec.commitment,
        gate,
        pinned,
        Some(&decision_id),
        namespace,
        rec.selection.as_ref(),
    )?;
    Ok(ProofReport {
        input: ProofInput::RecordExport,
        version,
        explanation_digest: explanation,
        env: Some(v.decision_id.placement().env().as_str().to_owned()),
        gate_v2: gate.cloned(),
        decision_id: Some(decision_id),
        sealed_at_ms: Some(v.sealed_at_ms),
        route,
        voters_verified,
        selection,
        commitment: rec.commitment,
    })
}

// ----- seamd's REST proof ----------------------------------------------------------------------------

/// A byte field: a JSON array of 0-255, or standard base64; absent / `null` is empty.
fn bytes_field(v: &Value, key: &str) -> Result<Vec<u8>, ProofError> {
    use base64::Engine;
    match v.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::String(s)) => base64::engine::general_purpose::STANDARD
            .decode(s)
            .map_err(|_| malformed(format!("`{key}` is not base64"))),
        Some(Value::Array(a)) => a
            .iter()
            .map(|b| {
                b.as_u64()
                    .and_then(|n| u8::try_from(n).ok())
                    .ok_or_else(|| malformed(format!("`{key}` is not a byte array")))
            })
            .collect(),
        Some(_) => Err(malformed(format!(
            "`{key}` is neither a byte array nor base64"
        ))),
    }
}

/// A string field; absent / `null` is `""`.
fn str_field(v: &Value, key: &str) -> Result<String, ProofError> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(s)) => Ok(s.clone()),
        Some(_) => Err(malformed(format!("`{key}` is not a string"))),
    }
}

/// A string field a commitment always has: absent / `null` is refused.
fn required_str(v: &Value, key: &str) -> Result<String, ProofError> {
    match v.get(key) {
        Some(Value::String(s)) => Ok(s.clone()),
        _ => Err(malformed(format!("`{key}` is not a string"))),
    }
}

/// A u64 field: a JSON number, or proto3 JSON's decimal string in its one spelling (no sign, no leading
/// zero); absent is 0.
fn u64_field(v: &Value, key: &str) -> Result<u64, ProofError> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(0),
        Some(Value::Number(n)) => n
            .as_u64()
            .ok_or_else(|| malformed(format!("`{key}` is not a u64"))),
        Some(Value::String(s)) => s
            .parse::<u64>()
            .ok()
            .filter(|n| n.to_string() == *s)
            .ok_or_else(|| malformed(format!("`{key}` is not a u64"))),
        Some(_) => Err(malformed(format!("`{key}` is not a u64"))),
    }
}

/// An enum word: the digest's lowercase spelling, or the proto name with its prefix.
fn word(s: &str, prefix: &str) -> String {
    s.strip_prefix(prefix)
        .map(str::to_ascii_lowercase)
        .unwrap_or_else(|| s.to_owned())
}

fn voter_verification_of(v: &Value) -> Result<VoterVerification, ProofError> {
    let method = v
        .get("method")
        .and_then(Value::as_str)
        .ok_or_else(|| malformed("voter_verification `method` is not a string"))?;
    Ok(VoterVerification {
        method: word(method, "VOTER_VERIFICATION_"),
        principal: str_field(v, "principal")?,
        content_digest: bytes_field(v, "content_digest")?,
        issued_at_ms: u64_field(v, "issued_at_ms")?,
        expires_at_ms: u64_field(v, "expires_at_ms")?,
        signature: bytes_field(v, "signature")?,
        signer_certificate: bytes_field(v, "signer_certificate")?,
        tenant: str_field(v, "tenant")?,
        namespace: str_field(v, "namespace")?,
        session_id: str_field(v, "session_id")?,
        opened_at_millis: u64_field(v, "opened_at_millis")?,
        issuer: str_field(v, "issuer")?,
        audience: str_field(v, "audience")?,
        accepted_at_ms: u64_field(v, "accepted_at_ms")?,
    })
}

fn entry_of(i: usize, v: &Value) -> Result<ExplanationEntry, ProofError> {
    let at = |e: ProofError| match e {
        ProofError::Usage(m) | ProofError::Failed(m) => failed(format!("{m} (explanation[{i}])")),
    };
    let kind = v
        .get("kind")
        .and_then(Value::as_str)
        .map(|k| word(k, "EXPLANATION_KIND_"))
        .ok_or_else(|| at(malformed("`kind` is not a string")))?;
    let confidence = match v.get("confidence") {
        None | Some(Value::Null) => None,
        Some(n) => Some(
            n.as_f64()
                .ok_or_else(|| at(malformed("`confidence` is not a number")))?,
        ),
    };
    let rationale_ref = match v.get("rationale_ref") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => return Err(at(malformed("`rationale_ref` is not a string"))),
    };
    Ok(ExplanationEntry {
        kind,
        participant: str_field(v, "participant").map_err(at)?,
        proposal_id: str_field(v, "proposal_id").map_err(at)?,
        value: str_field(v, "value").map_err(at)?,
        reason: str_field(v, "reason").map_err(at)?,
        confidence,
        rationale_ref,
        voter_verification: match v.get("voter_verification") {
            None | Some(Value::Null) => None,
            Some(vv) => Some(voter_verification_of(vv).map_err(at)?),
        },
    })
}

/// A Gate body in any of three spellings: a byte array, lowercase hex, or `{"body": …}`.
fn gate_bytes(c: &Value, key: &str) -> Result<Option<Vec<u8>>, ProofError> {
    match c.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(h)) => hex_decode(h)
            .map(Some)
            .ok_or_else(|| malformed(format!("`{key}` is not lowercase hex"))),
        Some(Value::Array(_)) => Ok(Some(bytes_field(c, key)?)),
        Some(g @ Value::Object(_)) => Ok(Some(bytes_field(g, "body")?)),
        Some(_) => Err(malformed(format!(
            "`{key}` is neither a byte array, a hex string nor a {{body}} object"
        ))),
    }
}

/// A u32 field, as [`u64_field`].
fn u32_field(v: &Value, key: &str) -> Result<u32, ProofError> {
    u32::try_from(u64_field(v, key)?).map_err(|_| malformed(format!("`{key}` is not a u32")))
}

/// An array field, each item read by `item`; absent / `null` is empty.
fn list_field<T>(
    v: &Value,
    key: &str,
    item: impl Fn(&Value) -> Result<T, ProofError>,
) -> Result<Vec<T>, ProofError> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(a)) => a.iter().map(item).collect(),
        Some(_) => Err(malformed(format!("`{key}` is not an array"))),
    }
}

/// The proof's option-selection block: the `SelectionRecord` object. (The canonical body as lowercase hex is
/// the evidence bundle's form, [`crate::bundle::parse_selection`], and is refused here.) Unknown members are
/// ignored, as the runtime's reader does.
fn selection_of(c: &Value) -> Result<Option<SelectionBlock>, ProofError> {
    let s = match c.get("selection") {
        None | Some(Value::Null) => return Ok(None),
        Some(s @ Value::Object(_)) => s,
        Some(_) => return Err(malformed("`selection` is not an object")),
    };
    let object = |v: &Value, what: &str| {
        if v.is_object() {
            Ok(())
        } else {
            Err(malformed(format!("a `{what}` item is not an object")))
        }
    };
    let string = |v: &Value| {
        v.as_str()
            .map(str::to_owned)
            .ok_or_else(|| malformed("a participant is not a string"))
    };
    Ok(Some(SelectionBlock {
        rule: str_field(s, "rule")?,
        rule_version: u32_field(s, "rule_version")?,
        default_weight: u32_field(s, "default_weight")?,
        weights: list_field(s, "weights", |w| {
            object(w, "weights")?;
            Ok((str_field(w, "participant")?, u32_field(w, "weight")?))
        })?,
        tie: str_field(s, "tie")?,
        abstention: str_field(s, "abstention")?,
        min_ballots: u32_field(s, "min_ballots")?,
        policy_version: str_field(s, "policy_version")?,
        rules_digest: bytes_field(s, "rules_digest")?
            .try_into()
            .map_err(|_| malformed("`rules_digest` is not 32 bytes"))?,
        participants: list_field(s, "participants", string)?,
        on_behalf_of: list_field(s, "on_behalf_of", string)?,
        context: list_field(s, "context", |x| {
            object(x, "context")?;
            Ok(ContentContext {
                ctx_ref: str_field(x, "ctx_ref")?,
                content_hash: str_field(x, "content_hash")?,
            })
        })?,
        winner_proposal_id: str_field(s, "winner_proposal_id")?,
    }))
}

/// The env is the chain's, never the proof's word for it: a v7 record's decision id is a v2 id, and its
/// placement names the env.
fn check_env_is_the_placements(env: Option<&str>, decision_id: &str) -> Result<(), ProofError> {
    match DecisionIdV2::parse(decision_id) {
        Ok(id) if env == Some(id.placement().env().as_str()) => Ok(()),
        _ => Err(failed(format!(
            "env_not_the_placements: env {env:?} is not the one decision id {decision_id:?} places it in"
        ))),
    }
}

fn verify_proof(
    root: &Value,
    pinned: &str,
    decision: Option<&str>,
    namespace: Option<&str>,
    now_secs: u64,
) -> Result<ProofReport, ProofError> {
    let c = match root.get("commitment") {
        Some(c) if c.is_object() => {
            match root.get("issuer_aid") {
                None | Some(Value::Null) => {}
                Some(named) if named.as_str() == Some(pinned) => {}
                Some(named) => {
                    return Err(failed(format!(
                        "issuer_mismatch: the proof names issuer {named}, but you pinned '{pinned}'"
                    )))
                }
            }
            c
        }
        _ => root,
    };
    let explanation = match c.get("explanation") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(a)) => a
            .iter()
            .enumerate()
            .map(|(i, e)| entry_of(i, e))
            .collect::<Result<_, _>>()?,
        Some(_) => return Err(malformed("`explanation` is not an array")),
    };
    let supersedes = match c.get("supersedes") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => return Err(malformed("`supersedes` is not a string")),
    };
    let governing_doc_sha256 = match c.get("governing_doc_sha256") {
        None | Some(Value::Null) => None,
        Some(_) => {
            let b = bytes_field(c, "governing_doc_sha256")?;
            if b.len() != 32 {
                return Err(failed(format!(
                    "slot_length_not_32: `governing_doc_sha256` is {} bytes; a governing document digest is exactly 32",
                    b.len()
                )));
            }
            Some(b)
        }
    };
    let selection = selection_of(c)?;
    let published = bytes_field(c, "explanation_digest")?;
    if published.is_empty() {
        return Err(failed(
            "explanation_digest_missing: a proof publishes the digest of its explanation entries",
        ));
    }
    let signed_artifact = String::from_utf8(bytes_field(c, "signed_artifact")?)
        .map_err(|_| failed("tct_not_compact_jws: `signed_artifact` is not UTF-8"))?;
    let env = match c.get("env") {
        None | Some(Value::Null) => None,
        Some(Value::String(e)) => Some(e.clone()),
        Some(_) => return Err(malformed("`env` is not a string")),
    };
    let gate_v1 = gate_bytes(c, "gate")?;
    let gate_v2 = gate_bytes(c, "gate_v2")?;
    if gate_v1.is_some() && gate_v2.is_some() {
        return Err(failed(
            "gate_v1_and_v2: a record carries one Gate body, never both",
        ));
    }
    let commitment = Commitment {
        id: required_str(c, "id")?,
        action: required_str(c, "action")?,
        authority: required_str(c, "authority")?,
        supersedes,
        auth_method: required_str(c, "auth_method")?,
        trust_basis: required_str(c, "trust_basis")?,
        committer: str_field(c, "committer")?,
        explanation,
        selection_digest: selection
            .as_ref()
            .map(|b| selection_digest(&encode_body(b)).to_vec()),
        certificate_digest: None,
        governing_doc_sha256,
        signed_artifact,
    };

    let recomputed = explanation_digest(&commitment.explanation)
        .map_err(|e| failed(format!("explanation_digest_mismatch: {e}")))?;
    if published[..] != recomputed[..] {
        return Err(failed(
            "explanation_digest_mismatch: the published explanation_digest is not the digest of the explanation entries beside it: \
             the entries were altered (or dropped) after sealing, or the digest was",
        ));
    }
    if commitment.signed_artifact.is_empty() {
        return Err(failed(
            "signed_artifact_missing: the commitment carries no signed_artifact (a local-sealed record is not verifiable by a \
             third party)",
        ));
    }
    // The statement selects the version, and with it where the Gate body and env come from.
    let (claims, _) =
        verify_tct_envelope(pinned, &commitment.signed_artifact, now_secs).map_err(|e| {
            failed(format!(
                "the TCT does not verify against the pinned issuer: {e}"
            ))
        })?;
    let version = select_from_ext(&claims["ext"])
        .map_err(|r| {
            failed(format!(
                "the TCT's statement selects no commitment digest version: {r}"
            ))
        })?
        .version;
    // Exhaustive over the versions: a new one does not compile until it says where its Gate body and env are.
    let (gate_v2, chain_env, gate_governing_run) = match version {
        CommitmentDigestVersion::V7 => {
            if gate_v1.is_some() {
                return Err(failed(
                    "v7_refuses_gate_body_v1: a v7 statement takes its Gate body from `gate_v2`, never `gate`",
                ));
            }
            let body = gate_v2.ok_or_else(|| {
                failed("v7_gate_v2_missing: a v7 statement without the Gate body it binds")
            })?;
            let gate = GateSealBody::decode(&body)
                .map_err(|e| failed(format!("{}: the Gate body does not decode", e.rule())))?;
            match env.as_deref() {
                None => {
                    return Err(failed(
                        "v7_env_missing: a v7 statement without the chain's env",
                    ))
                }
                Some("sandbox" | "live") => {}
                Some(e) => {
                    return Err(failed(format!(
                        "env_not_sandbox_or_live: env {e:?} is not exactly sandbox or live"
                    )))
                }
            }
            (Some((gate, body)), env.as_deref(), Vec::new())
        }
        CommitmentDigestVersion::V5 | CommitmentDigestVersion::V6 => {
            if gate_v2.is_some() {
                return Err(failed(
                    "gate_body_v2_outside_v7: a Gate body v2/v3 (`gate_v2`) under a v5/v6 statement",
                ));
            }
            let doc: Option<[u8; 32]> = commitment
                .governing_doc_sha256
                .as_deref()
                .map(|d| d.try_into().expect("checked to be 32 bytes"));
            // v5 frames neither a Gate body nor an env. When one is there the run carries it, and the v5
            // trailer rules refuse it.
            let run =
                if version == CommitmentDigestVersion::V5 && gate_v1.is_none() && env.is_none() {
                    Vec::new()
                } else {
                    served_commitment_trailers(gate_v1.as_deref(), doc.as_ref(), env.as_deref())
                        .map_err(|r| {
                            failed(format!(
                                "the Gate block / env cannot be a sealed record's: {r}"
                            ))
                        })?
                };
            (None, None, run)
        }
    };
    let rec = RecordV7::of_projection(commitment, gate_v2, gate_governing_run);
    verify_record_v7_tct(pinned, &rec, chain_env, now_secs).map_err(|e| {
        failed(format!(
            "the TCT does not verify against the pinned issuer, or it binds a different commitment: {e}"
        ))
    })?;
    // The decision the record is bound to: `--decision`, once the verified TCT's `jti` names it.
    let (bound, sealed_at_ms) = match decision {
        None => (None, None),
        Some(d) => match bound_seal_ms_tct(pinned, &rec, chain_env, now_secs, d).map_err(failed)? {
            Some(ms) => {
                match version {
                    CommitmentDigestVersion::V5 | CommitmentDigestVersion::V6 => {}
                    CommitmentDigestVersion::V7 => check_env_is_the_placements(chain_env, d)?,
                }
                (Some(d), Some(ms))
            }
            None => {
                return Err(failed(format!(
                    "record_v7_decision_binding: --decision: the record's signed token does not name decision {d:?}"
                )))
            }
        },
    };
    let gate = rec.gate_v2.as_ref().map(|(g, _)| g);
    let (route, voters_verified, selection) = check_record(
        &rec.commitment,
        gate,
        pinned,
        bound,
        namespace,
        selection.as_ref(),
    )?;
    Ok(ProofReport {
        input: ProofInput::Proof,
        version,
        explanation_digest: recomputed,
        env,
        gate_v2: gate.cloned(),
        decision_id: bound.map(str::to_owned),
        sealed_at_ms,
        route,
        voters_verified,
        selection,
        commitment: rec.commitment,
    })
}
