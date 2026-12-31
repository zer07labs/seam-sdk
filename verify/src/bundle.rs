//! `seam-evidence-bundle.v3` — verify a self-contained evidence bundle directory from its files and a
//! **pinned** issuer AID alone (`docs/evidence-bundle.v1.md` § Verifying).
//!
//! The six steps run in the spec's order and the first failure refuses:
//!
//! 1. **Manifest** — `format`, the pinned issuer, every listed file's SHA-256 and size, the required
//!    and paired members, and `disclosed` agreeing with `files`.
//! 2. **Chain** — the window is walked exactly as `chain events.jsonl --issuer AID --from-anchor
//!    anchor.json` walks it, through the same library functions.
//! 3. **Inclusion** — exactly one chained `DECISION_SEALED` for the manifest's decision, in its tenant,
//!    whose `checksum` is `inclusion.record_checksum`; S-3 (seam-runtime#2039): the manifest's batch proof
//!    (`leaf_index`, `leaf_count`, `inclusion_path`) is the link's own and folds `record_digest` to the entry
//!    the checksum names, and `chain_index` / `batch_boundary` put every window link of that chain on its
//!    side of the S-3 history boundary.
//! 4. **Commitment** — the TCT (when present) verifies against the pinned AID and binds this
//!    Commitment's `seam-commitment-digest` under the one version its signed statement selects (v5 to v8;
//!    v7 and v8 with `gate_v2` and the chain's own env, v8 also with the disclosed `items` and `requester`), after the person-decision reader rule and every voter
//!    record re-verifies (`src/voter.rs`); `supersedes` matches the chained payload's. Without a TCT the
//!    version is v5, and a Gate body or an env is refused: nothing signed selects the version that frames it.
//!    A `selection` block (option selection) is strictly decoded, frames field 9, and its winner, action,
//!    vote content links and participant ↔ principal pairing re-verify (`src/selection.rs`); without one,
//!    the decision is reported as "not a selection decision", never as passed.
//! 5. **Binding** — the `seam.evidence-binding.v1` signature verifies against the pinned AID and names
//!    this decision, tenant, link checksum and recomputed Commitment digest.
//! 6. **Disclosures** — `context.json` recomputes the chained `context_digest`;
//!    `SHA-256(policy.json)` is the chained `policy_rules_digest`.
//!
//! The manifest is unsigned: it is an index, never a reason to trust anything. Trust enters through
//! the pin, and every manifest claim this verifier reads is checked against the other files.

use std::path::Path;

use sha2::{Digest, Sha256};

use crate::commitment::{
    self, Commitment, CommitmentDigestVersion, CommitmentRefusal, ExplanationEntry,
    VoterVerification,
};
use crate::gate_v3::GateSealBody;
use crate::record_v7::{refused_for_unknown_item, verify_record_v7_sealed_for, RecordV7};
use crate::record_v8::{
    json_items_and_requester, public_field_needs_v8, ContentState, DecidedAmount, JsonBytes, Shown,
};
use crate::selection;
use crate::stage_b::DecisionIdV2;
use crate::verify;
use crate::wire::{Attestation, Event};

/// The only format tag this build knows. Any other is refused (spec § Versioning).
/// `v2` since S-3 (seam-runtime#2039): the `inclusion` block carries the batch proof and the S-3 history
/// boundary; `v3` with digest v8: `commitment.json` may carry `items` and `requester`, and `withheld` is
/// checked against them. The spec file keeps its `evidence-bundle.v1.md` name.
pub const FORMAT: &str = "seam-evidence-bundle.v3";

/// The binding's signing domain.
pub const BINDING_DOMAIN: &str = "seam.evidence-binding.v1";

/// Why a bundle did not verify. The split is the CLI's exit code: `Usage` is 1, `Failed` is 2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BundleError {
    /// Not a bundle this tool can read at all: the directory or its `manifest.json` cannot be read,
    /// or the pinned AID is not an AID. Nothing was verified, and nothing was refused.
    Usage(String),
    /// The bundle was read and **refused**. `step` is the spec's step number (1–6).
    Failed { step: u8, message: String },
    /// The record is authentic and marks an item critical whose type this reader does not know. It is
    /// refused, but it is not false: a newer reader may take it.
    UnknownItem(String),
    /// The amount is in a currency this reader does not know (`amount_currency_unknown`). Likewise not
    /// verified, and not shown to be false.
    UnknownCurrency(String),
}

impl std::fmt::Display for BundleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BundleError::Usage(m) => write!(f, "{m}"),
            BundleError::Failed { step, message } => write!(f, "step {step}: {message}"),
            BundleError::UnknownItem(m) | BundleError::UnknownCurrency(m) => {
                write!(f, "step 4: {m}")
            }
        }
    }
}

fn failed(step: u8, message: impl Into<String>) -> BundleError {
    BundleError::Failed {
        step,
        message: message.into(),
    }
}

/// What a verified bundle established, and what it was told was left out.
#[derive(Debug, Clone)]
pub struct BundleReport {
    pub decision_id: String,
    pub tenant: String,
    /// The window's chain report numbers (step 2).
    pub window_events: usize,
    pub window_links: usize,
    pub attestations: usize,
    pub covering: usize,
    pub anchor_len: u64,
    pub head: Vec<u8>,
    /// `Some(true)` when a TCT verified, `Some(false)` when the Commitment carries none (a record
    /// sealed under `identity: local-sealed`, bound by the binding alone), `None` when no Commitment
    /// was disclosed.
    pub tct_verified: Option<bool>,
    /// How many voter verification records re-verified offline (#1687), `None` when no Commitment was
    /// disclosed.
    pub voters_verified: Option<usize>,
    /// The explanation entries, in order, each with who stated it
    /// ([`crate::commitment::ExplanationEntry::stated_by`]); `None` when no Commitment was disclosed.
    pub explanation: Option<Vec<ExplanationEntry>>,
    /// The option-selection outcome (seam-runtime 0.90.0). `None` means "not a selection decision" (no
    /// Commitment disclosed, or one with no `selection` block) and never "passed".
    pub selection: Option<selection::SelectionVerified>,
    /// The state of the Commitment's content. A bundle holds no parts, so a record that needs them is
    /// `not_shown`. With no Commitment it is `erased` when the manifest withholds it as erased, else `None`;
    /// either way [`Self::answer`] is `false`.
    pub content_state: Option<ContentState>,
    /// The record seals a requester this bundle does not show.
    pub requester_not_shown: bool,
    /// The action that was decided and its amount, as the caller stated them; `None` when there is none, or
    /// this bundle does not show it.
    pub decided_amount: Option<DecidedAmount>,
    /// The names of the contexts, in the order of the selection that seals them; `None` when the decision has
    /// no selection: then only the seal event covers them ([`crate::stamp`]).
    pub contexts: Option<Vec<String>>,
    /// What the server states of an outage in which a person decided without the model (seal kind 7).
    pub outage: Option<crate::gate_v4::GateBodyV4>,
    /// The Commitment verified and its content is complete: the one value to act on.
    pub answer: bool,
    /// The checks that passed, in order, as one human-readable line each.
    pub checks: Vec<String>,
    /// The manifest's `withheld` list, `(item, reason)`, verbatim. Part of what the reader is told.
    pub withheld: Vec<(String, String)>,
}

// ── small helpers ─────────────────────────────────────────────────────────────────────────────

fn read_member(dir: &Path, name: &str, step: u8) -> Result<Vec<u8>, BundleError> {
    std::fs::read(dir.join(name)).map_err(|e| {
        failed(
            step,
            format!("{name}: the manifest lists it, but it cannot be read: {e}"),
        )
    })
}

fn parse_json(bytes: &[u8], name: &str, step: u8) -> Result<serde_json::Value, BundleError> {
    // No member twice, at any depth: two readers of such a document may see two documents.
    crate::commitment::parse_no_duplicate_keys(bytes)
        .map_err(|e| failed(step, format!("{name} is not valid JSON: {e}")))
}

fn str_field<'a>(
    v: &'a serde_json::Value,
    key: &str,
    file: &str,
    step: u8,
) -> Result<&'a str, BundleError> {
    v.get(key)
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| failed(step, format!("{file}: missing string field '{key}'")))
}

fn b64_std(s: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.decode(s).ok()
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    // Lowercase digits only, as the bundle's writer emits and the runtime's reader takes.
    if !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) || s.len() % 2 != 0 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// `frame(x) = le32(len(x)) ‖ x` — the chain-head attestation's framing, which the binding and the
/// v4 context digest reuse.
fn frame(h: &mut Sha256, x: &[u8]) {
    h.update((x.len() as u32).to_le_bytes());
    h.update(x);
}

/// `opt(x) = 0x00` absent, `0x01 ‖ frame(x)` present.
fn opt(h: &mut Sha256, x: Option<&[u8]>) {
    match x {
        None => h.update([0u8]),
        Some(x) => {
            h.update([1u8]);
            frame(h, x);
        }
    }
}

// ── the two framings this module owns ─────────────────────────────────────────────────────────

/// Is `sig` the pinned issuer's strict signature over a binding digest?
fn binding_signature_verifies(
    key: &[u8; 32],
    digest: &[u8; 32],
    sig: &[u8; 64],
) -> Result<bool, BundleError> {
    let vk = ed25519_dalek::VerifyingKey::from_bytes(key)
        .map_err(|e| BundleError::Usage(format!("bad issuer key: {e}")))?;
    Ok(crate::verify::ed25519_verify_strict(&vk, digest, sig))
}

/// The digest an evidence binding's Ed25519 signature is over (spec § `binding.json`).
pub fn evidence_binding_digest(
    decision_id: &str,
    tenant: &str,
    record_checksum: &[u8],
    commitment_digest: &[u8],
    bound_at: u64,
    issuer_aid: &str,
) -> [u8; 32] {
    let mut h = Sha256::new();
    frame(&mut h, BINDING_DOMAIN.as_bytes());
    frame(&mut h, decision_id.as_bytes());
    frame(&mut h, tenant.as_bytes());
    frame(&mut h, record_checksum);
    frame(&mut h, commitment_digest);
    frame(&mut h, &bound_at.to_le_bytes());
    frame(&mut h, issuer_aid.as_bytes());
    h.finalize().into()
}

/// The closed `receipt_key_status` vocabulary (`docs/seam-event.v1.md` § `context_digest`): ACDP's
/// `VerifiedContext::receipt_key_status()` in PascalCase — NOT ACDP's lowercase JSON form.
pub const RECEIPT_KEY_STATUSES: [&str; 2] = ["Current", "Historical"];

/// The v4 `context_digest` (`seam.audit.context-provenance.v4`, `docs/seam-event.v1.md`
/// § `context_digest`) over `context.json`'s `bindings`, in the order given. v1-v3 are not
/// dispatched: a record digest v4 seals only `.v4`.
///
/// `receipt_key_status` is paired with `receipt_hash` — present exactly when it is — and closed over
/// [`RECEIPT_KEY_STATUSES`]. A binding that breaks either rule is refused before anything is hashed
/// (`docs/evidence-bundle.v1.md` § `context.json`), never hashed as given.
pub fn context_digest(ctx: &serde_json::Value) -> Result<[u8; 32], String> {
    let bindings = ctx
        .get("bindings")
        .and_then(serde_json::Value::as_array)
        .ok_or("context.json: missing array 'bindings'")?;
    let s = |b: &serde_json::Value, k: &str| -> Result<String, String> {
        b.get(k)
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| format!("context.json: missing string field '{k}'"))
    };
    let o = |b: &serde_json::Value, k: &str| -> Result<Option<String>, String> {
        match b.get(k) {
            None | Some(serde_json::Value::Null) => Ok(None),
            Some(serde_json::Value::String(v)) => Ok(Some(v.clone())),
            Some(_) => Err(format!("context.json: '{k}' is not a string or null")),
        }
    };
    for (i, b) in bindings.iter().enumerate() {
        let receipt = o(b, "receipt_hash")?;
        let rks = o(b, "receipt_key_status")?;
        if receipt.is_some() != rks.is_some() {
            return Err(format!(
                "context.json: binding {i}: receipt_key_status must be present exactly when \
                 receipt_hash is (unpaired receipt slots)"
            ));
        }
        if let Some(v) = rks.as_deref() {
            if !RECEIPT_KEY_STATUSES.contains(&v) {
                return Err(format!(
                    "context.json: binding {i}: receipt_key_status {v:?} is not one of \
                     Current | Historical"
                ));
            }
        }
    }
    let mut h = Sha256::new();
    frame(&mut h, b"seam.audit.context-provenance.v4");
    h.update((bindings.len() as u32).to_le_bytes());
    for b in bindings {
        frame(&mut h, s(b, "ctx_ref")?.as_bytes());
        frame(&mut h, s(b, "fidelity")?.as_bytes());
        frame(&mut h, s(b, "classification")?.as_bytes());
        opt(&mut h, o(b, "lineage_id")?.as_deref().map(str::as_bytes));
        let version = b
            .get("version")
            .and_then(serde_json::Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .ok_or("context.json: 'version' must be a u32")?;
        frame(&mut h, &version.to_le_bytes());
        let derived = b
            .get("derived_from")
            .and_then(serde_json::Value::as_array)
            .ok_or("context.json: missing array 'derived_from'")?;
        h.update((derived.len() as u32).to_le_bytes());
        for d in derived {
            let d = d
                .as_str()
                .ok_or("context.json: 'derived_from' entries must be strings")?;
            frame(&mut h, d.as_bytes());
        }
        for k in [
            "content_hash",
            "receipt_hash",
            "key_status",
            "resolved_status",
            "receipt_key_status",
        ] {
            opt(&mut h, o(b, k)?.as_deref().map(str::as_bytes));
        }
    }
    Ok(h.finalize().into())
}

// ── commitment.json ───────────────────────────────────────────────────────────────────────────

/// Parse `commitment.json` (spec § `commitment.json`). Top-level fields are required strings
/// (`supersedes` may be `null`); within an entry, a missing or `null` string field is the empty
/// string, and `confidence`/`rationale_ref` are `null` when absent.
pub fn parse_commitment(c: &serde_json::Value) -> Result<Commitment, String> {
    let req = |k: &str| -> Result<String, String> {
        c.get(k)
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| format!("commitment.json: missing string field '{k}'"))
    };
    let supersedes = match c.get("supersedes") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(s)) => Some(s.clone()),
        Some(_) => return Err("commitment.json: 'supersedes' is not a string or null".into()),
    };
    let entries = c
        .get("explanation")
        .and_then(serde_json::Value::as_array)
        .ok_or("commitment.json: missing array field 'explanation'")?;
    let mut explanation = Vec::with_capacity(entries.len());
    for (i, e) in entries.iter().enumerate() {
        let at = |m: &str| format!("commitment.json: explanation[{i}]: {m}");
        let text = |k: &str| -> Result<String, String> {
            match e.get(k) {
                None | Some(serde_json::Value::Null) => Ok(String::new()),
                Some(serde_json::Value::String(s)) => Ok(s.clone()),
                Some(_) => Err(at(&format!("'{k}' is not a string"))),
            }
        };
        let kind = e
            .get("kind")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| at("'kind' is not a string"))?
            .to_owned();
        let confidence = match e.get("confidence") {
            None | Some(serde_json::Value::Null) => None,
            Some(n) => Some(
                n.as_f64()
                    .ok_or_else(|| at("'confidence' is not a number"))?,
            ),
        };
        let rationale_ref = match e.get("rationale_ref") {
            None | Some(serde_json::Value::Null) => None,
            Some(serde_json::Value::String(s)) => Some(s.clone()),
            Some(_) => return Err(at("'rationale_ref' is not a string")),
        };
        let voter_verification = match e.get("voter_verification") {
            None | Some(serde_json::Value::Null) => None,
            Some(v) => Some(parse_voter_verification(v).map_err(|m| at(&m))?),
        };
        explanation.push(ExplanationEntry {
            kind,
            participant: text("participant")?,
            proposal_id: text("proposal_id")?,
            value: text("value")?,
            reason: text("reason")?,
            confidence,
            rationale_ref,
            voter_verification,
        });
    }
    Ok(Commitment {
        id: req("id")?,
        action: req("action")?,
        authority: req("authority")?,
        supersedes,
        auth_method: req("auth_method")?,
        trust_basis: req("trust_basis")?,
        committer: req("committer")?,
        explanation,
        // Field 9 is framed only from this verifier's own recomputation over the disclosed `selection`
        // body (spec: "a verifier never takes field 9 from anywhere but the recomputation"), so a
        // `selection_digest` key is refused. Field 10: the bundle spec does not project it.
        selection_digest: {
            refuse_slot(c, "selection_digest")?;
            parse_selection(c)?.map(|(_, d)| d.to_vec())
        },
        certificate_digest: refuse_slot(c, "certificate_digest")?,
        governing_doc_sha256: governing_doc(c)?,
        signed_artifact: req("signed_artifact")?,
    })
}

/// v5 field 11 (seam-runtime#1711): `null`/absent on an ungoverned decision, else exactly 64 LOWERCASE
/// hex characters (32 bytes). Any other spelling — uppercase, a wrong length, a non-string — is refused,
/// never hashed and never read as "ungoverned": absent and malformed are different records.
fn governing_doc(c: &serde_json::Value) -> Result<Option<Vec<u8>>, String> {
    match c.get("governing_doc_sha256") {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(h))
            if h.len() == 64 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) =>
        {
            Ok(hex_decode(h))
        }
        Some(serde_json::Value::String(_)) => Err(
            "commitment.json: 'governing_doc_sha256' is not 64 lowercase hex characters (32 bytes)"
                .into(),
        ),
        Some(_) => Err("commitment.json: 'governing_doc_sha256' is not a string or null".into()),
    }
}

/// `commitment.json`'s `selection` (option selection, seam-runtime 0.90.0): the sealed block's canonical
/// `body` as lowercase hex, or `null`/absent when the decision did not run under selection. A block of layout
/// 2 has `F(statement_digest)` after its `body`, as in the sealed bytes; the body says where it ends itself. Returns
/// the strictly decoded block and the `selection_digest` v5 field 9 frames. Absent is "not a selection
/// decision" and nothing else; a present value that is not a non-empty lowercase-hex string, or whose bytes
/// do not strictly decode, is refused, never downgraded to absent.
pub fn parse_selection(
    c: &serde_json::Value,
) -> Result<Option<(selection::SelectionBlock, [u8; 32])>, String> {
    let h = match c.get("selection") {
        None | Some(serde_json::Value::Null) => return Ok(None),
        Some(serde_json::Value::String(h)) => h,
        Some(_) => return Err("commitment.json: 'selection' is not a string or null".into()),
    };
    if h.is_empty()
        || h.len() % 2 != 0
        || !h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(
            "commitment.json: 'selection' is not a non-empty, even-length lowercase hex string"
                .into(),
        );
    }
    let body = hex_decode(h).ok_or("commitment.json: 'selection' is not hex")?;
    let block = match selection::decode_body(&body) {
        Err(trailing @ selection::DecodeRefusal::TrailingBytes) => {
            match selection::decode_body_v2(&body) {
                Err(selection::DecodeRefusal::Truncated) => Err(trailing),
                layout_2 => layout_2,
            }
        }
        layout_1 => layout_1,
    }
    .map_err(|r| {
        format!("commitment.json: 'selection' does not decode as a selection block: {r}")
    })?;
    let digest = selection::block_digest(&block);
    Ok(Some((block, digest)))
}

/// One Gate body of `commitment.json` (`gate`, `gate_v2`): the exact body as a hex string, or `null`/absent.
fn gate_bytes(c: &serde_json::Value, k: &str) -> Result<Option<Vec<u8>>, String> {
    match c.get(k) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(h)) => hex_decode(h)
            .map(Some)
            .ok_or_else(|| format!("commitment.json: {k} is not lowercase hex")),
        Some(_) => Err(format!("commitment.json: {k} is not a hex string")),
    }
}

/// `commitment.json` under the digest version its TCT's signed statement selects.
struct Projected {
    rec: RecordV7,
    /// The version and digest the statement names; `None` without a TCT (v5, `identity: local-sealed`).
    statement: Option<commitment::SelectedStatement>,
    /// The env a v7 or v8 digest frames: checked to be the chain's.
    chain_env: Option<String>,
}

/// Select the version from the signed statement, then take the Gate body and env where that version, and
/// only that version, has them. `decision_id` is the chained record's.
fn project(
    raw: &serde_json::Value,
    c: Commitment,
    pinned: &str,
    now_secs: u64,
    decision_id: &str,
) -> Result<Projected, String> {
    let rule = |r: &str, why: &str| format!("commitment.json: {r}: {why}");
    let (items, requester) = json_items_and_requester(raw, JsonBytes::Bundle)
        .map_err(|e| format!("commitment.json: {e}"))?;
    let needs_v8 = || {
        public_field_needs_v8(items.as_ref(), requester.as_ref())
            .map_err(|e| format!("commitment.json: {e}"))
    };
    let gate_v1 = gate_bytes(raw, "gate")?;
    let gate_v2 = gate_bytes(raw, "gate_v2")?;
    let env = match raw.get("env") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(e)) => Some(e.as_str()),
        Some(_) => return Err("commitment.json: env is not a string".into()),
    };
    if gate_v1.is_some() && gate_v2.is_some() {
        return Err(rule(
            "gate_v1_and_v2",
            "a record carries one Gate body, never both",
        ));
    }
    if c.signed_artifact.is_empty() {
        if gate_v1.is_some() || gate_v2.is_some() || env.is_some() {
            return Err(
                "commitment.json: no commitment digest version applies: a record carrying a Gate body \
                 or an env needs its TCT"
                    .into(),
            );
        }
        needs_v8()?;
        return Ok(Projected {
            rec: RecordV7::of_projection(c, None, Vec::new()),
            statement: None,
            chain_env: None,
        });
    }
    let (claims, _) = commitment::verify_tct_envelope(pinned, &c.signed_artifact, now_secs)
        .map_err(tct_failed)?;
    let statement = commitment::select_from_ext(&claims["ext"]).map_err(|e| {
        format!("commitment.json: the TCT's statement selects no digest version ({e})")
    })?;
    // Every version is named, so a new one does not compile until it is read here on purpose.
    let v8 = match statement.version {
        CommitmentDigestVersion::V5 | CommitmentDigestVersion::V6 => None,
        CommitmentDigestVersion::V7 => Some(false),
        CommitmentDigestVersion::V8 => Some(true),
    };
    let shown = if v8 == Some(true) {
        Shown::check(items.as_ref(), requester.as_ref())
            .map_err(|e| format!("commitment.json: {e}"))?
    } else {
        needs_v8()?;
        Shown::none()
    };
    let Some(v8) = v8 else {
        if gate_v2.is_some() {
            return Err(rule(
                "gate_body_v2_outside_v7",
                "a Gate body v2/v3 (gate_v2) under a v5/v6 statement",
            ));
        }
        // v5 frames neither a Gate body nor an env. When one is there the run carries it, and the v5
        // trailer rules refuse it.
        let run = if statement.version == CommitmentDigestVersion::V5
            && gate_v1.is_none()
            && env.is_none()
        {
            Vec::new()
        } else {
            let doc = c
                .governing_doc_sha256
                .as_deref()
                .map(<[u8; 32]>::try_from)
                .transpose()
                .map_err(|_| "commitment.json: 'governing_doc_sha256' is not 32 bytes")?;
            commitment::served_commitment_trailers(gate_v1.as_deref(), doc.as_ref(), env)
                .map_err(|e| format!("commitment.json: malformed Gate block / env ({e})"))?
        };
        return Ok(Projected {
            rec: RecordV7::of_projection(c, None, run),
            statement: Some(statement),
            chain_env: None,
        });
    };
    if gate_v1.is_some() {
        return Err(rule(
            if v8 {
                "public_gate_v1"
            } else {
                "v7_refuses_gate_body_v1"
            },
            "a v7 or v8 statement takes its Gate body from gate_v2, never gate",
        ));
    }
    if gate_v2.is_none() && !v8 {
        return Err(rule(
            "v7_gate_v2_missing",
            "a v7 statement without the Gate body it binds",
        ));
    }
    let gate = gate_v2
        .map(|body| match GateSealBody::decode(&body) {
            Ok(gate) => Ok((gate, body)),
            Err(e) => Err(rule(e.rule(), "the Gate body (gate_v2) does not decode")),
        })
        .transpose()?;
    let env = env.ok_or_else(|| {
        rule(
            if v8 {
                "public_env_missing"
            } else {
                "v7_env_missing"
            },
            "a v7 or v8 statement without the chain's env",
        )
    })?;
    if env != "sandbox" && env != "live" {
        return Err(rule(
            "env_not_sandbox_or_live",
            &format!("env {env:?} is not exactly sandbox or live"),
        ));
    }
    // The env is the chain's, never the projection's word for it: the decision id names the placement.
    let id = DecisionIdV2::parse(decision_id).map_err(|_| {
        format!(
            "commitment.json: env_not_the_placements: env '{env}' cannot be checked: decision id '{decision_id}' names no \
             placement (a v7 or v8 record's id is a v2 id)"
        )
    })?;
    let placed = id.placement().env().as_str();
    if env != placed {
        return Err(format!(
            "commitment.json: env_not_the_placements: env '{env}' is not the chain's ('{placed}', from the decision id's \
             placement)"
        ));
    }
    Ok(Projected {
        rec: RecordV7::of_projection(c, gate, Vec::new()).with_shown(shown),
        statement: Some(statement),
        chain_env: Some(env.to_owned()),
    })
}

/// The one refusal of a TCT that is not this Commitment's seal.
fn tct_failed(e: impl std::fmt::Display) -> String {
    format!(
        "commitment.json: the TCT does not verify against the pinned issuer for this Commitment as the \
         chained record's seal: {e}"
    )
}

/// Fail closed on a field 9/10 block: absent (or `null`) is the only shape the bundle spec defines.
fn refuse_slot(c: &serde_json::Value, k: &str) -> Result<Option<Vec<u8>>, String> {
    match c.get(k) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(_) => Err(format!(
            "commitment.json: '{k}' is present, and this verifier cannot digest a block the bundle \
             spec does not define (fails closed)"
        )),
    }
}

/// Parse one entry's `voter_verification` (spec § `commitment.json`): strings and u64s, with the byte
/// fields (`content_digest`, `signature`, `signer_certificate`) as JSON arrays of numbers 0-255.
pub fn parse_voter_verification(v: &serde_json::Value) -> Result<VoterVerification, String> {
    let s = |k: &str| -> Result<String, String> {
        v.get(k)
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| format!("voter_verification: missing string field '{k}'"))
    };
    let n = |k: &str| -> Result<u64, String> {
        v.get(k)
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| format!("voter_verification: missing u64 field '{k}'"))
    };
    let b = |k: &str| -> Result<Vec<u8>, String> {
        v.get(k)
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| format!("voter_verification: '{k}' is not an array of bytes"))?
            .iter()
            .map(|x| {
                x.as_u64()
                    .and_then(|x| u8::try_from(x).ok())
                    .ok_or_else(|| format!("voter_verification: '{k}' holds a non-byte"))
            })
            .collect()
    };
    if !v.is_object() {
        return Err("voter_verification is not an object or null".into());
    }
    Ok(VoterVerification {
        method: s("method")?,
        principal: s("principal")?,
        content_digest: b("content_digest")?,
        issued_at_ms: n("issued_at_ms")?,
        expires_at_ms: n("expires_at_ms")?,
        signature: b("signature")?,
        signer_certificate: b("signer_certificate")?,
        tenant: s("tenant")?,
        namespace: s("namespace")?,
        session_id: s("session_id")?,
        opened_at_millis: n("opened_at_millis")?,
        issuer: s("issuer")?,
        audience: s("audience")?,
        accepted_at_ms: n("accepted_at_ms")?,
    })
}

// ── step 1 ────────────────────────────────────────────────────────────────────────────────────

/// The members whose presence `disclosed` must agree with, `(item, file)`.
const DISCLOSABLE: &[(&str, &str)] = &[
    ("commitment", "commitment.json"),
    ("binding", "binding.json"),
    ("context", "context.json"),
    ("policy", "policy.json"),
];

/// What `v3` adds to the manifest's rules: a bundle carries no part of a held item, and `withheld` lists
/// `items` or `requester` exactly once when `commitment` (`commitment.json`, when there is one) shows only
/// its hash. `reason` is text for people and is not checked.
pub fn check_part_names_and_withheld<'a>(
    mut files: impl Iterator<Item = &'a str>,
    withheld: Option<&serde_json::Value>,
    commitment: Option<&serde_json::Value>,
) -> Result<(), CommitmentRefusal> {
    let shown = commitment
        .map(|c| json_items_and_requester(c, JsonBytes::Bundle))
        .transpose()?;
    if let Some(name) = files.find(|f| f.starts_with("part-")) {
        return Err(CommitmentRefusal::new(
            "bundle_part_file",
            format!("'{name}' is a name kept for parts, and a bundle carries none"),
        ));
    }
    let Some((items, requester)) = shown else {
        return Ok(());
    };
    let bad = |why: &str| CommitmentRefusal::new("bundle_withheld", why);
    let listed: Vec<&str> = withheld
        .and_then(serde_json::Value::as_array)
        .and_then(|a| {
            a.iter()
                .map(|w| w.get("item").and_then(serde_json::Value::as_str))
                .collect()
        })
        .ok_or_else(|| bad("'withheld' is not a list of objects that each name an 'item'"))?;
    for (name, hash_only) in [
        ("items", items.is_some_and(|i| i.raw.is_none())),
        ("requester", requester.is_some_and(|r| r.raw.is_none())),
    ] {
        if listed.iter().filter(|w| **w == name).count() != usize::from(hash_only) {
            return Err(bad(&format!(
                "'withheld' and commitment.json disagree about '{name}'"
            )));
        }
    }
    Ok(())
}

fn check_manifest(dir: &Path, pinned: &str) -> Result<serde_json::Value, BundleError> {
    // A directory with no readable manifest is not a bundle this tool can read: exit 1, as for any
    // other unreadable input. Everything the manifest then LISTS is evidence, and a listed member
    // that is missing is a refusal (exit 2), never an IO error.
    let raw = std::fs::read(dir.join("manifest.json")).map_err(|e| {
        BundleError::Usage(format!(
            "{}: cannot read manifest.json ({e}) — is this a seam-evidence-bundle.v3 directory?",
            dir.display()
        ))
    })?;
    let m = parse_json(&raw, "manifest.json", 1)?;
    let format = str_field(&m, "format", "manifest.json", 1)?;
    if format != FORMAT {
        return Err(failed(
            1,
            format!("manifest.json: format '{format}' is not '{FORMAT}' — a verifier refuses a format it does not know"),
        ));
    }
    let named = m
        .pointer("/issuer/aid")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    if named != pinned {
        return Err(failed(
            1,
            format!(
                "the bundle names issuer '{named}', but you pinned '{pinned}' — trust comes from the \
                 pin, never from the bundle, so a bundle naming another issuer is refused"
            ),
        ));
    }
    // `ed25519_public_key` is a convenience copy of the AID's key. Optional, but when present it is a
    // manifest claim, and the spec says a manifest that disagrees with the files is refused.
    if let Some(k) = m.pointer("/issuer/ed25519_public_key") {
        let key = verify::aid_to_key(pinned).map_err(BundleError::Usage)?;
        if k.as_str() != Some(verify::hex(&key).as_str()) {
            return Err(failed(
                1,
                "manifest.json: issuer.ed25519_public_key is not the pinned AID's key",
            ));
        }
    }
    let files = m
        .get("files")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| failed(1, "manifest.json: missing object 'files'"))?;
    for required in ["events.jsonl", "anchor.json"] {
        if !files.contains_key(required) {
            return Err(failed(
                1,
                format!("manifest.json: required file '{required}' is not listed"),
            ));
        }
    }
    if files.contains_key("commitment.json") != files.contains_key("binding.json") {
        return Err(failed(
            1,
            "commitment.json and binding.json must come as a pair: a Commitment without its binding \
             is unlinked from the chain, and a binding without its Commitment proves nothing",
        ));
    }
    check_part_names_and_withheld(files.keys().map(String::as_str), None, None)
        .map_err(|e| failed(1, format!("manifest.json: {e}")))?;
    for (name, meta) in files {
        // Flat directory: a listed name that could reach outside it is refused before it is opened.
        if name.is_empty()
            || name.contains('/')
            || name.contains('\\')
            || name.starts_with('.')
            || name == "manifest.json"
        {
            return Err(failed(
                1,
                format!("manifest.json: file name '{name}' is not a plain member name"),
            ));
        }
        let bytes = read_member(dir, name, 1)?;
        let want = meta
            .get("sha256")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let got = verify::hex(&Sha256::digest(&bytes));
        if got != want {
            return Err(failed(
                1,
                format!("{name}: sha256 {got} does not match the manifest's {want}"),
            ));
        }
        if meta.get("bytes").and_then(serde_json::Value::as_u64) != Some(bytes.len() as u64) {
            return Err(failed(
                1,
                format!("{name}: size {} does not match the manifest", bytes.len()),
            ));
        }
    }
    let disclosed: Vec<&str> = m
        .get("disclosed")
        .and_then(serde_json::Value::as_array)
        .map(|a| a.iter().filter_map(serde_json::Value::as_str).collect())
        .unwrap_or_default();
    for (item, file) in DISCLOSABLE {
        if disclosed.contains(item) != files.contains_key(*file) {
            return Err(failed(
                1,
                format!("manifest.json: 'disclosed' and 'files' disagree about {item} ({file})"),
            ));
        }
    }
    Ok(m)
}

// ── step 2 ────────────────────────────────────────────────────────────────────────────────────

struct Window {
    events: Vec<Event>,
    report: verify::ChainReport,
    issuer: verify::IssuerReport,
    anchor: Attestation,
}

/// `chain events.jsonl --issuer AID --from-anchor anchor.json`, through the same library
/// calls `seam-verify chain` makes, so the two cannot disagree about a window.
fn check_window(dir: &Path, pinned: &str) -> Result<Window, BundleError> {
    let f2 = |m: String| failed(2, m);
    let pins = [pinned.to_owned()];

    let raw = String::from_utf8(read_member(dir, "anchor.json", 2)?)
        .map_err(|_| f2("anchor.json is not UTF-8".into()))?;
    let anchor = Attestation::parse_document(&raw).map_err(|e| f2(format!("anchor.json: {e}")))?;
    verify::verify_anchor(&anchor, &pins).map_err(|e| f2(format!("ANCHOR REJECTED: {e}")))?;

    let raw = String::from_utf8(read_member(dir, "events.jsonl", 2)?)
        .map_err(|_| f2("events.jsonl is not UTF-8".into()))?;
    let mut events = Vec::new();
    for (i, l) in raw.lines().filter(|l| !l.trim().is_empty()).enumerate() {
        events.push(Event::parse(l).map_err(|e| f2(format!("events.jsonl line {}: {e}", i + 1)))?);
    }
    if events.is_empty() {
        return Err(f2("events.jsonl holds no events".into()));
    }
    // Stream order: no event carries an outbox position (tag 3 is reserved), so the window is walked in
    // the file's order, and one out of its chain's order fails as a BROKEN CHAIN.
    let (events, duplicates) = verify::dedup(events).map_err(f2)?;

    // The anchor seeds exactly the tenant it names — its signed tenant (#835 step 4); an untenanted
    // (v1) anchor seeds only the `""` partition, never a tenant's chain.
    let mut report = verify::chain_anchored(
        &events,
        &anchor.tenant,
        anchor.attested_len,
        &anchor.attested_head,
    )
    .map_err(f2)?;
    report.duplicates = duplicates;
    if !report.unconsumed_anchors.is_empty() {
        return Err(f2(format!(
            "the anchor seeds tenant {:?}, which this window has no chained event for (an anchor \
             with no tenant is v1 and seeds only the system partition, never a tenant's chain)",
            anchor.tenant
        )));
    }
    // A bundle's window is one tenant's: the single-tenant view below (`report.heads`) is only
    // meaningful for exactly one chain, so a window spanning more is refused rather than checked
    // against the genesis sentinel.
    if report.tenants.len() != 1 {
        return Err(f2(format!(
            "the window's chained events span {} tenants — an evidence bundle's window is exactly \
             one tenant's, the one its anchor names",
            report.tenants.len()
        )));
    }
    // The strict default: an uncovered chained entry is refused here (spec `:293`). A bundle never
    // opts into `AuthOptions::allow_uncovered`, so its green is never over unrecomputed content.
    let issuer = verify::verify_authenticity_anchored(
        &events,
        &report.heads,
        &report.max_schema_by_link,
        &pins,
        anchor.attested_len,
        &anchor.attested_head,
    )
    .map_err(f2)?;
    Ok(Window {
        events,
        report,
        issuer,
        anchor,
    })
}

// ── the whole verification ────────────────────────────────────────────────────────────────────

/// S-3 — step 3's batch half (seam-runtime `crates/seam-verify/src/bundle.rs` `batch_inclusion` @
/// `64ec782c4`): the manifest's proof is the sealed link's own, and the record digest folds through it to
/// the entry the link's checksum names. `inclusion.chain_index` is the link's chain position and
/// `inclusion.batch_boundary` its chain's S-3 history boundary (`null` = no batch). Below the boundary a
/// link is pre-S-3 (`leaf_count` 0, no path) and links the record digest itself; at or above it a link is a
/// batch member. Every window link of the same chain obeys the same split.
fn batch_inclusion(m: &serde_json::Value, sealed: &Event, window: &[Event]) -> Result<(), String> {
    let bad = |what: &str| format!("manifest.json: inclusion.{what}");
    let u32_at = |k: &str| {
        m.pointer(&format!("/inclusion/{k}"))
            .and_then(serde_json::Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
    };
    let digest = m
        .pointer("/inclusion/record_digest")
        .and_then(serde_json::Value::as_str)
        .and_then(b64_std)
        .ok_or_else(|| bad("record_digest is missing or not base64"))?;
    let path = m
        .pointer("/inclusion/inclusion_path")
        .and_then(serde_json::Value::as_array)
        .and_then(|a| {
            a.iter()
                .map(|h| h.as_str().and_then(b64_std))
                .collect::<Option<Vec<_>>>()
        })
        .ok_or_else(|| bad("inclusion_path is missing or not a base64 list"))?;
    let (Some(index), Some(count)) = (u32_at("leaf_index"), u32_at("leaf_count")) else {
        return Err(bad("leaf_index / leaf_count is missing"));
    };
    if Some(digest.as_slice()) != sealed.digest.as_deref()
        || index != sealed.leaf_index
        || count != sealed.leaf_count
        || path != sealed.inclusion_path
    {
        return Err(bad("the batch proof is not the decision link's own"));
    }
    let chain_index = m
        .pointer("/inclusion/chain_index")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| bad("chain_index is missing"))?;
    let boundary = match m.pointer("/inclusion/batch_boundary") {
        Some(serde_json::Value::Null) => None,
        Some(v) => Some(
            v.as_u64()
                .ok_or_else(|| bad("batch_boundary is not a position or null"))?,
        ),
        None => return Err(bad("batch_boundary is missing")),
    };
    // Every link of the decision's chain in the window, the decision's own included, is on its side. The
    // window is a contiguous run of that chain and every chained event is one position (a batch member or
    // a pre-S-3 link), so positions count from the decision's own.
    let same: Vec<&Event> = window
        .iter()
        .filter(|e| {
            e.digest.is_some()
                && e.checksum.is_some()
                && e.tenant == sealed.tenant
                && e.stream_id == sealed.stream_id
        })
        .collect();
    // By reference: `sealed` is borrowed from this same window (`verify_bundle`).
    let at = same
        .iter()
        .position(|e| std::ptr::eq(*e, sealed))
        .ok_or_else(|| bad("the decision link is not in its chain's window"))?;
    for (i, e) in same.iter().enumerate() {
        let pos = (chain_index + i as u64)
            .checked_sub(at as u64)
            .ok_or_else(|| bad("chain_index is below the window's start"))?;
        let batched = boundary.is_some_and(|b| pos >= b);
        if (e.leaf_count == 0) == batched {
            return Err(bad(&format!(
                "batch_boundary: the link at chain position {pos} ({}) is {} but the boundary \
                 {boundary:?} puts it {}",
                e.at(),
                if e.leaf_count == 0 {
                    "pre-S-3"
                } else {
                    "a batch member"
                },
                if batched { "at or above" } else { "below" },
            )));
        }
    }
    let entry = match count {
        0 if index == 0 && path.is_empty() => digest.clone(),
        0 => return Err(bad("a pre-S-3 link carries proof fields")),
        _ => crate::merkle::entry_digest(&digest, index, count, &path)
            .ok_or_else(|| bad("the batch proof does not fold"))?
            .to_vec(),
    };
    if verify::link(&sealed.prev_checksum, &entry).as_slice()
        != sealed.checksum.as_deref().unwrap_or_default()
    {
        return Err(bad(
            "the record does not fold to the batch entry the link's checksum names",
        ));
    }
    Ok(())
}

/// Verify the bundle in `dir` against the **pinned** issuer AID. `now_secs` is the clock the TCT's
/// `iat`/`exp` are checked against (the CLI passes the system clock).
pub fn verify_bundle(dir: &Path, pinned: &str, now_secs: u64) -> Result<BundleReport, BundleError> {
    let key = verify::aid_to_key(pinned)
        .map_err(|e| BundleError::Usage(format!("--issuer is not a usable AID: {e}")))?;

    // 1. Manifest.
    let m = check_manifest(dir, pinned)?;
    let has = |f: &str| m.pointer(&format!("/files/{f}")).is_some();
    let decision_id = str_field(&m, "decision_id", "manifest.json", 1)?.to_owned();
    let tenant = str_field(&m, "tenant", "manifest.json", 1)?.to_owned();
    let mut checks = vec![format!(
        "manifest: {FORMAT}, issuer is the pinned AID, every listed file matches its SHA-256 and size"
    )];

    // 2. Chain.
    let w = check_window(dir, pinned)?;
    if let Some(n) = m
        .pointer("/inclusion/anchor_attested_len")
        .and_then(serde_json::Value::as_u64)
    {
        if n != w.anchor.attested_len {
            return Err(failed(
                2,
                "manifest.json: inclusion.anchor_attested_len is not anchor.json's attested_len",
            ));
        }
    }
    checks.push(format!(
        "window authenticated from the issuer-signed anchor (base_len {}): {} link(s), {} covering \
         attestation(s)",
        w.anchor.attested_len, w.report.links, w.issuer.covering
    ));

    // 3. Inclusion.
    let mut sealed: Option<&Event> = None;
    for ev in &w.events {
        let is_it = ev.is_link()
            && ev
                .decision
                .as_ref()
                .is_some_and(|d| d.decision_id == decision_id);
        if is_it {
            if sealed.is_some() {
                return Err(failed(
                    3,
                    format!(
                        "the window carries two chained DECISION_SEALED links for '{decision_id}'"
                    ),
                ));
            }
            sealed = Some(ev);
        }
    }
    let sealed = sealed.ok_or_else(|| {
        failed(
            3,
            format!("the window carries no chained DECISION_SEALED for '{decision_id}'"),
        )
    })?;
    if sealed.tenant != tenant {
        return Err(failed(
            3,
            format!(
                "the decision is in tenant '{}', the manifest says '{tenant}'",
                sealed.tenant
            ),
        ));
    }
    let checksum = sealed.checksum.clone().unwrap_or_default();
    let claimed = m
        .pointer("/inclusion/record_checksum")
        .and_then(serde_json::Value::as_str)
        .and_then(b64_std)
        .unwrap_or_default();
    if claimed != checksum {
        return Err(failed(
            3,
            "manifest.json: inclusion.record_checksum is not the decision link's checksum",
        ));
    }
    batch_inclusion(&m, sealed, &w.events).map_err(|e| failed(3, e))?;
    let payload = sealed
        .decision
        .clone()
        .expect("is_it requires a decision payload");
    checks.push(format!(
        "decision '{decision_id}' is a chained link of tenant '{tenant}' inside the authenticated window"
    ));

    // 4 + 5. Commitment, then its binding.
    let mut tct_verified = None;
    let mut voters_verified = None;
    let mut explanation = None;
    let mut selection_outcome = None;
    let mut content = None;
    let mut decided_amount = None;
    let mut outage = None;
    let mut contexts = None;
    if has("commitment.json") {
        let raw = parse_json(
            &read_member(dir, "commitment.json", 4)?,
            "commitment.json",
            4,
        )?;
        check_part_names_and_withheld(std::iter::empty(), m.get("withheld"), Some(&raw))
            .map_err(|e| failed(4, format!("manifest.json and commitment.json: {e}")))?;
        let c = parse_commitment(&raw).map_err(|e| failed(4, e))?;
        let block = parse_selection(&raw).map_err(|e| failed(4, e))?;
        let Projected {
            rec,
            statement,
            chain_env,
        } = project(&raw, c, pinned, now_secs, &payload.decision_id).map_err(|e| {
            if e.ends_with("(amount_currency_unknown)") {
                BundleError::UnknownCurrency(e)
            } else {
                failed(4, e)
            }
        })?;
        let c = &rec.commitment;
        let gate = rec.gate_v2.as_ref().map(|(g, _)| g);
        // #1687: every vote, ballot and objection carries a voter record addressed to the pinned
        // issuer, all from ONE session, and that session is this decision's.
        // A v2 id names its session inside the id; an older id is `dec:{tenant}:<session>`.
        let v2_session = DecisionIdV2::parse(&decision_id)
            .ok()
            .filter(|d| d.tenant() == tenant)
            .map(|d| d.session().to_string());
        let session = v2_session
            .as_deref()
            .or_else(|| {
                decision_id
                    .strip_prefix("dec:")
                    .and_then(|r| r.strip_prefix(tenant.as_str()))
                    .and_then(|r| r.strip_prefix(':'))
            })
            .ok_or_else(|| {
                failed(
                    4,
                    format!(
                        "manifest.json: decision_id '{decision_id}' is not dec:{tenant}:<session>, so \
                         the Commitment's voter records cannot be bound to it"
                    ),
                )
            })?;
        let voters = crate::voter::verify_commitment_voters_with_person(
            &c.explanation,
            pinned,
            Some((tenant.as_str(), session)),
        )
        .map_err(|e| failed(4, format!("commitment.json: {}", e.explain(&c.explanation))))?;
        // person-decision.v1's reader rule, under the Gate body the TCT binds. The bundle names no approver
        // namespace, so none is expected.
        let route = crate::person::check_person_route(gate, c, Some(&decision_id), None)
            .map_err(|e| failed(4, format!("commitment.json: {}", e.explain())))?;
        crate::gate_answer::check_record_seal_kind(gate, Some(&decision_id), &c.action)
            .map_err(|e| failed(4, format!("commitment.json: {e}")))?;
        voters_verified = Some(voters);
        explanation = Some(c.explanation.clone());
        checks.push(format!(
            "{voters} voter verification record(s) re-verify offline (seam-voter-pop-v1), all addressed to \
             the pinned issuer from this decision's session"
        ));
        let digest = match statement {
            None => {
                tct_verified = Some(false);
                checks.push(
                    "the Commitment has no TCT (sealed under `identity: local-sealed`); it is bound to the \
                     chain by the issuer's binding signature only"
                        .into(),
                );
                commitment::commitment_digest(c).map_err(|e| failed(4, e))?
            }
            Some(st) => {
                // S-4 (seam-runtime #2031): the TCT's self-asserted `iat` must be the chained link's
                // `sealed_at` (record-digest bound), so a token backdated with a leaked seal key does not
                // verify here (evidence-bundle.v1 step 4, commitment-digest v6 §Seal key step 6). It also
                // recomputes the digest under the selected version, so the statement's is this record's.
                let version = verify_record_v7_sealed_for(
                    pinned,
                    &rec,
                    chain_env.as_deref(),
                    now_secs,
                    &payload.decision_id,
                    payload.sealed_at,
                )
                .map_err(|e| {
                    let unknown_item = refused_for_unknown_item(&e.to_string());
                    let message = tct_failed(e);
                    if unknown_item {
                        BundleError::UnknownItem(message)
                    } else {
                        failed(4, message)
                    }
                })?;
                tct_verified = Some(true);
                checks.push(format!(
                    "the Commitment's TCT verifies against the pinned issuer's certified seal key, binds \
                     its {} and names the chained record (its decision_id and seal time)",
                    version.domain()
                ));
                if let Some(env) = &chain_env {
                    checks.push(if gate.is_some() {
                        let answer = match crate::gate_answer::gate_answer_word(gate) {
                            Some("not_read") => {
                                "; its answer was not read, so the seal kind was not checked against it"
                            }
                            _ => "",
                        };
                        format!(
                            "a gated seal: its Gate body is bound by the TCT on the '{env}' chain{answer}"
                        )
                    } else {
                        format!("a seal without a Gate body, bound by the TCT on the '{env}' chain")
                    });
                }
                st.commitment_digest
            }
        };
        outage = gate.and_then(GateSealBody::v4).cloned();
        if outage.is_some() {
            checks.push(
                "route: person_decided_in_outage, a person's signed decision on the case, rebuilt from the \
                 record for this decision; that the model was out is the server's statement"
                    .into(),
            );
            checks.push("case and event: not available in a bundle".into());
        }
        if route == crate::person::PersonRoute::PersonDecided {
            checks.push(
                "route: person_decided, a person's signed decision on the routed case, rebuilt from the \
                 record for this decision"
                    .into(),
            );
        }
        content = Some(rec.public_state());
        decided_amount = rec.items.as_ref().and_then(|i| i.decided_amount()).cloned();
        if c.supersedes != payload.supersedes {
            return Err(failed(
                4,
                "commitment.json: supersedes differs from the chained record's",
            ));
        }
        // Option selection (selection-rule.v1 §5 steps 6-9), after the TCT bound field 9 and every
        // voter record re-verified. No block: "not a selection decision", never reported as passed.
        if let Some((block, _)) = block {
            contexts = Some(block.context_names());
            let v = selection::verify_selection(&block, &c.explanation, &c.action)
                .map_err(|e| failed(4, format!("commitment.json: option selection: {e}")))?;
            checks.push(format!(
                "option selection re-verifies offline: the winner recomputes to '{}', the action is its \
                 option, {} vote(s) link to the option they credit, and participants and principals \
                 pair one-to-one",
                v.winner_proposal_id, v.votes_linked
            ));
            selection_outcome = Some(v);
        }

        let b = parse_json(&read_member(dir, "binding.json", 5)?, "binding.json", 5)?;
        let s = |k: &str| str_field(&b, k, "binding.json", 5);
        let b_issuer = s("issuer_aid")?;
        if b_issuer != pinned {
            return Err(failed(
                5,
                format!("binding.json: it names issuer '{b_issuer}', but you pinned '{pinned}'"),
            ));
        }
        let b_decision = s("decision_id")?;
        let b_tenant = s("tenant")?;
        let b_checksum = b64_std(s("record_checksum")?)
            .ok_or_else(|| failed(5, "binding.json: record_checksum is not base64"))?;
        let b_digest = hex_decode(s("commitment_digest")?)
            .ok_or_else(|| failed(5, "binding.json: commitment_digest is not hex"))?;
        let bound_at = b
            .get("bound_at")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| failed(5, "binding.json: missing u64 'bound_at'"))?;
        let sig: [u8; 64] = b64_std(s("signature")?)
            .and_then(|v| v.try_into().ok())
            .ok_or_else(|| failed(5, "binding.json: signature is not 64 base64 bytes"))?;
        let d = evidence_binding_digest(
            b_decision,
            b_tenant,
            &b_checksum,
            &b_digest,
            bound_at,
            b_issuer,
        );
        if !binding_signature_verifies(&key, &d, &sig)? {
            return Err(failed(
                5,
                "binding.json: the signature does not verify against the pinned issuer",
            ));
        }
        if b_decision != decision_id || b_tenant != tenant || b_checksum != checksum {
            return Err(failed(
                5,
                "binding.json: it binds a different decision, tenant or chain link",
            ));
        }
        if b_digest != digest {
            return Err(failed(
                5,
                "binding.json: it binds a different Commitment than commitment.json",
            ));
        }
        checks.push(
            "the issuer's signed binding ties this Commitment to the decision's chain link".into(),
        );
    }

    // 6. Disclosures.
    if has("context.json") {
        let ctx = parse_json(&read_member(dir, "context.json", 6)?, "context.json", 6)?;
        let got = context_digest(&ctx).map_err(|e| failed(6, e))?;
        if got.as_slice() != payload.context_digest.as_slice() {
            return Err(failed(
                6,
                "context.json does not recompute the chained context_digest",
            ));
        }
        checks.push("context.json recomputes the chained context_digest".into());
    }
    if has("policy.json") {
        let got = Sha256::digest(read_member(dir, "policy.json", 6)?);
        if got.as_slice() != payload.policy_rules_digest.as_slice() {
            return Err(failed(
                6,
                "SHA-256(policy.json) is not the chained policy_rules_digest",
            ));
        }
        checks.push("SHA-256(policy.json) is the chained policy_rules_digest".into());
    }

    let withheld: Vec<(String, String)> = m
        .get("withheld")
        .and_then(serde_json::Value::as_array)
        .map(|a| {
            a.iter()
                .map(|w| {
                    let g = |k: &str| {
                        w.get(k)
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or("")
                            .to_owned()
                    };
                    (g("item"), g("reason"))
                })
                .collect()
        })
        .unwrap_or_default();

    Ok(BundleReport {
        decision_id,
        tenant,
        window_events: w.report.events,
        window_links: w.report.links,
        attestations: w.issuer.attestations,
        covering: w.issuer.covering,
        anchor_len: w.anchor.attested_len,
        head: w.report.head,
        tct_verified,
        voters_verified,
        explanation,
        selection: selection_outcome,
        // No Commitment here: the exporter's reason for withholding it says whether the record is erased
        // (the runtime's words, `seamd/src/evidence.rs`). Unsigned text, so it only names which "no" this
        // is: with or without it the bundle is never an answer (v8 SPEC §10).
        content_state: content
            .map(|(state, _)| state)
            .or_else(|| erased_by_manifest(&withheld).then_some(ContentState::Erased)),
        requester_not_shown: content.is_some_and(|(_, hidden)| hidden),
        decided_amount,
        outage,
        contexts,
        // Every refusal has returned by now, so a Commitment that is here is verified.
        answer: content.is_some_and(|(state, _)| state.answer(true)),
        checks,
        withheld,
    })
}

/// The start of the reason the runtime gives for a member it withholds because the record is erased.
pub const ERASED_REASON: &str = "the record is erased";

/// The manifest withholds the Commitment because the record is erased.
fn erased_by_manifest(withheld: &[(String, String)]) -> bool {
    withheld
        .iter()
        .any(|(item, why)| item == "commitment" && why.starts_with(ERASED_REASON))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The key `01 00..00` is a point of small order: a plain check accepts `01 00..00 || 00..00` under it
    /// over every message. A pinned issuer with such a key vouches for nothing.
    #[test]
    fn a_binding_forged_under_a_small_order_issuer_is_refused() {
        let mut key = [0u8; 32];
        key[0] = 1;
        let mut sig = [0u8; 64];
        sig[0] = 1;
        let d = evidence_binding_digest("dec:t:s-1", "t", &[1; 32], &[2; 32], 3, "aid:pubkey:x");
        assert!(!binding_signature_verifies(&key, &d, &sig).unwrap());
    }

    /// Spec § `binding.json`, the worked example: `decision_id = "dec:s1"`, `tenant = "acme"`,
    /// `record_checksum` 32 × 0xab, `commitment_digest` 32 × 0xcd, `bound_at = 1700000`, and the AID of
    /// issuer seed 32 × 0x09. Pinned by the runtime's `evidence_binding_payload_golden`.
    #[test]
    fn binding_digest_matches_the_spec_worked_example() {
        let d = evidence_binding_digest(
            "dec:s1",
            "acme",
            &[0xab; 32],
            &[0xcd; 32],
            1_700_000,
            "aid:pubkey:_RckOFqgx1tk-3jNYC-h2ZH96_drE8WO1wLqyDXp9hg",
        );
        assert_eq!(
            verify::hex(&d),
            "ce1b699d3e67cfd8c16a3c0686eb22e1ea525b926d9d3a44a393ed838aa84ce6"
        );
    }

    #[test]
    fn binding_digest_moves_with_every_field() {
        let base = || {
            (
                "dec:s1".to_string(),
                "acme".to_string(),
                vec![0xab; 32],
                vec![0xcd; 32],
                1_700_000u64,
                "aid:pubkey:x".to_string(),
            )
        };
        let d = |t: &(String, String, Vec<u8>, Vec<u8>, u64, String)| {
            evidence_binding_digest(&t.0, &t.1, &t.2, &t.3, t.4, &t.5)
        };
        let golden = d(&base());
        let mut t = base();
        t.0.push('x');
        assert_ne!(d(&t), golden);
        let mut t = base();
        t.1.push('x');
        assert_ne!(d(&t), golden);
        let mut t = base();
        t.2[0] ^= 1;
        assert_ne!(d(&t), golden);
        let mut t = base();
        t.3[0] ^= 1;
        assert_ne!(d(&t), golden);
        let mut t = base();
        t.4 += 1;
        assert_ne!(d(&t), golden);
        let mut t = base();
        t.5.push('x');
        assert_ne!(d(&t), golden);
        // Length-prefixed, so a boundary shift between decision_id and tenant is not a collision.
        assert_ne!(
            evidence_binding_digest("dec:s1a", "cme", &[0xab; 32], &[0xcd; 32], 1, "a"),
            evidence_binding_digest("dec:s1", "acme", &[0xab; 32], &[0xcd; 32], 1, "a"),
        );
    }

    /// No event carries an outbox position (tag 3 is reserved): the sealed link is found as itself. Two
    /// pre-S-3 links then the decision as the boundary's first batch member.
    #[test]
    fn batch_inclusion_finds_the_sealed_link_as_itself() {
        use base64::Engine as _;
        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        let link = |n: u8, batched: bool| {
            let mut j = serde_json::json!({
                "schema_version": "seam-event.v1", "event_id": format!("dev/e{n}"), "stream_id": "dev",
                "tenant": "acme", "kind": "AUDIT_ENTRY", "prev_checksum": b64(&[n; 32]),
                "digest": b64(&[n + 10; 32]), "checksum": b64(&[n + 20; 32]),
            });
            if batched {
                // A batch of one: the entry is the leaf folded at (0, 1) with no path.
                let entry = crate::merkle::entry_digest::<Vec<u8>>(&[n + 10; 32], 0, 1, &[])
                    .expect("folds");
                j["checksum"] = b64(&verify::link(&[n; 32], &entry)).into();
                j["leaf_index"] = 0.into();
                j["leaf_count"] = 1.into();
                j["inclusion_path"] = serde_json::json!([]);
            }
            Event::parse(&j.to_string()).expect("a well-formed line")
        };
        let window = vec![link(1, false), link(2, false), link(3, true)];
        let m = serde_json::json!({"inclusion": {
            "record_digest": b64(&[13; 32]), "leaf_index": 0, "leaf_count": 1, "inclusion_path": [],
            "chain_index": 2, "batch_boundary": 2,
        }});
        assert_eq!(batch_inclusion(&m, &window[2], &window), Ok(()));

        // A copy of the decision that is not the window's own is not in the window.
        let stray = link(3, true);
        let err = batch_inclusion(&m, &stray, &window).expect_err("not the window's link");
        assert!(err.contains("not in its chain's window"), "{err}");
    }

    fn ctx(b: serde_json::Value) -> serde_json::Value {
        serde_json::json!({ "bindings": [b] })
    }

    /// `docs/seam-event.v1.md` vector table: one local binding, all five receipt slots absent (`.v4`).
    #[test]
    fn context_digest_matches_the_spec_vector() {
        let c = ctx(serde_json::json!({
            "ctx_ref": "sha256:aa", "fidelity": "Digest", "classification": "Internal",
            "lineage_id": null, "version": 1, "derived_from": ["x", "y"],
            "content_hash": null, "receipt_hash": null, "key_status": null,
            "resolved_status": null, "receipt_key_status": null,
        }));
        assert_eq!(
            verify::hex(&context_digest(&c).unwrap()),
            "8e87a93fd65b0d756817d2dbe3d9346542a2ad8272cc525f2df23d4b73802f85"
        );
    }

    fn receipt_binding() -> serde_json::Value {
        serde_json::json!({
            "ctx_ref": "acdp://reg.example.com/ctx-1", "fidelity": "Reference",
            "classification": "Confidential", "lineage_id": null, "version": 2,
            "derived_from": [], "content_hash": "sha256:aa", "receipt_hash": "sha256:bb",
            "key_status": "CurrentlyAuthorized", "resolved_status": "active",
            "receipt_key_status": "Historical",
        })
    }

    /// The runtime's `V4_RECEIPT_CONTEXT` (`scripts/v4-digest-reference.py`): a remote binding with a
    /// receipt verified under a rotated-out key, so all five receipt slots are populated.
    #[test]
    fn context_digest_matches_the_v4_receipt_vector() {
        assert_eq!(
            verify::hex(&context_digest(&ctx(receipt_binding())).unwrap()),
            "3475464e934ac07ea03e6afbcda58f05446517c7df876b11e1a3260db035bf15"
        );
        // The fifth slot is inside the preimage: Current and Historical digest differently.
        let mut b = receipt_binding();
        b["receipt_key_status"] = serde_json::json!("Current");
        assert_ne!(
            context_digest(&ctx(b)).unwrap(),
            context_digest(&ctx(receipt_binding())).unwrap()
        );
    }

    #[test]
    fn unpaired_receipt_slots_are_refused_before_hashing() {
        let mut b = receipt_binding();
        b["receipt_key_status"] = serde_json::Value::Null;
        let e = context_digest(&ctx(b)).unwrap_err();
        assert!(e.contains("unpaired"), "{e}");
        let mut b = receipt_binding();
        b.as_object_mut().unwrap().remove("receipt_key_status");
        assert!(context_digest(&ctx(b)).unwrap_err().contains("unpaired"));
        let mut b = receipt_binding();
        b["receipt_hash"] = serde_json::Value::Null;
        assert!(context_digest(&ctx(b)).unwrap_err().contains("unpaired"));
    }

    #[test]
    fn receipt_key_status_outside_the_closed_vocabulary_is_refused() {
        for bad in ["historical", "CURRENT", "Revoked", ""] {
            let mut b = receipt_binding();
            b["receipt_key_status"] = serde_json::json!(bad);
            let e = context_digest(&ctx(b)).unwrap_err();
            assert!(e.contains("Current | Historical"), "{bad:?}: {e}");
        }
        let mut b = receipt_binding();
        b["receipt_key_status"] = serde_json::json!(1);
        assert!(context_digest(&ctx(b)).is_err());
    }
}
