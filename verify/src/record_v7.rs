//! Record format v7 and `seam-commitment-digest:v7` (Stage B F1, seamd-v0.162.0) — a reader.
//!
//! Written from `seam-runtime/docs/specs/seam-commitment-digest.v7.md` (not vendored) and pinned by
//! `conformance/v7/commitment_digest_v7_vector.json`, `commitment_digest_v7_signed_vector.json` and
//! `gate_block_v2_vector.json`. It links none of the runtime's code: an independent reading of the same
//! text, checked against bytes the runtime's own code produced.
//!
//! **Readers before writers.** seamd 0.162.0 reads v7 everywhere and still seals v6: no seal path
//! writes a v7 record before Stage B F3. So this module only decodes and verifies.
//!
//! # What v7 changes against v6
//!
//! * **The sealed record** is a compact binary form (`0x07 ‖ dict(0x00) ‖ …`), with unsigned-LEB128
//!   (`uvarint`, minimal) lengths where v6 had `u32le`. The commitment TCT is stored split: the JWS
//!   header is the one fixed TCT header (`header_id = 1`), the payload is stored with the seal-key
//!   certificate member's value cut out and replaced by a 32-byte reference (`SHA-256(cert)`) to a
//!   `seal_key_cert` control entry on the chain, and the signature is 64 raw bytes. Reading
//!   resolves the reference, splices the value back in and rebuilds the exact compact JWS.
//! * **The trust basis** of the common form `{committer}:{level}` is stored as the level only.
//! * **`supersedes`** is binary: `session ‖ 32 digest bytes`, from `session/sha256:<64 lower hex>`.
//! * **The Gate block** is body v2 ([`crate::gate::decode_gate_body_v2`]): no attempt/domain/flow/env
//!   frames, one opaque tagged answer block, and `seam-gate-digest:v2`.
//! * **The digest** ([`commitment_digest_v7_with`]): field 4 (supersedes) is binary, field 6 (the trust
//!   basis) is `0x00 ‖ F(level)` in the common form and `0x01 ‖ F(trust_basis)` otherwise, the gate
//!   slot is the v2 digest, and **the env comes from the chain key, never from the record** (a v7
//!   record whose `0x06` body carries an env is refused, `v7_env_in_record`). A v7 record therefore
//!   verifies only with the env of the chain it sits on: the same bytes under the other env fail.
//! * **v6 records re-expressed** in format v7 keep their v6 statement and verify under v6, where the
//!   chain env is ignored (v6 frames its own `0x06` env).

use sha2::{Digest, Sha256};

use crate::person::{check_person_route, PersonRoute, PersonRouteError, PERSON_DECISION_KIND};
use crate::stage_b::DecisionIdV2;
use crate::voter::{verify_commitment_voters_with_person, VoterError};

use crate::commitment::{
    check_seals_record, commitment_digest_under, decode_commitment_trailers, decode_governing_body,
    explanation_digest, select_from_ext, sole_seam_statement, tct_jti,
    verify_commitment_tct_claims, verify_tct_envelope, Commitment, CommitmentDigestVersion,
    CommitmentRefusal, ExplanationEntry, GoverningBody, VoterVerification, EXPLANATION_KINDS,
    GOVERNING_TRAILER,
};
use crate::gate::{GateBlock, GATE_BODY_V1, GATE_BODY_V2, GATE_TRAILER};
use crate::gate_answer::{check_record_seal_kind, SealKindError};
use crate::gate_v3::{GateSealBody, GATE_BODY_V3};
use crate::selection::SelectionBlock;

/// The v7 commitment digest's domain tag, field 0. Defined in [`crate::commitment`] beside v5 and v6,
/// so the domain strings live in one file.
pub use crate::commitment::COMMITMENT_DIGEST_DOMAIN_V7;

/// The record format id, the record's first byte.
pub const RECORD_FORMAT_V7: u8 = 0x07;

/// The only dictionary id this release defines: none.
pub const RECORD_DICT_NONE: u8 = 0x00;

/// The one TCT header a v7 record stores by id (`header_id = 1`), as its exact JSON bytes.
pub const TCT_HEADER_1: &str = r#"{"alg":"EdDSA","typ":"aitp-tct+jwt"}"#;

/// The seal-key certificate member's key **as it appears in the payload text**, quotes and colon
/// included. The stored payload keeps it; the value after it is what is cut out.
pub const SEAL_KEY_CERT_MEMBER: &str = r#""com.zer07labs.seam.seal-key-cert":"#;

/// The version byte of a `seal_key_cert` control entry's body.
pub const SEAL_KEY_CERT_BODY_V1: u8 = 0x01;

/// Why a record v7 is refused. Each refuses the whole record; the codes are the runtime's
/// (`RecordV7Error::code`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordV7Error {
    FormatId,
    Dictionary,
    Truncated,
    TrailingBytes,
    FormByte,
    NotCanonical,
    SupersedesForm,
    CertRefMissing,
    CertSplice,
    TrailerOrder,
    TrailerUnknown,
    TrailerBody,
    GateEnvBinding,
}

impl RecordV7Error {
    /// The refusal code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::FormatId => "record_v7_format_id",
            Self::Dictionary => "record_v7_dictionary_unknown",
            Self::Truncated => "record_v7_truncated",
            Self::TrailingBytes => "record_v7_trailing_bytes",
            Self::FormByte => "record_v7_form_byte",
            Self::NotCanonical => "record_v7_not_canonical",
            Self::SupersedesForm => "record_v7_supersedes_form",
            Self::CertRefMissing => "record_v7_cert_ref_missing",
            Self::CertSplice => "record_v7_cert_splice",
            Self::TrailerOrder => "record_v7_trailer_order",
            Self::TrailerUnknown => "record_v7_trailer_unknown",
            Self::TrailerBody => "record_v7_trailer_body",
            Self::GateEnvBinding => "gate_env_binding",
        }
    }
}

impl std::fmt::Display for RecordV7Error {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "record v7 refused: {}", self.code())
    }
}

impl std::error::Error for RecordV7Error {}

/// The body of a `seal_key_cert` control entry: `0x01 ‖ u32le(len) ‖ cert ‖ sig(64)`, `cert` non-empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealKeyCertBody {
    pub cert: Vec<u8>,
    pub sig: [u8; 64],
}

impl SealKeyCertBody {
    /// Strict: the version byte, a non-empty framed cert, then exactly 64 signature bytes.
    pub fn decode(body: &[u8]) -> Option<Self> {
        let (&v, rest) = body.split_first()?;
        if v != SEAL_KEY_CERT_BODY_V1 {
            return None;
        }
        let mut p = 0;
        let cert = u32le_get(rest, &mut p)?;
        let sig: [u8; 64] = rest.get(p..)?.try_into().ok()?;
        if cert.is_empty() {
            return None;
        }
        Some(Self {
            cert: cert.to_vec(),
            sig,
        })
    }

    /// The reference a record stores for this certificate: `SHA-256(cert)`.
    pub fn cert_ref(&self) -> [u8; 32] {
        seal_key_cert_ref(&self.cert)
    }
}

/// `SHA-256(cert)`, the 32 bytes a v7 record stores in place of the certificate member.
pub fn seal_key_cert_ref(cert: &[u8]) -> [u8; 32] {
    Sha256::digest(cert).into()
}

/// One decoded record v7. `commitment` is this crate's [`Commitment`], with `selection_digest`
/// recomputed from the `0x04` body, `governing_doc_sha256` from the `0x06` body and
/// `certificate_digest` always `None` (field 10 comes from the Gate block, never a stated value).
#[derive(Debug, Clone, PartialEq)]
pub struct RecordV7 {
    pub commitment: Commitment,
    /// The `0x04` option-selection block, whose digest `commitment.selection_digest` carries.
    /// [`crate::selection::verify_selection`] recomputes its winner.
    pub selection: Option<SelectionBlock>,
    /// The exact signed artifact rebuilt from the record (a compact JWS, or an opaque non-TCT
    /// artifact's raw bytes, or empty).
    pub signed_artifact: Vec<u8>,
    /// The opaque `commitment_wire` bytes.
    pub commitment_wire: Vec<u8>,
    /// The env a `0x06` body v2 carries. A v6 record frames it; a v7 record must not carry one.
    pub env: Option<String>,
    /// `true` when the `0x06` trailer is body v2.
    pub governing_v2: bool,
    /// A Gate body v1 (only a re-expressed v6 record carries one) and its raw body.
    pub gate_v1: Option<(GateBlock, Vec<u8>)>,
    /// A Gate seal body (v2, or since 0.19.0 v3, `seam-gate-block.v3.md`) and its raw body. Both digest as
    /// `seam-gate-digest:v2` over the whole body.
    pub gate_v2: Option<(GateSealBody, Vec<u8>)>,
    /// Every trailer in its v6 byte form, in order (`marker ‖ …`, the `0x05`/`0x06` bodies `u32le`
    /// framed): the trailer run the v6 record carried.
    pub v6_trailers: Vec<u8>,
    /// The `0x05`/`0x06` part of [`Self::v6_trailers`] only, the run
    /// [`crate::commitment::verify_commitment_tct`] takes.
    pub gate_governing_run: Vec<u8>,
}

// ----- byte readers ---------------------------------------------------------------------------------

fn take_byte(b: &[u8], p: &mut usize) -> Option<u8> {
    let x = *b.get(*p)?;
    *p += 1;
    Some(x)
}

fn take<const N: usize>(b: &[u8], p: &mut usize) -> Option<[u8; N]> {
    let end = p.checked_add(N)?;
    let raw: [u8; N] = b.get(*p..end)?.try_into().ok()?;
    *p = end;
    Some(raw)
}

/// `u32le(len) ‖ bytes`, the v6 framing.
fn u32le_get<'a>(b: &'a [u8], p: &mut usize) -> Option<&'a [u8]> {
    let n = u32::from_le_bytes(take::<4>(b, p)?) as usize;
    let end = p.checked_add(n)?;
    let out = b.get(*p..end)?;
    *p = end;
    Some(out)
}

fn u32le_str(b: &[u8], p: &mut usize) -> Option<String> {
    std::str::from_utf8(u32le_get(b, p)?)
        .ok()
        .map(str::to_owned)
}

/// One minimal unsigned LEB128 `u64`: at most 10 bytes, the 10th carrying only the top bit, and no
/// final zero group except the single byte `0x00`. `None` otherwise (truncated, over-long, overflowing
/// or non-minimal). Public so the encoding is pinned by tests outside the crate.
pub fn uvarint_get(b: &[u8], p: &mut usize) -> Option<u64> {
    let mut v: u64 = 0;
    let mut i = *p;
    for shift in (0..70).step_by(7) {
        let x = *b.get(i)?;
        i += 1;
        let group = u64::from(x & 0x7f);
        if shift == 63 && group > 1 {
            return None;
        }
        v |= group << shift;
        if x & 0x80 == 0 {
            if group == 0 && shift != 0 {
                return None;
            }
            *p = i;
            return Some(v);
        }
    }
    None
}

/// `uvarint(len) ‖ bytes`.
fn v_bytes<'a>(b: &'a [u8], p: &mut usize) -> Option<&'a [u8]> {
    let mut q = *p;
    let n = usize::try_from(uvarint_get(b, &mut q)?).ok()?;
    let end = q.checked_add(n)?;
    let out = b.get(q..end)?;
    *p = end;
    Some(out)
}

fn v_str(b: &[u8], p: &mut usize) -> Option<String> {
    let mut q = *p;
    let s = std::str::from_utf8(v_bytes(b, &mut q)?).ok()?.to_owned();
    *p = q;
    Some(s)
}

fn lower_hex(b: &[u8]) -> String {
    crate::verify::hex(b)
}

/// Exactly 64 lowercase hex characters, as 32 bytes.
fn lower_hex_32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, d) in out.iter_mut().enumerate() {
        *d = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// `sha256:<64 lower hex>`, a local context ref, as its 32 bytes.
fn sha256_ref(s: &str) -> Option<[u8; 32]> {
    lower_hex_32(s.strip_prefix("sha256:")?)
}

/// `session/sha256:<64 lower hex>` split at the LAST `/sha256:` into `(session, digest)`; `None` for any
/// other form (v7 cannot store it, and its digest refuses it: `v7_supersedes_not_binary`).
pub fn supersedes_binary(s: &str) -> Option<(&str, [u8; 32])> {
    let (session, hex) = s.rsplit_once("/sha256:")?;
    Some((session, lower_hex_32(hex)?))
}

/// The level of a trust basis in the common form `{committer}:{level}` (committer non-empty), else
/// `None` (the basis is stored and framed whole).
pub fn trust_basis_level<'a>(trust_basis: &'a str, committer: &str) -> Option<&'a str> {
    if committer.is_empty() {
        return None;
    }
    trust_basis.strip_prefix(committer)?.strip_prefix(':')
}

// ----- the TCT split ------------------------------------------------------------------------------

fn b64url(b: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

/// A compact JWS that is exactly a v7-storable TCT: three parts, the header [`TCT_HEADER_1`], a strict
/// base64url payload and a 64-byte signature. Returns `(payload, sig)`.
fn parse_tct(raw: &[u8]) -> Option<(Vec<u8>, [u8; 64])> {
    let s = std::str::from_utf8(raw).ok()?;
    let mut parts = s.split('.');
    let (Some(h), Some(p), Some(sig), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    let strict = crate::commitment::b64url_strict;
    if strict(h)? != TCT_HEADER_1.as_bytes() {
        return None;
    }
    let payload = strict(p)?;
    let sig: [u8; 64] = strict(sig)?.try_into().ok()?;
    Some((payload, sig))
}

fn rebuild_jws(payload: &[u8], sig: &[u8; 64]) -> Vec<u8> {
    format!(
        "{}.{}.{}",
        b64url(TCT_HEADER_1.as_bytes()),
        b64url(payload),
        b64url(sig)
    )
    .into_bytes()
}

fn find_all(hay: &[u8], needle: &[u8]) -> Vec<usize> {
    if needle.is_empty() || needle.len() > hay.len() {
        return Vec::new();
    }
    (0..=hay.len() - needle.len())
        .filter(|&i| &hay[i..i + needle.len()] == needle)
        .collect()
}

/// The certificate member's value text: `{"cert":"<b64url>","sig":"<b64url>"}`.
fn cert_member_value(cert: &[u8], sig: &[u8]) -> Vec<u8> {
    format!(r#"{{"cert":"{}","sig":"{}"}}"#, b64url(cert), b64url(sig)).into_bytes()
}

/// A payload carrying the certificate member exactly once, in exactly the canonical value text: its
/// value's byte span `(start, end)` and the decoded cert and sig.
fn find_cert_member(payload: &[u8]) -> Option<(usize, usize, Vec<u8>, Vec<u8>)> {
    let key = SEAL_KEY_CERT_MEMBER.as_bytes();
    let hits = find_all(payload, key);
    let [at] = *hits.as_slice() else {
        return None;
    };
    let start = at + key.len();
    let rest = std::str::from_utf8(&payload[start..]).ok()?;
    let rest = rest.strip_prefix(r#"{"cert":""#)?;
    let (cert, rest) = rest.split_once('"')?;
    let cert = crate::commitment::b64url_strict(cert)?;
    let rest = rest.strip_prefix(r#","sig":""#)?;
    let (sig, rest) = rest.split_once('"')?;
    let sig = crate::commitment::b64url_strict(sig)?;
    if sig.len() != 64 {
        return None;
    }
    rest.strip_prefix('}')?; // `split_once` took the closing quote
    if cert.is_empty() {
        return None;
    }
    let end = start + cert_member_value(&cert, &sig).len();
    Some((start, end, cert, sig))
}

// ----- the decoder --------------------------------------------------------------------------------

fn kind_of_byte(k: u8) -> Option<&'static str> {
    match k {
        1 => Some("vote"),
        2 => Some("evaluation"),
        3 => Some("objection"),
        4 => Some("ballot"),
        5 => Some("proposal"),
        6 => Some("person_decision"),
        _ => None,
    }
}

/// A confidence's canonical bits: finite, in `[0, 1]`, and never `-0.0`.
fn confidence_from_bits(bits: u64) -> Option<f64> {
    let v = f64::from_bits(bits);
    if !v.is_finite() || !(0.0..=1.0).contains(&v) {
        return None;
    }
    let folded = if v == 0.0 { 0.0f64 } else { v };
    (folded.to_bits() == bits).then_some(v)
}

fn get_v7_entry(b: &[u8], p: &mut usize) -> Result<ExplanationEntry, RecordV7Error> {
    let t = RecordV7Error::Truncated;
    let kind = kind_of_byte(take_byte(b, p).ok_or(t.clone())?).ok_or(RecordV7Error::FormByte)?;
    debug_assert!(EXPLANATION_KINDS.contains(&kind));
    let participant = v_str(b, p).ok_or(t.clone())?;
    let proposal_id = v_str(b, p).ok_or(t.clone())?;
    let value = v_str(b, p).ok_or(t.clone())?;
    let reason = v_str(b, p).ok_or(t.clone())?;
    let confidence = match take_byte(b, p).ok_or(t.clone())? {
        0 => None,
        1 => Some(
            confidence_from_bits(u64::from_be_bytes(take::<8>(b, p).ok_or(t.clone())?))
                .ok_or(RecordV7Error::FormByte)?,
        ),
        _ => return Err(RecordV7Error::FormByte),
    };
    let rationale_ref = match take_byte(b, p).ok_or(t.clone())? {
        0 => None,
        1 => Some(format!(
            "sha256:{}",
            lower_hex(&take::<32>(b, p).ok_or(t.clone())?)
        )),
        2 => {
            let s = v_str(b, p).ok_or(t)?;
            if sha256_ref(&s).is_some() {
                return Err(RecordV7Error::NotCanonical);
            }
            Some(s)
        }
        _ => return Err(RecordV7Error::FormByte),
    };
    Ok(ExplanationEntry {
        kind: kind.to_owned(),
        participant,
        proposal_id,
        value,
        reason,
        confidence,
        rationale_ref,
        voter_verification: None,
    })
}

/// `0x01` seal attestation (v6 form, not length-framed): strict.
fn get_seal_attestation(b: &[u8], p: &mut usize) -> Option<()> {
    const REASONS: &[&str] = &[
        "commit",
        "cancel",
        "expire_ttl",
        "expire_suspend_cap",
        "expire_max_age",
    ];
    const VERDICTS: &[&str] = &["approved", "declined", "split", "escalated", "no_votes"];
    if take_byte(b, p)? != 0x01 || take_byte(b, p)? != 0x01 {
        return None;
    }
    let reason = u32le_str(b, p)?;
    if !REASONS.contains(&reason.as_str()) {
        return None;
    }
    let collective = match take_byte(b, p)? {
        0 => false,
        1 => {
            if !VERDICTS.contains(&u32le_str(b, p)?.as_str()) {
                return None;
            }
            for _ in 0..4 {
                take::<4>(b, p)?;
            }
            if take_byte(b, p)? > 1 {
                return None;
            }
            match take_byte(b, p)? {
                0 => {}
                1 => {
                    take::<4>(b, p)?;
                }
                _ => return None,
            }
            true
        }
        _ => return None,
    };
    (collective == (reason == "commit")).then_some(())
}

/// `0x02` allocation: `0x02 ‖ u32le(len) ‖ body v1`, strict and exact.
fn get_allocation(b: &[u8], p: &mut usize) -> Option<()> {
    if take_byte(b, p)? != 0x02 {
        return None;
    }
    let body = u32le_get(b, p)?;
    let mut q = 0;
    if take_byte(body, &mut q)? != 0x01 {
        return None;
    }
    for _ in 0..5 {
        u32le_str(body, &mut q)?;
    }
    confidence_from_bits(u64::from_le_bytes(take::<8>(body, &mut q)?))?;
    if u16::from_le_bytes(take::<2>(body, &mut q)?) > 10_000 {
        return None;
    }
    take::<8>(body, &mut q)?;
    for _ in 0..3 {
        u32le_str(body, &mut q)?;
    }
    take_byte(body, &mut q)?;
    for _ in 0..2 {
        u32le_str(body, &mut q)?;
    }
    (q == body.len()).then_some(())
}

fn get_voter_record(b: &[u8], p: &mut usize) -> Option<VoterVerification> {
    let method = u32le_str(b, p)?;
    if method != "pop" && method != "cp_signed" {
        return None;
    }
    let principal = u32le_str(b, p)?;
    let content_digest = u32le_get(b, p)?;
    if content_digest.len() != 32 {
        return None;
    }
    let u64le = |p: &mut usize| take::<8>(b, p).map(u64::from_le_bytes);
    let issued_at_ms = u64le(p)?;
    let expires_at_ms = u64le(p)?;
    let signature = u32le_get(b, p)?.to_vec();
    let signer_certificate = u32le_get(b, p)?.to_vec();
    let tenant = u32le_str(b, p)?;
    let namespace = u32le_str(b, p)?;
    let session_id = u32le_str(b, p)?;
    let opened_at_millis = u64le(p)?;
    let issuer = u32le_str(b, p)?;
    let audience = u32le_str(b, p)?;
    let accepted_at_ms = u64le(p)?;
    Some(VoterVerification {
        method,
        principal,
        content_digest: content_digest.to_vec(),
        issued_at_ms,
        expires_at_ms,
        signature,
        signer_certificate,
        tenant,
        namespace,
        session_id,
        opened_at_millis,
        issuer,
        audience,
        accepted_at_ms,
    })
}

/// `0x03` voter trailer: `0x03 ‖ u32le(n ≥ 1) ‖ n × (u32le(index) ‖ record)`, indices strictly
/// increasing and in range.
fn get_voter_trailer(b: &[u8], p: &mut usize, entries: &mut [ExplanationEntry]) -> Option<()> {
    if take_byte(b, p)? != 0x03 {
        return None;
    }
    let n = u32::from_le_bytes(take::<4>(b, p)?);
    if n == 0 {
        return None;
    }
    let mut last: Option<usize> = None;
    for _ in 0..n {
        let i = u32::from_le_bytes(take::<4>(b, p)?) as usize;
        if last.is_some_and(|l| i <= l) {
            return None;
        }
        last = Some(i);
        let v = get_voter_record(b, p)?;
        entries.get_mut(i)?.voter_verification = Some(v);
    }
    Some(())
}

/// `0x04` selection: `0x04 ‖ u32le(n ≥ 1) ‖ 0x01 ‖ body`; returns the selection digest over `body`.
fn get_selection(b: &[u8], p: &mut usize) -> Option<(SelectionBlock, [u8; 32])> {
    if take_byte(b, p)? != crate::selection::SELECTION_TRAILER {
        return None;
    }
    let inner = u32le_get(b, p)?;
    let (&v, body) = inner.split_first()?;
    if v != crate::selection::SELECTION_BODY_V1 {
        return None;
    }
    let block = crate::selection::decode_body(body).ok()?;
    Some((block, crate::selection::selection_digest(body)))
}

/// `0x07` cancellation: `0x07 ‖ u32le(len) ‖ 0x01 ‖ i64le ‖ str reason (non-empty) ‖ opt str actor
/// (never empty)`.
fn get_cancellation(b: &[u8], p: &mut usize) -> Option<()> {
    if take_byte(b, p)? != 0x07 {
        return None;
    }
    let body = u32le_get(b, p)?;
    let (&v, rest) = body.split_first()?;
    if v != 0x01 {
        return None;
    }
    let rest = rest.get(8..)?;
    let mut q = 0;
    let reason = u32le_str(rest, &mut q)?;
    let actor = match take_byte(rest, &mut q)? {
        0 => None,
        1 => Some(u32le_str(rest, &mut q)?),
        _ => return None,
    };
    (q == rest.len() && !reason.is_empty() && actor.as_deref() != Some("")).then_some(())
}

fn push_u32le_run(out: &mut Vec<u8>, marker: u8, body: &[u8]) {
    out.push(marker);
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(body);
}

impl RecordV7 {
    /// A record rebuilt from a served projection (a public proof, a bundle's `commitment.json`), not from
    /// record bytes: `gate_governing_run` is the v5/v6 `0x05`/`0x06` run (empty under v7).
    /// `selection` stays `None`: the projection's own reader holds the block and checks it.
    pub(crate) fn of_projection(
        commitment: Commitment,
        gate_v2: Option<(GateSealBody, Vec<u8>)>,
        gate_governing_run: Vec<u8>,
    ) -> Self {
        Self {
            signed_artifact: commitment.signed_artifact.as_bytes().to_vec(),
            commitment,
            selection: None,
            commitment_wire: Vec::new(),
            env: None,
            governing_v2: true,
            gate_v1: None,
            gate_v2,
            v6_trailers: Vec::new(),
            gate_governing_run,
        }
    }

    /// Decode a record v7. `resolve` maps a stored certificate reference to the `seal_key_cert` control
    /// entry body it names (`None` when the chain has none: `record_v7_cert_ref_missing`). The caller's
    /// resolver is trusted only to find bytes: what it returns is spliced into the payload the TCT
    /// signature covers, so a wrong certificate fails verification.
    pub fn decode(
        bytes: &[u8],
        resolve: &dyn Fn(&[u8; 32]) -> Option<SealKeyCertBody>,
    ) -> Result<Self, RecordV7Error> {
        Self::decode_with(bytes, &mut |r| resolve(r))
    }

    /// The certificate reference a record stores, without resolving it: `Ok(None)` for a record that
    /// stores none (no TCT, or a TCT without the member).
    pub fn cert_ref(bytes: &[u8]) -> Result<Option<[u8; 32]>, RecordV7Error> {
        let mut found = None;
        match Self::decode_with(bytes, &mut |r| {
            found = Some(*r);
            None
        }) {
            Ok(_) => Ok(None),
            Err(RecordV7Error::CertRefMissing) if found.is_some() => Ok(found),
            Err(e) => Err(e),
        }
    }

    fn decode_with(
        bytes: &[u8],
        resolve: &mut dyn FnMut(&[u8; 32]) -> Option<SealKeyCertBody>,
    ) -> Result<Self, RecordV7Error> {
        use RecordV7Error as E;
        let t = || E::Truncated;
        let mut p = 0usize;
        if take_byte(bytes, &mut p).ok_or_else(t)? != RECORD_FORMAT_V7 {
            return Err(E::FormatId);
        }
        if take_byte(bytes, &mut p).ok_or_else(t)? != RECORD_DICT_NONE {
            return Err(E::Dictionary);
        }
        let id = v_str(bytes, &mut p).ok_or_else(t)?;
        let action = v_str(bytes, &mut p).ok_or_else(t)?;
        let authority = v_str(bytes, &mut p).ok_or_else(t)?;
        let auth_method = v_str(bytes, &mut p).ok_or_else(t)?;
        let tb_form = take_byte(bytes, &mut p).ok_or_else(t)?;
        let tb_value = v_str(bytes, &mut p).ok_or_else(t)?;
        let supersedes = match take_byte(bytes, &mut p).ok_or_else(t)? {
            0 => None,
            1 => {
                let session = v_str(bytes, &mut p).ok_or_else(t)?;
                let digest = take::<32>(bytes, &mut p).ok_or_else(t)?;
                Some(format!("{session}/sha256:{}", lower_hex(&digest)))
            }
            _ => return Err(E::FormByte),
        };
        let signed_artifact = match take_byte(bytes, &mut p).ok_or_else(t)? {
            0 => Vec::new(),
            1 => {
                if take_byte(bytes, &mut p).ok_or_else(t)? != 1 {
                    return Err(E::FormByte);
                }
                let slot = match take_byte(bytes, &mut p).ok_or_else(t)? {
                    0 => None,
                    1 => {
                        let off = usize::try_from(uvarint_get(bytes, &mut p).ok_or_else(t)?)
                            .map_err(|_| E::CertSplice)?;
                        Some((off, take::<32>(bytes, &mut p).ok_or_else(t)?))
                    }
                    _ => return Err(E::FormByte),
                };
                let stored = v_bytes(bytes, &mut p).ok_or_else(t)?;
                let sig = take::<64>(bytes, &mut p).ok_or_else(t)?;
                let payload = match slot {
                    None => {
                        if find_cert_member(stored).is_some() {
                            return Err(E::NotCanonical);
                        }
                        stored.to_vec()
                    }
                    Some((off, r)) => {
                        let key = SEAL_KEY_CERT_MEMBER.as_bytes();
                        let hits = find_all(stored, key);
                        let [at] = *hits.as_slice() else {
                            return Err(E::CertSplice);
                        };
                        if at + key.len() != off {
                            return Err(E::CertSplice);
                        }
                        let body = resolve(&r).ok_or(E::CertRefMissing)?;
                        [
                            &stored[..off],
                            &cert_member_value(&body.cert, &body.sig)[..],
                            &stored[off..],
                        ]
                        .concat()
                    }
                };
                rebuild_jws(&payload, &sig)
            }
            2 => {
                let raw = v_bytes(bytes, &mut p).ok_or_else(t)?;
                if raw.is_empty() || parse_tct(raw).is_some() {
                    return Err(E::NotCanonical);
                }
                raw.to_vec()
            }
            _ => return Err(E::FormByte),
        };
        let committer = v_str(bytes, &mut p).ok_or_else(t)?;
        let trust_basis = match tb_form {
            0 => {
                if committer.is_empty() {
                    return Err(E::FormByte);
                }
                format!("{committer}:{tb_value}")
            }
            1 => {
                if trust_basis_level(&tb_value, &committer).is_some() {
                    return Err(E::NotCanonical);
                }
                tb_value
            }
            _ => return Err(E::FormByte),
        };
        let n = uvarint_get(bytes, &mut p).ok_or_else(t)?;
        // Bounded by the input, not the claimed count: each entry reads at least one byte or fails.
        let mut explanation = Vec::new();
        for _ in 0..n {
            explanation.push(get_v7_entry(bytes, &mut p)?);
        }
        let commitment_wire = v_bytes(bytes, &mut p).ok_or_else(t)?.to_vec();

        let mut selection = None;
        let mut gate_v1 = None;
        let mut gate_v2 = None;
        let mut governing: Option<GoverningBody> = None;
        let mut v6_trailers = Vec::new();
        let mut gate_governing_run = Vec::new();
        let mut last = 0u8;
        while p < bytes.len() {
            let marker = bytes[p];
            p += 1;
            if marker <= last {
                return Err(E::TrailerOrder);
            }
            last = marker;
            let body = v_bytes(bytes, &mut p).ok_or_else(t)?;
            let v6 = [&[marker][..], body].concat();
            let mut q = 0usize;
            let tb = || E::TrailerBody;
            match marker {
                0x01 => get_seal_attestation(&v6, &mut q).ok_or_else(tb)?,
                0x02 => get_allocation(&v6, &mut q).ok_or_else(tb)?,
                0x03 => get_voter_trailer(&v6, &mut q, &mut explanation).ok_or_else(tb)?,
                0x04 => selection = Some(get_selection(&v6, &mut q).ok_or_else(tb)?),
                GATE_TRAILER => {
                    q = v6.len();
                    match body.first() {
                        Some(&GATE_BODY_V1) => {
                            let g = crate::gate::decode_gate_body(body).map_err(|_| tb())?;
                            gate_v1 = Some((g, body.to_vec()));
                        }
                        Some(&GATE_BODY_V2) | Some(&GATE_BODY_V3) => {
                            let g = GateSealBody::decode(body).map_err(|_| tb())?;
                            gate_v2 = Some((g, body.to_vec()));
                        }
                        _ => return Err(tb()),
                    }
                }
                GOVERNING_TRAILER => {
                    q = v6.len();
                    governing = Some(decode_governing_body(body).map_err(|_| tb())?);
                }
                0x07 => get_cancellation(&v6, &mut q).ok_or_else(tb)?,
                _ => return Err(E::TrailerUnknown),
            }
            if q != v6.len() {
                return Err(E::TrailingBytes);
            }
            if marker == GATE_TRAILER || marker == GOVERNING_TRAILER {
                push_u32le_run(&mut v6_trailers, marker, body);
                push_u32le_run(&mut gate_governing_run, marker, body);
            } else {
                v6_trailers.extend_from_slice(&v6);
            }
        }
        let env = governing
            .as_ref()
            .and_then(GoverningBody::env)
            .map(str::to_owned);
        if let Some((g, _)) = &gate_v1 {
            if env.as_deref() != Some(g.env.as_str()) {
                return Err(E::GateEnvBinding);
            }
        }
        let commitment = Commitment {
            id,
            action,
            authority,
            supersedes,
            auth_method,
            trust_basis,
            committer,
            explanation,
            selection_digest: selection.as_ref().map(|(_, d)| d.to_vec()),
            certificate_digest: None,
            governing_doc_sha256: governing.as_ref().map(|g| g.doc_sha256().to_vec()),
            signed_artifact: String::from_utf8(signed_artifact.clone()).unwrap_or_default(),
        };
        Ok(Self {
            commitment,
            selection: selection.map(|(block, _)| block),
            signed_artifact,
            commitment_wire,
            env,
            governing_v2: governing.as_ref().map(GoverningBody::version) == Some(2),
            gate_v1,
            gate_v2,
            v6_trailers,
            gate_governing_run,
        })
    }
}

// ----- the v7 digest ------------------------------------------------------------------------------

fn be64_frame(out: &mut Vec<u8>, x: &[u8]) {
    out.extend_from_slice(&(x.len() as u64).to_be_bytes());
    out.extend_from_slice(x);
}

/// v7 field 4, the supersedes slot: `0x00` absent, else `0x01 ‖ F(session) ‖ digest(32)`. Refuses a
/// prior that is not `session/sha256:<64 lower hex>` (`v7_supersedes_not_binary`).
pub fn v7_field_4(supersedes: Option<&str>) -> Result<Vec<u8>, CommitmentRefusal> {
    let mut out = Vec::new();
    match supersedes {
        None => out.push(0),
        Some(s) => {
            let (session, digest) = supersedes_binary(s).ok_or_else(|| {
                CommitmentRefusal::new(
                    "v7_supersedes_not_binary",
                    "supersedes is not session/sha256:<64 lowercase hex>",
                )
            })?;
            out.push(1);
            be64_frame(&mut out, session.as_bytes());
            out.extend_from_slice(&digest);
        }
    }
    Ok(out)
}

/// v7 field 6, the trust basis: `0x00 ‖ F(level)` in the form `{committer}:{level}`, else
/// `0x01 ‖ F(trust_basis)`.
pub fn v7_field_6(trust_basis: &str, committer: &str) -> Vec<u8> {
    let mut out = Vec::new();
    match trust_basis_level(trust_basis, committer) {
        Some(level) => {
            out.push(0);
            be64_frame(&mut out, level.as_bytes());
        }
        None => {
            out.push(1);
            be64_frame(&mut out, trust_basis.as_bytes());
        }
    }
    out
}

fn slot32(out: &mut Vec<u8>, name: &str, x: Option<&[u8]>) -> Result<(), CommitmentRefusal> {
    match x {
        None => out.push(0),
        Some(d) if d.len() == 32 => {
            out.push(1);
            be64_frame(out, d);
        }
        Some(d) => {
            return Err(CommitmentRefusal::new(
                "slot_length_not_32",
                format!("{name} is {} bytes; a present digest must be 32", d.len()),
            ))
        }
    }
    Ok(())
}

/// `seam-commitment-digest:v7` over `c` with the explanation, selection and Gate v2 digests supplied,
/// and `env` the **chain** env:
///
/// ```text
/// SHA-256( F("seam-commitment-digest:v7") ‖ F(id) ‖ F(action) ‖ F(authority)
///        ‖ field_4(supersedes) ‖ F(auth_method) ‖ field_6(trust_basis) ‖ F(committer)
///        ‖ F(explanation_digest) ‖ S(selection) ‖ S(gate_v2) ‖ S(governing_doc) ‖ S(env) )
/// F(x) = be64(len x) ‖ x;  S(x) = 0x00 | 0x01 ‖ F(x)
/// ```
///
/// Refuses an env other than exactly `sandbox` / `live` (`env_not_sandbox_or_live`), a non-binary
/// supersedes (`v7_supersedes_not_binary`) and a present slot that is not 32 bytes. Unlike v6, an env
/// needs no governing document. `c.certificate_digest` and `c.selection_digest` are ignored (the
/// slots are the arguments).
pub fn commitment_digest_v7_with(
    c: &Commitment,
    explanation: &[u8; 32],
    selection: Option<&[u8; 32]>,
    gate_v2: Option<&[u8; 32]>,
    env: Option<&str>,
) -> Result<[u8; 32], CommitmentRefusal> {
    if let Some(e) = env {
        if !crate::gate::is_flow_env(e.as_bytes()) {
            return Err(CommitmentRefusal::new(
                "env_not_sandbox_or_live",
                "the env is not exactly the bytes `sandbox` or `live`",
            ));
        }
    }
    let mut m = Vec::new();
    for f in [
        COMMITMENT_DIGEST_DOMAIN_V7,
        c.id.as_bytes(),
        c.action.as_bytes(),
        c.authority.as_bytes(),
    ] {
        be64_frame(&mut m, f);
    }
    m.extend_from_slice(&v7_field_4(c.supersedes.as_deref())?);
    be64_frame(&mut m, c.auth_method.as_bytes());
    m.extend_from_slice(&v7_field_6(&c.trust_basis, &c.committer));
    be64_frame(&mut m, c.committer.as_bytes());
    be64_frame(&mut m, explanation);
    slot32(&mut m, "selection_digest", selection.map(|d| d.as_slice()))?;
    slot32(&mut m, "gate_digest_v2", gate_v2.map(|d| d.as_slice()))?;
    slot32(
        &mut m,
        "governing_doc_sha256",
        c.governing_doc_sha256.as_deref(),
    )?;
    match env {
        None => m.push(0),
        Some(e) => {
            m.push(1);
            be64_frame(&mut m, e.as_bytes());
        }
    }
    Ok(Sha256::digest(&m).into())
}

/// The v7 digest of a decoded record on the chain whose env is `chain_env` (`None` for a chain with no
/// env). Refuses, in the runtime's order: an env in the record (`v7_env_in_record`); a Gate body v1
/// (`v7_refuses_gate_body_v1`); a `0x06` body v1 (`v7_refuses_governing_body_v1`); then the digest's own
/// refusals.
pub fn commitment_digest_v7_record(
    rec: &RecordV7,
    chain_env: Option<&str>,
) -> Result<[u8; 32], CommitmentRefusal> {
    if rec.env.is_some() {
        return Err(CommitmentRefusal::new(
            "v7_env_in_record",
            "a v7 record carries an env in its 0x06 body; v7 takes the env from the chain key",
        ));
    }
    if rec.gate_v1.is_some() {
        return Err(CommitmentRefusal::new(
            "v7_refuses_gate_body_v1",
            "a v7 commitment carries a Gate body v1",
        ));
    }
    if rec.commitment.governing_doc_sha256.is_some() && !rec.governing_v2 {
        return Err(CommitmentRefusal::new(
            "v7_refuses_governing_body_v1",
            "a v7 commitment carries a 0x06 body v1",
        ));
    }
    let explanation = explanation_digest(&rec.commitment.explanation)
        .map_err(|e| CommitmentRefusal::new("explanation_refused", e))?;
    let selection: Option<[u8; 32]> = rec
        .commitment
        .selection_digest
        .as_deref()
        .map(|d| d.try_into().expect("recomputed, 32 bytes"));
    let gate = rec
        .gate_v2
        .as_ref()
        .map(|(_, body)| crate::gate::gate_digest_v2(body));
    commitment_digest_v7_with(
        &rec.commitment,
        &explanation,
        selection.as_ref(),
        gate.as_ref(),
        chain_env,
    )
}

// ----- verification -------------------------------------------------------------------------------

/// The verified claims behind a record: the version the statement selected, the claims and `iat`.
fn verify_record_v7_claims(
    pinned_aid: &str,
    rec: &RecordV7,
    chain_env: Option<&str>,
    now_secs: u64,
) -> Result<(CommitmentDigestVersion, serde_json::Value, i64), String> {
    let token = std::str::from_utf8(&rec.signed_artifact)
        .map_err(|_| "the record's signed artifact is not a compact JWS".to_string())?;
    if token.is_empty() {
        return Err("the record carries no signed artifact (record_v7_signature)".into());
    }
    let (claims, iat) = verify_tct_envelope(pinned_aid, token, now_secs)?;
    sole_seam_statement(&claims)?;
    let sel = select_from_ext(&claims["ext"])
        .map_err(|r| format!("the TCT's statement selects no commitment digest version: {r}"))?;
    match sel.version {
        CommitmentDigestVersion::V7 => {
            let digest = commitment_digest_v7_record(rec, chain_env)
                .map_err(|r| format!("the commitment digest is refused: {r}"))?;
            if digest != sel.commitment_digest {
                return Err(
                    "the TCT's ext does not bind this record's seam-commitment-digest:v7 \
                     (commitment_digest_mismatch: an edited field, or the record read under the \
                     wrong chain env)"
                        .into(),
                );
            }
            Ok((sel.version, claims, iat))
        }
        CommitmentDigestVersion::V5 | CommitmentDigestVersion::V6 if rec.gate_v2.is_some() => {
            Err("a Gate body v2 outside a v7 statement is refused (gate_body_v2_outside_v7)".into())
        }
        // A v5/v6 record re-expressed in format v7: its own scheme, its own trailers; the chain env is
        // not an input (v6 frames the 0x06 env, v5 none).
        CommitmentDigestVersion::V5 | CommitmentDigestVersion::V6 => {
            let mut c = rec.commitment.clone();
            c.signed_artifact = token.to_owned();
            verify_commitment_tct_claims(pinned_aid, &c, &rec.gate_governing_run, now_secs)
        }
    }
}

/// Why a verified v7 record fails the reader rule for a person's decision ([`check_record_person_rule`]):
/// the rule itself, or (for a `person_decision` entry it accepted) the entry's voter record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordPersonRefusal {
    /// person-decision.v1's reader rule ([`check_person_route`]).
    Route(PersonRouteError),
    /// The voter records, re-verified from the bound decision's session, with a person decision's own
    /// framing ([`crate::voter::verify_commitment_voters_with_person`]).
    Voter(VoterError),
    /// Any other seal kind that disagrees with its answer or action
    /// ([`crate::gate_answer::check_record_seal_kind`]).
    SealKind(SealKindError),
}

impl RecordPersonRefusal {
    /// The rule name (the runtime's `RecordEntryV7Refusal::PersonRoute` / `PersonVoter` codes).
    pub fn rule(&self) -> &'static str {
        match self {
            Self::Route(e) => e.rule(),
            Self::Voter(_) => "person_decision_voter_record",
            Self::SealKind(e) => e.rule(),
        }
    }
}

impl std::fmt::Display for RecordPersonRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Route(e) => f.write_str(&e.explain()),
            Self::Voter(e) => write!(f, "{}: {:?}: {e}", self.rule(), e.failure),
            Self::SealKind(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for RecordPersonRefusal {}

/// The reader rule for a person's decision over a v7 record whose TCT verified, as the runtime's
/// `verify_opened_record_entry_v7` (seam-trust-aitp `lib.rs`) runs it: [`check_person_route`] under
/// `bound`, the decision the record is **bound** to (an export header's decision id, or one the TCT's `jti`
/// names; never the Commitment's id). With `None` a `person_decided` seal (kind 6) is
/// `seal_person_decided_unchecked`, and a `person_decision` entry on any other kind is
/// `person_decision_without_route`. When the record carries a `person_decision` entry, the voter records
/// are then re-verified from the bound decision's session. Records without one keep their callers' voter
/// checks. Every other seal kind is cross-checked against its answer, `unit_ref` and action last
/// ([`crate::gate_answer::check_record_seal_kind`]).
pub fn check_record_person_rule(
    pinned_aid: &str,
    rec: &RecordV7,
    bound: Option<&str>,
) -> Result<PersonRoute, RecordPersonRefusal> {
    let gate = rec.gate_v2.as_ref().map(|(g, _)| g);
    let route = check_person_route(gate, &rec.commitment, bound, None)
        .map_err(RecordPersonRefusal::Route)?;
    if rec
        .commitment
        .explanation
        .iter()
        .any(|e| e.kind == PERSON_DECISION_KIND)
    {
        let session = bound
            .and_then(|d| DecisionIdV2::parse(d).ok())
            .map(|d| (d.tenant().to_owned(), d.session().to_string()));
        verify_commitment_voters_with_person(
            &rec.commitment.explanation,
            pinned_aid,
            session.as_ref().map(|(t, s)| (t.as_str(), s.as_str())),
        )
        .map_err(RecordPersonRefusal::Voter)?;
    }
    check_record_seal_kind(gate, bound, &rec.commitment.action)
        .map_err(RecordPersonRefusal::SealKind)?;
    Ok(route)
}

/// A v7 record's env is the one the bound decision's placement names (SB §5.2), not what a caller or a
/// token says it is: a v7 digest over the other env is a real seal of another chain.
fn check_env_is_the_placements(
    version: CommitmentDigestVersion,
    chain_env: Option<&str>,
    decision_id: &str,
) -> Result<(), String> {
    if version != CommitmentDigestVersion::V7 {
        return Ok(());
    }
    let placed = DecisionIdV2::parse(decision_id).ok();
    let placed = placed.as_ref().map(|d| d.placement().env().as_str());
    if placed.is_some() && placed == chain_env {
        return Ok(());
    }
    Err(format!(
        "env_not_the_placements: env {chain_env:?} is not the one decision '{decision_id}' is placed in"
    ))
}

fn person_rule(pinned_aid: &str, rec: &RecordV7, bound: Option<&str>) -> Result<(), String> {
    check_record_person_rule(pinned_aid, rec, bound)
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// The TCT half of [`verify_record_v7`], without the reader rule: for a caller that runs
/// [`check_record_person_rule`] itself, under the decision it binds.
pub(crate) fn verify_record_v7_tct(
    pinned_aid: &str,
    rec: &RecordV7,
    chain_env: Option<&str>,
    now_secs: u64,
) -> Result<CommitmentDigestVersion, String> {
    verify_record_v7_claims(pinned_aid, rec, chain_env, now_secs).map(|(v, _, _)| v)
}

/// Verify a decoded record against a **pinned** issuer AID on a chain whose env is `chain_env`: every
/// envelope check of [`crate::commitment::verify_commitment_tct`], then the statement selects the
/// version and the digest is recomputed under it only — v7 over the record with the chain env
/// ([`commitment_digest_v7_record`]), v5/v6 exactly as [`crate::commitment::verify_commitment_tct`]
/// does over the record's own `0x05`/`0x06` run (a Gate body v2 there is refused). Returns the version.
///
/// Then the reader rule for a person's decision ([`check_record_person_rule`]) with **no** bound decision:
/// a bare record names none, so a `person_decided` seal (kind 6) is refused
/// (`seal_person_decided_unchecked`; read it with [`verify_record_v7_sealed_for`] or
/// [`crate::stage_b::verify_record_entry_v7`]), as are a `person_decision` entry on any other kind and an
/// `answer` seal over an `escalate` answer, and a seal kind its answer or action does not allow
/// ([`crate::gate_answer::check_record_seal_kind`]).
pub fn verify_record_v7(
    pinned_aid: &str,
    rec: &RecordV7,
    chain_env: Option<&str>,
    now_secs: u64,
) -> Result<CommitmentDigestVersion, String> {
    let v = verify_record_v7_tct(pinned_aid, rec, chain_env, now_secs)?;
    person_rule(pinned_aid, rec, None)?;
    Ok(v)
}

/// [`verify_record_v7`] bound to the record it seals: `iat == floor(sealed_at_ms / 1000)` and
/// `jti == tct_jti(decision_id, sealed_at_ms)`, as [`crate::commitment::verify_commitment_tct_sealed_at`].
/// The reader rule ([`check_record_person_rule`]) then runs under `decision_id`.
pub fn verify_record_v7_sealed_for(
    pinned_aid: &str,
    rec: &RecordV7,
    chain_env: Option<&str>,
    now_secs: u64,
    decision_id: &str,
    sealed_at_ms: u64,
) -> Result<CommitmentDigestVersion, String> {
    let (v, claims, iat) = verify_record_v7_claims(pinned_aid, rec, chain_env, now_secs)?;
    check_seals_record(&claims, iat, decision_id, sealed_at_ms)?;
    check_env_is_the_placements(v, chain_env, decision_id)?;
    person_rule(pinned_aid, rec, Some(decision_id))?;
    Ok(v)
}

/// The seal millisecond a record's verified TCT binds: the one `ms` in `iat·1000 ..= iat·1000 + 999` whose
/// `tct_jti(decision_id, ms)` is the token's `jti`, or `None` (the token seals another record). The TCT
/// only: no reader rule (its caller runs [`check_record_person_rule`] under the decision it binds).
pub(crate) fn bound_seal_ms_tct(
    pinned_aid: &str,
    rec: &RecordV7,
    chain_env: Option<&str>,
    now_secs: u64,
    decision_id: &str,
) -> Result<Option<u64>, String> {
    let (_, claims, iat) = verify_record_v7_claims(pinned_aid, rec, chain_env, now_secs)?;
    let Some(base) = iat.checked_mul(1000) else {
        return Ok(None);
    };
    let jti = claims.get("jti").and_then(|j| j.as_str());
    for k in 0..1000 {
        let ms = base + k;
        if tct_jti(decision_id, ms).ok().as_deref() == jti && jti.is_some() {
            return Ok(u64::try_from(ms).ok());
        }
    }
    Ok(None)
}

/// The seal millisecond a verified record binds: the one `ms` in `iat·1000 ..= iat·1000 + 999` whose
/// `tct_jti(decision_id, ms)` is the token's `jti`, or `None` (the token seals another record). When it
/// binds, the record must also pass the reader rule ([`check_record_person_rule`]) under `decision_id`.
pub fn bound_seal_ms(
    pinned_aid: &str,
    rec: &RecordV7,
    chain_env: Option<&str>,
    now_secs: u64,
    decision_id: &str,
) -> Result<Option<u64>, String> {
    let ms = bound_seal_ms_tct(pinned_aid, rec, chain_env, now_secs, decision_id)?;
    if ms.is_some() {
        if rec.gate_v2.is_some() {
            check_env_is_the_placements(CommitmentDigestVersion::V7, chain_env, decision_id)?;
        }
        person_rule(pinned_aid, rec, Some(decision_id))?;
    }
    Ok(ms)
}

/// v6 digest of a re-expressed record, for a caller that holds only the record and not its TCT: the
/// record's own `0x05`/`0x06` run decoded under v6 and hashed as v6 (the chain env is not an input).
pub fn commitment_digest_v6_of_record(rec: &RecordV7) -> Result<[u8; 32], CommitmentRefusal> {
    if rec.gate_v2.is_some() {
        return Err(CommitmentRefusal::new(
            "gate_body_v2_outside_v7",
            "a Gate body v2 under v6",
        ));
    }
    let t = decode_commitment_trailers(&rec.gate_governing_run, Some(CommitmentDigestVersion::V6))?;
    let explanation = explanation_digest(&rec.commitment.explanation)
        .map_err(|e| CommitmentRefusal::new("explanation_refused", e))?;
    commitment_digest_under(
        CommitmentDigestVersion::V6,
        &rec.commitment,
        &explanation,
        t.gate_digest.as_ref().map(|d| d.as_slice()),
        t.env().map(str::as_bytes),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uvarint_is_minimal_and_bounded() {
        let get = |b: &[u8]| {
            let mut p = 0;
            uvarint_get(b, &mut p).map(|v| (v, p))
        };
        assert_eq!(get(&[0x00]), Some((0, 1)));
        assert_eq!(get(&[0x7f]), Some((127, 1)));
        assert_eq!(get(&[0x80, 0x01]), Some((128, 2)));
        // A trailing zero group is non-minimal.
        assert_eq!(get(&[0x80, 0x00]), None);
        assert_eq!(get(&[0x81, 0x80, 0x00]), None);
        // Truncated.
        assert_eq!(get(&[0x80]), None);
        assert_eq!(get(&[]), None);
        // u64::MAX is ten bytes; an eleventh, or a 10th group above 1, overflows.
        let mut max = vec![0xff; 9];
        max.push(0x01);
        assert_eq!(get(&max), Some((u64::MAX, 10)));
        let mut over = vec![0xff; 9];
        over.push(0x02);
        assert_eq!(get(&over), None);
        assert_eq!(get(&[0xff; 11]), None);
    }

    #[test]
    fn the_wrong_format_or_dictionary_byte_is_refused() {
        let none = |_: &[u8; 32]| None;
        assert_eq!(RecordV7::decode(&[], &none), Err(RecordV7Error::Truncated));
        assert_eq!(
            RecordV7::decode(&[0x06, 0x00], &none),
            Err(RecordV7Error::FormatId)
        );
        assert_eq!(
            RecordV7::decode(&[0x07, 0x01], &none),
            Err(RecordV7Error::Dictionary)
        );
        assert_eq!(
            RecordV7::decode(&[0x07, 0x00], &none),
            Err(RecordV7Error::Truncated)
        );
    }

    /// The smallest record: empty strings, no TCT, a stored (form 1) trust basis, no entries, no
    /// trailers. Then each form byte out of range is refused.
    #[test]
    fn a_minimal_record_decodes_and_each_bad_form_byte_refuses() {
        let none = |_: &[u8; 32]| None;
        // id action authority auth_method | tb_form tb | supersedes | tct | committer | n | wire
        let ok = [7, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        let rec = RecordV7::decode(&ok, &none).unwrap();
        assert_eq!(rec.commitment.trust_basis, "");
        assert!(rec.signed_artifact.is_empty());
        for (at, bad) in [(6usize, 2u8), (8, 2), (9, 3)] {
            let mut b = ok.to_vec();
            b[at] = bad;
            assert_eq!(
                RecordV7::decode(&b, &none),
                Err(RecordV7Error::FormByte),
                "{at}"
            );
        }
        // tb_form 0 with an empty committer cannot rebuild `{committer}:{level}`.
        let mut b = ok.to_vec();
        b[6] = 0;
        assert_eq!(RecordV7::decode(&b, &none), Err(RecordV7Error::FormByte));
        // A trailing byte after the wire is a trailer marker 0x00, which cannot follow "nothing".
        let mut b = ok.to_vec();
        b.extend_from_slice(&[0x00, 0x00]);
        assert_eq!(
            RecordV7::decode(&b, &none),
            Err(RecordV7Error::TrailerOrder)
        );
        let mut b = ok.to_vec();
        b.extend_from_slice(&[0x08, 0x00]);
        assert_eq!(
            RecordV7::decode(&b, &none),
            Err(RecordV7Error::TrailerUnknown)
        );
    }

    /// A stored token payload that still holds the certificate member is not the one encoding of its
    /// record: the encoder always cuts it out. The runtime's decoder refuses it (`NotCanonical`).
    #[test]
    fn a_certificate_left_inside_the_stored_token_is_refused() {
        let none = |_: &[u8; 32]| None;
        let record = |payload: &[u8]| {
            // id action authority auth_method | tb_form tb | supersedes | tct form slot
            let mut b = vec![7, 0, 0, 0, 0, 0, 1, 0, 0, 1, 1, 0];
            let mut n = payload.len();
            while n >= 0x80 {
                b.push((n & 0x7f) as u8 | 0x80);
                n >>= 7;
            }
            b.push(n as u8);
            b.extend_from_slice(payload);
            b.extend_from_slice(&[9; 64]);
            b.extend_from_slice(&[0, 0, 0]); // committer | n | wire
            b
        };
        let member = |cert: &[u8], sig: &[u8]| {
            let value = String::from_utf8(cert_member_value(cert, sig)).unwrap();
            format!("{{{SEAL_KEY_CERT_MEMBER}{value}}}").into_bytes()
        };
        assert_eq!(
            RecordV7::decode(&record(&member(&[1; 40], &[2; 64])), &none),
            Err(RecordV7Error::NotCanonical)
        );
        // Not the canonical member, so there is nothing the encoder would have cut.
        for other in [
            b"{}".to_vec(),
            member(&[1; 40], &[2; 63]),
            member(&[], &[2; 64]),
        ] {
            assert!(RecordV7::decode(&record(&other), &none).is_ok());
        }
    }

    #[test]
    fn supersedes_and_trust_basis_forms() {
        let h = "ab".repeat(32);
        assert!(supersedes_binary(&format!("s/sha256:{h}")).is_some());
        assert!(supersedes_binary(&format!("s/sha256:{}", h.to_uppercase())).is_none());
        assert!(supersedes_binary("s").is_none());
        assert_eq!(trust_basis_level("c:Trusted", "c"), Some("Trusted"));
        assert_eq!(trust_basis_level("c:Trusted", ""), None);
        assert_eq!(trust_basis_level("d:Trusted", "c"), None);
        assert_eq!(trust_basis_level("cTrusted", "c"), None);
    }

    #[test]
    fn a_seal_key_cert_body_is_strict() {
        let mut b = vec![1, 1, 0, 0, 0, 0xaa];
        b.extend_from_slice(&[7; 64]);
        let body = SealKeyCertBody::decode(&b).unwrap();
        assert_eq!(body.cert, vec![0xaa]);
        assert_eq!(body.cert_ref(), seal_key_cert_ref(&[0xaa]));
        let mut v2 = b.clone();
        v2[0] = 2;
        assert!(SealKeyCertBody::decode(&v2).is_none());
        assert!(SealKeyCertBody::decode(&b[..b.len() - 1]).is_none());
        let mut long = b.clone();
        long.push(0);
        assert!(SealKeyCertBody::decode(&long).is_none());
        let mut empty = vec![1, 0, 0, 0, 0];
        empty.extend_from_slice(&[7; 64]);
        assert!(SealKeyCertBody::decode(&empty).is_none());
    }

    #[test]
    fn a_negative_zero_confidence_is_refused() {
        assert_eq!(confidence_from_bits(0), Some(0.0));
        assert_eq!(confidence_from_bits((-0.0f64).to_bits()), None);
        assert_eq!(confidence_from_bits(f64::NAN.to_bits()), None);
        assert_eq!(confidence_from_bits(1.5f64.to_bits()), None);
    }
}
