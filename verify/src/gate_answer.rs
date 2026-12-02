//! The tag-`0x02` Gate block: the sealable-block tag rule and the answer-binding walk (decision lifecycle
//! L1-R, readers only).
//!
//! Specs (seam-runtime): `docs/specs/seam-gate-block.v2.md` (tag registry, L0.5c Q2) and
//! `docs/specs/decision-lifecycle-rules.v1.md` §2 "Answer binding". Vectors:
//! `conformance/v7/gate_block_tag02_vectors.json` (hub group `gate_block_tag02_vectors`). An independent
//! reading: it links none of the runtime's code.
//!
//! **Not on the verifier's path.** The record, the digest and the offline verifier never read a Gate block's
//! payload (seam-gate-block.v2 "What a verifier checks offline"), and `seam-verify` still reports a block's
//! contents as not checked. These are the reader functions the vectors replay, so this port reads the same
//! block the other five SDK ports read. The walk stops at `policy_digest`: it neither verifies decision-api's
//! signature or anchor nor checks canonical form.

/// Tag `0x02`: decision-api gate-response v2, the payload is its compact answer.
pub const GATE_BLOCK_TAG_DECISION_API_V2: u8 = 0x02;
/// Tag `0xFF`: test and fixture blocks only.
pub const GATE_BLOCK_TAG_TEST: u8 = 0xFF;
/// decision-api's compact answer prefix (gate-response v2 §5.2).
pub const COMPACT_PREFIX: [u8; 2] = [0xD2, 0x02];

/// Why a block is not sealable (L0.5c Q2). [`Self::rule`] is the vectors' name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealableBlockError {
    /// `0x03..=0xFE`.
    TagUnassigned,
    /// `0xFF`.
    TagTest,
    /// Tag `0x02` whose payload does not start `0xD2 0x02`.
    CompactPrefix,
}

impl SealableBlockError {
    pub fn rule(self) -> &'static str {
        match self {
            Self::TagUnassigned => "gate_block_tag_unassigned",
            Self::TagTest => "gate_block_tag_test",
            Self::CompactPrefix => "gate_block_tag02_prefix",
        }
    }
}

/// The tag rule over an answered block's `tag` and `payload` (as [`crate::gate::decode_gate_body_v2`]
/// returns them): the compact answer of a tag-`0x02` block that starts `0xD2 0x02`, else refused.
pub fn sealable_answer(tag: u8, payload: &[u8]) -> Result<&[u8], SealableBlockError> {
    match tag {
        GATE_BLOCK_TAG_DECISION_API_V2 if payload.starts_with(&COMPACT_PREFIX) => Ok(payload),
        GATE_BLOCK_TAG_DECISION_API_V2 => Err(SealableBlockError::CompactPrefix),
        GATE_BLOCK_TAG_TEST => Err(SealableBlockError::TagTest),
        _ => Err(SealableBlockError::TagUnassigned),
    }
}

/// The unit an answer names (gate-response v2 §2.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnswerUnit {
    DecisionId { digest: [u8; 32] },
    BusinessEvent { digest: [u8; 32], key_id: String },
}

/// The answer fields the binding rule reads. A compact answer carries no domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnswerFacts {
    pub inputs_hash: [u8; 32],
    pub unit: AnswerUnit,
    pub policy_digest: [u8; 32],
    pub prepare_id: Option<String>,
    pub explore: bool,
}

/// What a seal binds the answer to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealFacts {
    pub case_digest: [u8; 32],
    pub unit: AnswerUnit,
    pub policy_digest: [u8; 32],
    pub domain: String,
    pub prepare_id: Option<String>,
    /// An exploration seal (`explore_refused` or `explore_prepared`).
    pub exploration: bool,
}

/// Why an answer is unreadable or disagrees with the seal. [`Self::rule`] is the vectors' name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnswerBindingError {
    AnswerUnreadable,
    CaseDigestMismatch,
    UnitMismatch,
    PolicyDigestMismatch,
    PrepareIdMismatch,
    ExploreMissing,
}

impl AnswerBindingError {
    pub fn rule(self) -> &'static str {
        match self {
            Self::AnswerUnreadable => "answer_unreadable",
            Self::CaseDigestMismatch => "answer_case_digest_mismatch",
            Self::UnitMismatch => "answer_unit_mismatch",
            Self::PolicyDigestMismatch => "answer_policy_digest_mismatch",
            Self::PrepareIdMismatch => "answer_prepare_id_mismatch",
            Self::ExploreMissing => "answer_explore_missing",
        }
    }
}

impl std::fmt::Display for AnswerBindingError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(self.rule())
    }
}

use AnswerBindingError::AnswerUnreadable as Bad;

struct Walk<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> Walk<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], AnswerBindingError> {
        if n > self.b.len() - self.i {
            return Err(Bad);
        }
        let out = &self.b[self.i..self.i + n];
        self.i += n;
        Ok(out)
    }
    fn u8(&mut self) -> Result<u8, AnswerBindingError> {
        Ok(self.take(1)?[0])
    }
    fn d32(&mut self) -> Result<[u8; 32], AnswerBindingError> {
        Ok(self.take(32)?.try_into().expect("32 bytes"))
    }
    /// Unsigned LEB128, at most 8 bytes (v2 §5.2).
    fn varint(&mut self) -> Result<u64, AnswerBindingError> {
        let mut v = 0u64;
        for k in 0..8 {
            let b = self.u8()?;
            v |= u64::from(b & 0x7F) << (7 * k);
            if b & 0x80 == 0 {
                return Ok(v);
            }
        }
        Err(Bad)
    }
    fn text(&mut self) -> Result<&'a [u8], AnswerBindingError> {
        let n = usize::try_from(self.varint()?).map_err(|_| Bad)?;
        if n == 0 {
            return Err(Bad);
        }
        self.take(n)
    }
    fn sym(&mut self) -> Result<(), AnswerBindingError> {
        if self.u8()? == 0xFF {
            self.text()?;
        }
        Ok(())
    }
}

fn uuid_text(b: &[u8]) -> String {
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

/// Walk a compact answer (gate-response v2 §5.2) in layout order up to `policy_digest`.
pub fn compact_answer_facts(bytes: &[u8]) -> Result<AnswerFacts, AnswerBindingError> {
    let mut w = Walk { b: bytes, i: 0 };
    if w.take(2)? != COMPACT_PREFIX {
        return Err(Bad);
    }
    let p = w.take(2)?;
    let presence = u16::from_be_bytes([p[0], p[1]]);
    let bit = |n: u16| presence & (1 << n) != 0;
    w.take(16)?; // ask_id
    let prepare_id = if bit(0) {
        Some(uuid_text(w.take(16)?))
    } else {
        None
    };
    let inputs_hash = w.d32()?;
    let unit = match w.u8()? {
        0 => AnswerUnit::DecisionId { digest: w.d32()? },
        1 => {
            let digest = w.d32()?;
            let key_id = std::str::from_utf8(w.text()?).map_err(|_| Bad)?.to_owned();
            AnswerUnit::BusinessEvent { digest, key_id }
        }
        _ => return Err(Bad),
    };
    w.u8()?; // action
    if bit(1) {
        w.text()?; // outcome
    }
    if bit(2) {
        w.sym()?; // route_reason
    }
    if bit(3) && w.u8()? == 2 {
        w.sym()?; // path: interim rule
    }
    w.u8()?; // instruction.kind
    if bit(11) {
        w.text()?; // instruction.option
    }
    w.sym()?; // authority
    w.sym()?; // status
    if bit(4) {
        w.take(3)?; // explore: arm, propensity_bp
        w.text()?; // experiment_id
    }
    if bit(5) {
        w.text()?; // score.option
        w.take(8)?; // probability
        if bit(6) {
            w.take(8)?;
        }
        if bit(7) {
            w.text()?;
        }
        w.take(64)?; // model_release, manifest_hash
        if bit(12) {
            w.text()?;
        }
        w.sym()?; // identity_binding
    } else if bit(13) {
        w.take(32)?;
        w.sym()?;
    }
    if bit(8) {
        w.take(32)?; // certificate_id
    }
    w.varint()?; // config.rev
    w.take(32)?; // config.doc_sha256
    let policy_digest = w.d32()?;
    Ok(AnswerFacts {
        inputs_hash,
        unit,
        policy_digest,
        prepare_id,
        explore: bit(4),
    })
}

/// The binding rule over a compact answer: `case_digest` = `inputs_hash`, the unit equal, `policy_digest`
/// equal, `prepare_id` equal, and an exploration seal only over an answer that carries `explore`.
pub fn check_answer_binding(
    compact: &[u8],
    seal: &SealFacts,
) -> Result<AnswerFacts, AnswerBindingError> {
    let f = compact_answer_facts(compact)?;
    if f.inputs_hash != seal.case_digest {
        return Err(AnswerBindingError::CaseDigestMismatch);
    }
    if f.unit != seal.unit {
        return Err(AnswerBindingError::UnitMismatch);
    }
    if f.policy_digest != seal.policy_digest {
        return Err(AnswerBindingError::PolicyDigestMismatch);
    }
    if f.prepare_id != seal.prepare_id {
        return Err(AnswerBindingError::PrepareIdMismatch);
    }
    if seal.exploration && !f.explore {
        return Err(AnswerBindingError::ExploreMissing);
    }
    Ok(f)
}
