//! The tag-`0x02` Gate block: the sealable-block tag rule and the answer-binding walk (decision lifecycle
//! L1-R, readers only).
//!
//! Specs (seam-runtime): `docs/specs/seam-gate-block.v2.md` (tag registry, L0.5c Q2) and
//! `docs/specs/decision-lifecycle-rules.v1.md` §2 "Answer binding". Vectors:
//! `conformance/v7/gate_block_tag02_vectors.json` (hub group `gate_block_tag02_vectors`). An independent
//! reading: it links none of the runtime's code.
//!
//! **Not on the verifier's path**, except [`check_seal_kind`]. The record, the digest and the offline
//! verifier never read a Gate block's payload (seam-gate-block.v2 "What a verifier checks offline"), and
//! `seam-verify` still reports a block's contents as not checked. These are the reader functions the vectors
//! replay, so this port reads the same block the other five SDK ports read. [`check_seal_kind`]
//! (seam-gate-block.v3) is the runtime's seal-kind rule over a v3 body. The record path reaches it through
//! the person route rule (`crate::person`) for a person's decision and [`check_record_seal_kind`] for every
//! other kind. The walk stops at `policy_digest`: it neither verifies decision-api's
//! signature or anchor nor checks canonical form.

use sha2::{Digest, Sha256};

use crate::gate_v3::{GateSealBody, SealKind};
use crate::stage_b::DecisionIdV2;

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
    /// `explore` is present (bit 4): `explore_arm.is_some()`.
    pub explore: bool,
    /// `explore.arm`, or `None` when `explore` is absent (the arm set is closed: 0 explore, 1 control).
    pub explore_arm: Option<ExploreArm>,
    /// A revealed draw: action `automate`, authority `exploration` and `explore.arm` = `explore`.
    pub revealed_draw: bool,
    /// The answer's authority is `exploration`, whether or not `explore` is present.
    pub by_exploration: bool,
    /// The signed `instruction.kind` (the compact byte indexes `delegate`, `option`, `escalate`, `refuse`).
    pub instruction: InstructionKind,
}

/// An exploration draw's arm (gate-response v2 §2.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExploreArm {
    Explore,
    Control,
}

/// `instruction.kind` (gate-response v2 §2.2). Any other compact byte is unreadable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstructionKind {
    Delegate,
    Option,
    Escalate,
    Refuse,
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
    /// A `sym`: the table index, or `None` for an out-of-table string (`0xFF ‖ str`).
    fn sym(&mut self) -> Result<Option<u8>, AnswerBindingError> {
        let i = self.u8()?;
        if i == 0xFF {
            self.text()?;
            return Ok(None);
        }
        Ok(Some(i))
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
    let automate = w.u8()? == 0; // action: 0 automate
    if bit(1) {
        w.text()?; // outcome
    }
    if bit(2) {
        w.sym()?; // route_reason
    }
    if bit(3) && w.u8()? == 2 {
        w.sym()?; // path: interim rule
    }
    let instruction = match w.u8()? {
        0 => InstructionKind::Delegate,
        1 => InstructionKind::Option,
        2 => InstructionKind::Escalate,
        3 => InstructionKind::Refuse,
        _ => return Err(Bad),
    };
    if bit(11) {
        w.text()?; // instruction.option
    }
    let by_exploration = w.sym()? == Some(1); // authority: AUTHORITIES[1] = exploration
    w.sym()?; // status
    let explore_arm = if bit(4) {
        let arm = match w.u8()? {
            0 => ExploreArm::Explore,
            1 => ExploreArm::Control,
            _ => return Err(Bad),
        };
        w.take(2)?; // propensity_bp
        w.text()?; // experiment_id
        Some(arm)
    } else {
        None
    };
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
        explore: explore_arm.is_some(),
        explore_arm,
        revealed_draw: automate && by_exploration && explore_arm == Some(ExploreArm::Explore),
        by_exploration,
        instruction,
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

/// Why a seal kind or `unit_ref` disagrees with the record and its answer (L1-rt-P2 P5a; person-decision.v1).
/// [`Self::rule`] is the spec's rule name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealKindError {
    EmptyAction,
    PreparedWithAction,
    PreparedNotDrawn,
    PreparedWithUnitRef,
    RefusedWithoutExplore,
    DisagreesWithExplore,
    UnitRefSelf,
    UnitRefTenant,
    UnitRefMismatch,
    PersonDecidedNotEscalate,
    PersonDecidedWithExplore,
    PersonDecidedWithUnitRef,
    AnswerOnEscalate,
}

impl SealKindError {
    pub fn rule(self) -> &'static str {
        match self {
            Self::EmptyAction => "seal_empty_action",
            Self::PreparedWithAction => "seal_prepared_with_action",
            Self::PreparedNotDrawn => "seal_prepared_not_drawn",
            Self::PreparedWithUnitRef => "seal_prepared_with_unit_ref",
            Self::RefusedWithoutExplore => "seal_refused_without_explore",
            Self::DisagreesWithExplore => "seal_disagrees_with_explore",
            Self::UnitRefSelf => "seal_unit_ref_self",
            Self::UnitRefTenant => "seal_unit_ref_tenant",
            Self::UnitRefMismatch => "seal_unit_ref_mismatch",
            Self::PersonDecidedNotEscalate => "seal_person_decided_not_escalate",
            Self::PersonDecidedWithExplore => "seal_person_decided_with_explore",
            Self::PersonDecidedWithUnitRef => "gate_v3_person_decided_unit_ref",
            Self::AnswerOnEscalate => "seal_answer_on_escalate",
        }
    }
}

impl std::fmt::Display for SealKindError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(self.rule())
    }
}

/// The reader's cross-check of a Gate seal kind against its record and answer, in the runtime's order:
/// only `explore_prepared` has an empty action (over a revealed draw, without a `unit_ref`);
/// `person_decided` needs an `escalate` instruction, no `explore` and no `unit_ref`; `answer` refuses an
/// `escalate` instruction; `explore_refused` needs `explore` and `gate_disagrees` needs it absent; a
/// `unit_ref` is another record of the same tenant whose SHA-256 is a `decision_id` unit's digest.
pub fn check_seal_kind(
    kind: SealKind,
    record_id: &DecisionIdV2,
    unit_ref: Option<&DecisionIdV2>,
    sealed_action: &str,
    answer: &AnswerFacts,
) -> Result<(), SealKindError> {
    use SealKindError as E;
    match (kind, sealed_action.is_empty()) {
        (SealKind::PersonDecided, true) => return Err(E::EmptyAction),
        (SealKind::PersonDecided, false) => {
            if answer.instruction != InstructionKind::Escalate {
                return Err(E::PersonDecidedNotEscalate);
            }
            // By either sign: the arm, or the authority alone. No person decides a drawn case.
            if answer.explore_arm.is_some() || answer.by_exploration {
                return Err(E::PersonDecidedWithExplore);
            }
            if unit_ref.is_some() {
                return Err(E::PersonDecidedWithUnitRef);
            }
        }
        // Kind 7 has no answer to compare with: `crate::person` reads it.
        (SealKind::PersonDecidedInOutage, _) => return Err(E::PersonDecidedNotEscalate),
        (SealKind::Answer, false) if answer.instruction == InstructionKind::Escalate => {
            return Err(E::AnswerOnEscalate)
        }
        (SealKind::ExplorePrepared, false) => return Err(E::PreparedWithAction),
        (SealKind::ExplorePrepared, true) => {
            if !answer.revealed_draw {
                return Err(E::PreparedNotDrawn);
            }
            if unit_ref.is_some() {
                return Err(E::PreparedWithUnitRef);
            }
        }
        (_, true) => return Err(E::EmptyAction),
        (SealKind::ExploreRefused, false) if answer.explore_arm.is_none() => {
            return Err(E::RefusedWithoutExplore)
        }
        (SealKind::GateDisagrees, false) if answer.explore_arm.is_some() => {
            return Err(E::DisagreesWithExplore)
        }
        _ => {}
    }
    if let Some(r) = unit_ref {
        if r == record_id {
            return Err(E::UnitRefSelf);
        }
        if r.tenant() != record_id.tenant() {
            return Err(E::UnitRefTenant);
        }
        if let AnswerUnit::DecisionId { digest } = &answer.unit {
            let d: [u8; 32] = Sha256::digest(r.to_string().as_bytes()).into();
            if d != *digest {
                return Err(E::UnitRefMismatch);
            }
        }
    }
    Ok(())
}

/// [`check_seal_kind`] over a sealed record that no person decided: `crate::person` owns that kind. A body
/// without a kind, an answer that does not read, or a record whose decision id is unknown or not v2 leaves
/// nothing to cross-check, as in the SDKs.
pub fn check_record_seal_kind(
    gate: Option<&GateSealBody>,
    decision_id: Option<&str>,
    sealed_action: &str,
) -> Result<(), SealKindError> {
    let Some(gate) = gate else { return Ok(()) };
    let Some(kind) = gate.seal_kind().filter(|k| *k != SealKind::PersonDecided) else {
        return Ok(());
    };
    let Some(record) = decision_id.and_then(|d| DecisionIdV2::parse(d).ok()) else {
        return Ok(());
    };
    match facts_of(gate) {
        Some(answer) => check_seal_kind(kind, &record, gate.unit_ref(), sealed_action, &answer),
        None => Ok(()),
    }
}

/// The answer facts a Gate seal body carries: its block is tag `0x02` with a compact answer that walks.
/// `None` for an unavailable seal, any other tag, or an unreadable answer.
pub fn facts_of(gate: &GateSealBody) -> Option<AnswerFacts> {
    let (tag, payload) = gate.block()?;
    let compact = sealable_answer(tag, payload).ok()?;
    compact_answer_facts(compact).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "dec:acme:flow_1:l:019b0c4e-8f00-7abc-8def-0123456789ab";
    const OTHER: &str = "dec:acme:flow_1:l:019b0c4e-8f00-7abc-8def-0123456789ac";
    const FOREIGN: &str = "dec:beta:flow_1:l:019b0c4e-8f00-7abc-8def-0123456789ac";

    fn facts(arm: Option<ExploreArm>, revealed: bool, i: InstructionKind) -> AnswerFacts {
        AnswerFacts {
            inputs_hash: [0; 32],
            unit: AnswerUnit::DecisionId {
                digest: Sha256::digest(OTHER.as_bytes()).into(),
            },
            policy_digest: [0; 32],
            prepare_id: None,
            explore: arm.is_some(),
            explore_arm: arm,
            revealed_draw: revealed,
            by_exploration: revealed,
            instruction: i,
        }
    }

    #[test]
    fn every_seal_kind_rule() {
        use ExploreArm::{Control, Explore};
        use InstructionKind::{Delegate, Escalate};
        use SealKind as K;
        let id = DecisionIdV2::parse(ID).unwrap();
        let other = DecisionIdV2::parse(OTHER).unwrap();
        let foreign = DecisionIdV2::parse(FOREIGN).unwrap();
        let r = |k, u: Option<&DecisionIdV2>, a: &str, f: &AnswerFacts| {
            check_seal_kind(k, &id, u, a, f)
                .err()
                .map(SealKindError::rule)
        };
        let plain = facts(None, false, Delegate);
        let drawn = facts(Some(Explore), true, Delegate);
        let esc = facts(None, false, Escalate);
        assert_eq!(r(K::Answer, None, "a", &plain), None);
        assert_eq!(
            r(K::Answer, None, "a", &esc),
            Some("seal_answer_on_escalate")
        );
        assert_eq!(r(K::Answer, None, "", &plain), Some("seal_empty_action"));
        assert_eq!(r(K::ExplorePrepared, None, "", &drawn), None);
        assert_eq!(
            r(K::ExplorePrepared, None, "a", &drawn),
            Some("seal_prepared_with_action")
        );
        assert_eq!(
            r(K::ExplorePrepared, None, "", &plain),
            Some("seal_prepared_not_drawn")
        );
        assert_eq!(
            r(K::ExplorePrepared, Some(&other), "", &drawn),
            Some("seal_prepared_with_unit_ref")
        );
        assert_eq!(
            r(K::ExploreRefused, None, "a", &plain),
            Some("seal_refused_without_explore")
        );
        assert_eq!(
            r(K::GateDisagrees, None, "a", &drawn),
            Some("seal_disagrees_with_explore")
        );
        assert_eq!(r(K::PersonDecided, None, "a", &esc), None);
        assert_eq!(
            r(K::PersonDecided, None, "", &esc),
            Some("seal_empty_action")
        );
        assert_eq!(
            r(K::PersonDecided, None, "a", &plain),
            Some("seal_person_decided_not_escalate")
        );
        assert_eq!(
            r(
                K::PersonDecided,
                None,
                "a",
                &facts(Some(Control), false, Escalate)
            ),
            Some("seal_person_decided_with_explore")
        );
        assert_eq!(
            r(K::PersonDecided, Some(&other), "a", &esc),
            Some("gate_v3_person_decided_unit_ref")
        );
        assert_eq!(r(K::ExploreRefused, Some(&other), "a", &drawn), None);
        assert_eq!(
            r(K::ExploreRefused, Some(&id), "a", &drawn),
            Some("seal_unit_ref_self")
        );
        assert_eq!(
            r(K::ExploreRefused, Some(&foreign), "a", &drawn),
            Some("seal_unit_ref_tenant")
        );
        let mut wrong = drawn.clone();
        wrong.unit = AnswerUnit::DecisionId { digest: [7; 32] };
        assert_eq!(
            r(K::ExploreRefused, Some(&other), "a", &wrong),
            Some("seal_unit_ref_mismatch")
        );
    }
}
