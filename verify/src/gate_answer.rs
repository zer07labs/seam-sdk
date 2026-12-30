//! What a sealed record's Gate block says: which answer may be read, the facts of it that a record's own rules
//! need, and those rules ([`check_seal_kind`], seam-gate-block.v3).
//!
//! Only decision-api's answer v4 is read, under block tag `0x04`, and only its form is checked here
//! (`compact_tag` and `compact_form` of [`crate::gate_answer_v4`]). Its signature and its other rules are
//! [`crate::gate_answer_v4::read_compact_gate_answer_v4`]'s, and `seam-verify` says so: `gate_v2` is
//! `bound_not_inspected`. An older answer can't be read. That alone does not refuse a record, but its seal kind
//! was then not checked against the answer, which [`gate_answer_word`] tells.
//!
//! The record path reaches [`check_seal_kind`] through the person route rule (`crate::person`) for a person's
//! decision and [`check_record_seal_kind`] for every other kind.

use sha2::{Digest, Sha256};

use crate::gate_answer_v4::{compact_form, GATE_COMPACT_PREFIX_V4};
use crate::gate_v3::{GateSealBody, SealKind};
use crate::stage_b::DecisionIdV2;

/// Tag `0x04`: the payload is the compact form of decision-api's answer v4.
pub const GATE_BLOCK_TAG_DECISION_API_V4: u8 = 0x04;
/// Tag `0xFF`: test and fixture blocks only.
pub const GATE_BLOCK_TAG_TEST: u8 = 0xFF;

/// Why no answer is read from a block. [`Self::rule`] is the name in every SDK.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealableBlockError {
    /// `0x02` and `0x03`: older answers, which nobody reads any more.
    TagRetired,
    /// Any other tag.
    TagUnassigned,
    /// `0xFF`.
    TagTest,
    /// Tag `0x04` whose payload does not start `0xD2 0x04`.
    CompactPrefix,
}

impl SealableBlockError {
    pub fn rule(self) -> &'static str {
        match self {
            Self::TagRetired => "gate_block_tag_retired",
            Self::TagUnassigned => "gate_block_tag_unassigned",
            Self::TagTest => "gate_block_tag_test",
            Self::CompactPrefix => "gate_block_tag04_prefix",
        }
    }
}

/// The tag rule over an answered block's `tag` and `payload` (as [`crate::gate::decode_gate_body_v2`]
/// returns them): the compact answer of a tag-`0x04` block that starts `0xD2 0x04`, else refused.
pub fn sealable_answer(tag: u8, payload: &[u8]) -> Result<&[u8], SealableBlockError> {
    match tag {
        GATE_BLOCK_TAG_DECISION_API_V4 if payload.starts_with(&GATE_COMPACT_PREFIX_V4) => {
            Ok(payload)
        }
        GATE_BLOCK_TAG_DECISION_API_V4 => Err(SealableBlockError::CompactPrefix),
        0x02 | 0x03 => Err(SealableBlockError::TagRetired),
        GATE_BLOCK_TAG_TEST => Err(SealableBlockError::TagTest),
        _ => Err(SealableBlockError::TagUnassigned),
    }
}

/// The unit an answer names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnswerUnit {
    DecisionId { digest: [u8; 32] },
    BusinessEvent { digest: [u8; 32], key_id: String },
}

/// The facts of an answer that a record's own rules, or a reader of the record, need.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnswerFacts {
    pub inputs_hash: [u8; 32],
    pub unit: AnswerUnit,
    pub policy_digest: [u8; 32],
    pub prepare_id: Option<String>,
    /// `explore` is present: `explore_arm.is_some()`.
    pub explore: bool,
    /// `explore.arm`, or `None` when `explore` is absent.
    pub explore_arm: Option<ExploreArm>,
    /// A revealed draw: action `automate`, path `explore` and `explore.arm` = `explore`.
    pub revealed_draw: bool,
    /// The answer's authority is `exploration`, whether or not `explore` is present.
    pub by_exploration: bool,
    /// The signed `instruction.kind`.
    pub instruction: InstructionKind,
}

/// An exploration draw's arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExploreArm {
    Explore,
    Control,
}

/// `instruction.kind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstructionKind {
    Delegate,
    Option,
    Escalate,
    Refuse,
}

/// The bytes are not the compact form of an answer v4 (`answer_unreadable`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnswerUnreadable;

impl AnswerUnreadable {
    pub fn rule(self) -> &'static str {
        "answer_unreadable"
    }
}

impl std::fmt::Display for AnswerUnreadable {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(self.rule())
    }
}

/// The facts of a compact answer whose form is right. **It does not say that the answer is decision-api's or may
/// be used:** that is [`crate::gate_answer_v4::read_compact_gate_answer_v4`]'s to say.
pub fn compact_answer_facts(bytes: &[u8]) -> Result<AnswerFacts, AnswerUnreadable> {
    let a = compact_form(bytes).map_err(|_| AnswerUnreadable)?;
    let text = |at: &str| a.pointer(at).and_then(|v| v.as_str());
    let hash = |at: &str| {
        let h = text(at)?;
        let raw = crate::proof::hex_decode(h.strip_prefix("sha256:").unwrap_or(h))?;
        <[u8; 32]>::try_from(raw).ok()
    };
    let explore_arm = match text("/explore/arm") {
        Some("explore") => Some(ExploreArm::Explore),
        Some(_) => Some(ExploreArm::Control),
        None => None,
    };
    let read = || {
        let digest = hash("/unit/digest")?;
        Some(AnswerFacts {
            inputs_hash: hash("/inputs_hash")?,
            unit: match text("/unit/unit_key_id") {
                Some(key_id) => AnswerUnit::BusinessEvent {
                    digest,
                    key_id: key_id.to_owned(),
                },
                None => AnswerUnit::DecisionId { digest },
            },
            policy_digest: hash("/policy_digest")?,
            prepare_id: text("/prepare_id").map(str::to_owned),
            explore: explore_arm.is_some(),
            explore_arm,
            revealed_draw: text("/action") == Some("automate")
                && text("/path") == Some("explore")
                && explore_arm == Some(ExploreArm::Explore),
            by_exploration: text("/instruction/authority") == Some("exploration"),
            instruction: match text("/instruction/kind")? {
                "delegate" => InstructionKind::Delegate,
                "option" => InstructionKind::Option,
                "escalate" => InstructionKind::Escalate,
                _ => InstructionKind::Refuse,
            },
        })
    };
    read().ok_or(AnswerUnreadable)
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
/// `unit_ref` is another record of the same tenant whose SHA-256 is a `decision_id` unit's digest. Without a
/// `record_id` only the two rules that compare `unit_ref` with it are left out.
pub fn check_seal_kind(
    kind: SealKind,
    record_id: Option<&DecisionIdV2>,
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
        if let Some(record_id) = record_id {
            if r == record_id {
                return Err(E::UnitRefSelf);
            }
            if r.tenant() != record_id.tenant() {
                return Err(E::UnitRefTenant);
            }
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
/// without a kind or an answer that does not read leaves nothing to cross-check, as in the SDKs. A decision id that
/// is unknown or not v2 leaves out only the rules that compare with it.
pub fn check_record_seal_kind(
    gate: Option<&GateSealBody>,
    decision_id: Option<&str>,
    sealed_action: &str,
) -> Result<(), SealKindError> {
    let Some(gate) = gate else { return Ok(()) };
    let Some(kind) = gate.seal_kind().filter(|k| *k != SealKind::PersonDecided) else {
        return Ok(());
    };
    let record = decision_id.and_then(|d| DecisionIdV2::parse(d).ok());
    match facts_of(gate) {
        Some(answer) => check_seal_kind(
            kind,
            record.as_ref(),
            gate.unit_ref(),
            sealed_action,
            &answer,
        ),
        None => Ok(()),
    }
}

/// The facts of the answer in a Gate seal body; `None` for a body without an answer, or with one that can't be
/// read ([`gate_answer_word`] tells the two apart).
pub fn facts_of(gate: &GateSealBody) -> Option<AnswerFacts> {
    let (tag, payload) = gate.block()?;
    let compact = sealable_answer(tag, payload).ok()?;
    compact_answer_facts(compact).ok()
}

/// `read` or `not_read` for a Gate body with an answer, else `None`. After `not_read` nothing has compared the
/// seal kind with the answer. `read` says that the answer's form is right, not that its signature was checked.
pub fn gate_answer_word(gate: Option<&GateSealBody>) -> Option<&'static str> {
    let gate = gate.filter(|g| g.block().is_some())?;
    Some(if facts_of(gate).is_some() {
        "read"
    } else {
        "not_read"
    })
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
            check_seal_kind(k, Some(&id), u, a, f)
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
