//! Gate body v3 (`0x03`) and the Gate seal kinds (seam-runtime `docs/specs/seam-gate-block.v3.md`, L1-rt-P2;
//! pinned by `conformance/v7/gate_block_v3_vector.json`).
//!
//! ```text
//! gate_body (v3) = u8(0x03) ‖ u8(status = 1) ‖ be64(timeout_ms) ‖ u8(on_outage) ‖ be64(requested_at_ms)
//!                ‖ u8(seal_kind) ‖ u8(len) ‖ unit_ref[len] ‖ tag ‖ payload
//! ```
//!
//! A v3 body is the v2 answered prefix with version byte `0x03`, then the seal kind and an optional
//! `unit_ref` (a canonical decision id), then the unchanged opaque block. It is written only when the kind
//! is not `answer` or a `unit_ref` is set, so a plain answer stays a v2 body. Its digest is
//! `seam-gate-digest:v2` over the whole body ([`crate::gate::gate_digest_v2`]); a v2-only reader refuses the
//! version byte. [`GateSealBody`] is what a record's `0x05` trailer carries under record format v7.

use crate::gate::{
    decode_gate_body_v2, GateBodyV2, GateResultV2, GateV2Refusal, GATE_BLOCK_MAX_LEN,
};
use crate::gate_v4::{decode_gate_body_v4, GateBodyV4, GateV4Refusal, GATE_BODY_V4};
use crate::stage_b::{DecisionIdV2, DECISION_ID_V2_MAX};

/// The version byte leading a Gate body v3.
pub const GATE_BODY_V3: u8 = 0x03;

/// What a Gate seal records about the agent's action against the signed instruction. The byte is
/// numbered with `seam.api.v1` `SealStatus` (2, an unavailable seal, is not a kind).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SealKind {
    /// The sealed action meets the answer's instruction.
    Answer,
    /// An exploration draw whose sealed action does not meet its instruction.
    ExploreRefused,
    /// A revealed exploration draw sealed at Prepare; its action is empty.
    ExplorePrepared,
    /// An answer without a draw whose sealed action does not meet its instruction.
    GateDisagrees,
    /// A person decided a routed (`escalate`) case (`person-decision.v1.md`).
    PersonDecided,
    /// A person decided while the model was out: only in a Gate body v4 ([`crate::gate_v4`]).
    PersonDecidedInOutage,
}

impl SealKind {
    /// The wire byte.
    pub const fn byte(self) -> u8 {
        match self {
            Self::Answer => 1,
            Self::ExploreRefused => 3,
            Self::ExplorePrepared => 4,
            Self::GateDisagrees => 5,
            Self::PersonDecided => 6,
            Self::PersonDecidedInOutage => 7,
        }
    }

    /// The kind a byte names; `None` for 0, 2 and every unassigned value.
    pub const fn from_byte(b: u8) -> Option<Self> {
        match b {
            1 => Some(Self::Answer),
            3 => Some(Self::ExploreRefused),
            4 => Some(Self::ExplorePrepared),
            5 => Some(Self::GateDisagrees),
            6 => Some(Self::PersonDecided),
            7 => Some(Self::PersonDecidedInOutage),
            _ => None,
        }
    }

    /// The spec's lowercase word.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Answer => "answer",
            Self::ExploreRefused => "explore_refused",
            Self::ExplorePrepared => "explore_prepared",
            Self::GateDisagrees => "gate_disagrees",
            Self::PersonDecided => "person_decided",
            Self::PersonDecidedInOutage => "person_decided_in_outage",
        }
    }
}

/// Why a Gate body v3 is refused. [`Self::rule`] is the vector's name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateV3Refusal {
    UnknownVersion,
    StatusInvalid,
    OnOutageInvalid,
    SealKindInvalid,
    UnitRefInvalid,
    /// `answer` with no `unit_ref`: that seal is a v2 body.
    NotCanonical,
    PreparedWithUnitRef,
    PersonDecidedWithUnitRef,
    Truncated,
    /// The block: a reserved tag, an empty or an oversized payload (the v2 rule names).
    Block(GateV2Refusal),
}

impl GateV3Refusal {
    /// The spec's rule name.
    pub fn rule(self) -> &'static str {
        match self {
            Self::UnknownVersion => "gate_v3_unknown_version",
            Self::StatusInvalid => "gate_v3_status_invalid",
            Self::OnOutageInvalid => "gate_v3_on_outage_invalid",
            Self::SealKindInvalid => "gate_v3_seal_kind_invalid",
            Self::UnitRefInvalid => "gate_v3_unit_ref_invalid",
            Self::NotCanonical => "gate_v3_not_canonical",
            Self::PreparedWithUnitRef => "gate_v3_prepared_unit_ref",
            Self::PersonDecidedWithUnitRef => "gate_v3_person_decided_unit_ref",
            Self::Truncated => "gate_v3_truncated",
            Self::Block(e) => e.rule(),
        }
    }
}

impl std::fmt::Display for GateV3Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "Gate body v3 refused: {}", self.rule())
    }
}

/// One decoded Gate body v3.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateBodyV3 {
    pub timeout_ms: u64,
    /// `1` refuse_seal, `2` seal_gate_unavailable, `3` escalate ([`crate::gate::on_outage_word`]).
    pub on_outage: u8,
    pub requested_at_ms: u64,
    pub seal_kind: SealKind,
    /// The unit's first record, in canonical text.
    pub unit_ref: Option<DecisionIdV2>,
    /// The opaque block's tag (`>= 0x02`).
    pub tag: u8,
    /// The opaque block's payload (`1..=65536` bytes).
    pub payload: Vec<u8>,
}

/// Decode a whole Gate body v3 (version byte included), in the runtime's order: version, status, timeout,
/// on_outage, requested_at, seal_kind, `unit_ref` (canonical decision id), the kind/`unit_ref` shape, then
/// the block. Any overrun, including a missing block, is `gate_v3_truncated`.
pub fn decode_gate_body_v3(body: &[u8]) -> Result<GateBodyV3, GateV3Refusal> {
    let t = GateV3Refusal::Truncated;
    let byte = |at: usize| body.get(at).copied().ok_or(t);
    let be64 = |at: usize| -> Result<u64, GateV3Refusal> {
        let raw = body.get(at..at + 8).ok_or(t)?;
        Ok(u64::from_be_bytes(raw.try_into().expect("8 bytes")))
    };
    if byte(0)? != GATE_BODY_V3 {
        return Err(GateV3Refusal::UnknownVersion);
    }
    if byte(1)? != 1 {
        return Err(GateV3Refusal::StatusInvalid);
    }
    let timeout_ms = be64(2)?;
    let on_outage = byte(10)?;
    if !(1..=3).contains(&on_outage) {
        return Err(GateV3Refusal::OnOutageInvalid);
    }
    let requested_at_ms = be64(11)?;
    let seal_kind = SealKind::from_byte(byte(19)?)
        .filter(|k| *k != SealKind::PersonDecidedInOutage)
        .ok_or(GateV3Refusal::SealKindInvalid)?;
    let len = usize::from(byte(20)?);
    let mut p = 21;
    let unit_ref = if len == 0 {
        None
    } else {
        let raw = body.get(p..p + len).ok_or(t)?;
        p += len;
        Some(canonical_decision_id(raw)?)
    };
    match (seal_kind, &unit_ref) {
        (SealKind::Answer, None) => return Err(GateV3Refusal::NotCanonical),
        (SealKind::ExplorePrepared, Some(_)) => return Err(GateV3Refusal::PreparedWithUnitRef),
        (SealKind::PersonDecided, Some(_)) => return Err(GateV3Refusal::PersonDecidedWithUnitRef),
        _ => {}
    }
    let (&tag, payload) = body[p..].split_first().ok_or(t)?;
    if tag < 0x02 {
        return Err(GateV3Refusal::Block(GateV2Refusal::BlockTagReserved));
    }
    if payload.is_empty() {
        return Err(GateV3Refusal::Block(GateV2Refusal::BlockPayloadEmpty));
    }
    if payload.len() > GATE_BLOCK_MAX_LEN {
        return Err(GateV3Refusal::Block(GateV2Refusal::BlockPayloadTooLong));
    }
    Ok(GateBodyV3 {
        timeout_ms,
        on_outage,
        requested_at_ms,
        seal_kind,
        unit_ref,
        tag,
        payload: payload.to_vec(),
    })
}

/// A `unit_ref` is a decision id in its canonical text: parsing and printing it gives the same bytes.
fn canonical_decision_id(raw: &[u8]) -> Result<DecisionIdV2, GateV3Refusal> {
    let bad = GateV3Refusal::UnitRefInvalid;
    if raw.len() > DECISION_ID_V2_MAX {
        return Err(bad);
    }
    let s = std::str::from_utf8(raw).map_err(|_| bad)?;
    let id = DecisionIdV2::parse(s).map_err(|_| bad)?;
    if id.to_string() != s {
        return Err(bad);
    }
    Ok(id)
}

/// The Gate body a record's `0x05` trailer seals: v2, v3 when the seal needs a kind or a `unit_ref`, or v4
/// when a person decided while the model was out (under digest v8 only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateSealBody {
    V2(GateBodyV2),
    V3(GateBodyV3),
    V4(GateBodyV4),
}

/// Why a Gate seal body is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateSealBodyRefusal {
    /// Empty, or a first byte that is not `0x02`, `0x03` or `0x04`.
    UnknownVersion,
    V2(GateV2Refusal),
    V3(GateV3Refusal),
    V4(GateV4Refusal),
}

impl GateSealBodyRefusal {
    /// The spec's rule name.
    pub fn rule(self) -> &'static str {
        match self {
            Self::UnknownVersion => "gate_seal_body_unknown_version",
            Self::V2(e) => e.rule(),
            Self::V3(e) => e.rule(),
            Self::V4(e) => e.rule(),
        }
    }
}

impl std::fmt::Display for GateSealBodyRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "Gate seal body refused: {}", self.rule())
    }
}

impl GateSealBody {
    /// Decode by the version byte.
    pub fn decode(body: &[u8]) -> Result<Self, GateSealBodyRefusal> {
        match body.first() {
            Some(&crate::gate::GATE_BODY_V2) => decode_gate_body_v2(body)
                .map(Self::V2)
                .map_err(GateSealBodyRefusal::V2),
            Some(&GATE_BODY_V3) => decode_gate_body_v3(body)
                .map(Self::V3)
                .map_err(GateSealBodyRefusal::V3),
            Some(&GATE_BODY_V4) => decode_gate_body_v4(body)
                .map(Self::V4)
                .map_err(|e| match e {
                    // An older body with the new number in front.
                    GateV4Refusal::Version => GateSealBodyRefusal::UnknownVersion,
                    e => GateSealBodyRefusal::V4(e),
                }),
            _ => Err(GateSealBodyRefusal::UnknownVersion),
        }
    }

    /// The seal kind: `answer` for an answered v2 body, `None` for an unavailable one.
    pub fn seal_kind(&self) -> Option<SealKind> {
        match self {
            Self::V2(GateBodyV2 {
                result: GateResultV2::Answered { .. },
                ..
            }) => Some(SealKind::Answer),
            Self::V2(_) => None,
            Self::V3(b) => Some(b.seal_kind),
            Self::V4(_) => Some(SealKind::PersonDecidedInOutage),
        }
    }

    /// The unit's first record, when the seal names one.
    pub fn unit_ref(&self) -> Option<&DecisionIdV2> {
        match self {
            Self::V2(_) | Self::V4(_) => None,
            Self::V3(b) => b.unit_ref.as_ref(),
        }
    }

    /// The answer block `(tag, payload)`, when the seal carries one.
    pub fn block(&self) -> Option<(u8, &[u8])> {
        match self {
            Self::V2(GateBodyV2 {
                result: GateResultV2::Answered { tag, payload },
                ..
            }) => Some((*tag, payload)),
            Self::V2(_) | Self::V4(_) => None,
            Self::V3(b) => Some((b.tag, &b.payload)),
        }
    }

    /// The Gate body v4 this is, or `None` for an older body.
    pub fn v4(&self) -> Option<&GateBodyV4> {
        match self {
            Self::V4(b) => Some(b),
            Self::V2(_) | Self::V3(_) => None,
        }
    }

    /// The Gate body v2 this is, or `None` for another one.
    pub fn v2(&self) -> Option<&GateBodyV2> {
        match self {
            Self::V2(b) => Some(b),
            Self::V3(_) | Self::V4(_) => None,
        }
    }

    /// The body's `on_outage` byte; a v4 body has none.
    pub fn on_outage(&self) -> Option<u8> {
        match self {
            Self::V2(b) => Some(b.on_outage),
            Self::V3(b) => Some(b.on_outage),
            Self::V4(_) => None,
        }
    }

    /// The body's `requested_at_ms`; a v4 body has none.
    pub fn requested_at_ms(&self) -> Option<u64> {
        match self {
            Self::V2(b) => Some(b.requested_at_ms),
            Self::V3(b) => Some(b.requested_at_ms),
            Self::V4(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "dec:acme:flow_1:l:019b0c4e-8f00-7abc-8def-0123456789ab";

    fn body(kind: u8, unit_ref: &[u8], block: &[u8]) -> Vec<u8> {
        let mut b = vec![GATE_BODY_V3, 1];
        b.extend_from_slice(&800u64.to_be_bytes());
        b.push(1);
        b.extend_from_slice(&7u64.to_be_bytes());
        b.push(kind);
        b.push(unit_ref.len() as u8);
        b.extend_from_slice(unit_ref);
        b.extend_from_slice(block);
        b
    }

    #[test]
    fn kinds_round_trip_and_two_is_not_a_kind() {
        for b in [1, 3, 4, 5, 6, 7] {
            assert_eq!(SealKind::from_byte(b).unwrap().byte(), b);
        }
        for b in [0, 2, 8, 255] {
            assert_eq!(SealKind::from_byte(b), None);
        }
    }

    #[test]
    fn shapes() {
        let ok = decode_gate_body_v3(&body(5, ID.as_bytes(), &[2, 9])).unwrap();
        assert_eq!(ok.unit_ref.unwrap().to_string(), ID);
        let r = |b: Vec<u8>| decode_gate_body_v3(&b).unwrap_err().rule();
        assert_eq!(r(body(1, b"", &[2, 9])), "gate_v3_not_canonical");
        assert_eq!(
            r(body(4, ID.as_bytes(), &[2, 9])),
            "gate_v3_prepared_unit_ref"
        );
        assert_eq!(
            r(body(6, ID.as_bytes(), &[2, 9])),
            "gate_v3_person_decided_unit_ref"
        );
        // Kind 7 is only in a body v4.
        assert_eq!(r(body(7, b"", &[2, 9])), "gate_v3_seal_kind_invalid");
        assert_eq!(r(body(6, b"", &[])), "gate_v3_truncated");
        assert_eq!(r(body(6, b"", &[1, 9])), "gate_block_tag_reserved");
        assert_eq!(r(body(6, b"", &[2])), "gate_block_payload_empty");
        assert_eq!(
            GateSealBody::decode(&[]).unwrap_err().rule(),
            "gate_seal_body_unknown_version"
        );
        let g = GateSealBody::decode(&body(6, b"", &[2, 9])).unwrap();
        assert_eq!(g.seal_kind(), Some(SealKind::PersonDecided));
        assert_eq!(g.block(), Some((2, &[9u8][..])));
    }
}
