//! Gate body v4 (`0x04`): a person decided while the model was out (seal kind 7). The page is
//! `contract/gate-v4/README.md` of the shared contract; the examples are `conformance/gate-v4/vectors.json`.
//!
//! ```text
//! gate_body (v4) = 0x04 ‖ 0x07 ‖ reason ‖ be64 outage_since_ms ‖ be64 given_up_at_ms
//!                ‖ be64 settings_confirmed_at_ms ‖ be64 terms_rev ‖ settings_digest[32] ‖ case_digest[32]
//!                ‖ expired_answer_digest[32] ‖ u8 n ‖ domain[n]
//! ```
//!
//! It has no answer of the model. That the model was out is what the sealing server states under its own
//! signature; a reader shows it as such, and never as `person_decided`.

/// The version byte leading a Gate body v4.
pub const GATE_BODY_V4: u8 = 0x04;

/// Why a Gate body v4 is refused. [`Self::rule`] is the page's name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateV4Refusal {
    CutOff,
    Version,
    SealKind,
    Reason,
    TimeOrder,
    DigestMissing,
    Domain,
    BytesLeftOver,
}

impl GateV4Refusal {
    pub fn rule(self) -> &'static str {
        match self {
            Self::CutOff => "cut_off",
            Self::Version => "gate_body_version",
            Self::SealKind => "seal_kind",
            Self::Reason => "reason",
            Self::TimeOrder => "time_order",
            Self::DigestMissing => "digest_missing",
            Self::Domain => "domain",
            Self::BytesLeftOver => "bytes_left_over",
        }
    }
}

impl std::fmt::Display for GateV4Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "Gate body v4 refused: {}", self.rule())
    }
}

/// One decoded Gate body v4: what the sealing server states of the outage, and the case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateBodyV4 {
    /// Why there is no answer ([`Self::reason_words`]).
    pub reason: u8,
    pub outage_since_ms: u64,
    pub given_up_at_ms: u64,
    pub settings_confirmed_at_ms: u64,
    pub terms_rev: u64,
    pub settings_digest: [u8; 32],
    /// What the person signed for, in the place of an answer's `inputs_hash`.
    pub case_digest: [u8; 32],
    /// The last signed answer about this case that ran out, if there was one.
    pub expired_answer_digest: Option<[u8; 32]>,
    pub domain: String,
}

impl GateBodyV4 {
    pub fn reason_words(&self) -> &'static str {
        match self.reason {
            1 => "no answer in time",
            2 => "no connection",
            3 => "a server error",
            5 => "calls paused after failures in a row",
            11 => "closed after a restore",
            _ => "the model is not available",
        }
    }
}

/// Decode a whole Gate body v4 (version byte included).
pub fn decode_gate_body_v4(body: &[u8]) -> Result<GateBodyV4, GateV4Refusal> {
    use GateV4Refusal as E;
    let mut rest = body;
    let mut take = |n: usize| -> Result<&[u8], E> {
        let (head, tail) = rest.split_at_checked(n).ok_or(E::CutOff)?;
        rest = tail;
        Ok(head)
    };
    let be64 = |b: &[u8]| u64::from_be_bytes(b.try_into().expect("8 bytes"));
    let digest = |b: &[u8]| -> [u8; 32] { b.try_into().expect("32 bytes") };
    if take(1)?[0] != GATE_BODY_V4 {
        return Err(E::Version);
    }
    match take(1)?[0] {
        7 => {}
        // The status byte of an older body that got the new number.
        1 | 2 => return Err(E::Version),
        _ => return Err(E::SealKind),
    }
    let reason = take(1)?[0];
    if !matches!(reason, 1 | 2 | 3 | 5 | 11 | 12) {
        return Err(E::Reason);
    }
    let outage_since_ms = be64(take(8)?);
    let given_up_at_ms = be64(take(8)?);
    let settings_confirmed_at_ms = be64(take(8)?);
    if given_up_at_ms < outage_since_ms || settings_confirmed_at_ms <= outage_since_ms {
        return Err(E::TimeOrder);
    }
    let terms_rev = be64(take(8)?);
    let settings_digest = digest(take(32)?);
    let case_digest = digest(take(32)?);
    let expired_answer_digest = Some(digest(take(32)?)).filter(|d| *d != [0; 32]);
    if settings_digest == [0; 32] || case_digest == [0; 32] {
        return Err(E::DigestMissing);
    }
    let n = usize::from(take(1)?[0]);
    if !(1..=128).contains(&n) {
        return Err(E::Domain);
    }
    let domain = take(n)?;
    let allowed = |b: &u8| b.is_ascii_alphanumeric() || b"._:-".contains(b);
    if !domain.iter().all(allowed) {
        return Err(E::Domain);
    }
    let domain = String::from_utf8(domain.to_vec()).map_err(|_| E::Domain)?;
    if !rest.is_empty() {
        return Err(E::BytesLeftOver);
    }
    Ok(GateBodyV4 {
        reason,
        outage_since_ms,
        given_up_at_ms,
        settings_confirmed_at_ms,
        terms_rev,
        settings_digest,
        case_digest,
        expired_answer_digest,
        domain,
    })
}
