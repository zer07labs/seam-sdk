//! Who took part in a decision and who sent each message: a record's `0x0B` trailer. The page is
//! `contract/sealed-entry-v8/SPEC.md` 4.3 of the shared contract; the examples are
//! `conformance/v8/took-part-vectors.json`.
//!
//! **Not signed.** No digest covers this trailer: a record whose names were changed or cut out still verifies.
//! Never show the names as signed, and never decide by them who approved something: that is in the
//! explanation, which is signed. An export does not have the trailer; no trailer means "not kept", never
//! "nobody took part".

use crate::record_v7::{uvarint_get, v_bytes};

/// The version byte leading the body.
const TOOK_PART_V1: u8 = 0x01;

/// One decoded body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TookPart {
    /// In the order of the record's list. A name may stand there twice.
    pub participants: Vec<String>,
    /// Of each accepted message, message 0 first: its sender's position in `participants`.
    sent_by: Vec<usize>,
    pub schema_version: u32,
    pub non_promotable: bool,
    pub policy_rules_digest: Option<[u8; 32]>,
}

/// Why a body is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TookPartError {
    /// A version this reader does not know: the field is as unknown as another marker.
    Version,
    Malformed,
}

impl TookPart {
    /// Decode a whole body, version byte included.
    pub fn decode(body: &[u8]) -> Result<Self, TookPartError> {
        let (&version, rest) = body.split_first().ok_or(TookPartError::Malformed)?;
        if version != TOOK_PART_V1 {
            return Err(TookPartError::Version);
        }
        Self::fields(rest).ok_or(TookPartError::Malformed)
    }

    fn fields(b: &[u8]) -> Option<Self> {
        let p = &mut 0usize;
        // Both lists are bounded by the input, not by the claimed count: each step reads a byte or fails.
        let mut participants = Vec::new();
        for _ in 0..uvarint_get(b, p)? {
            participants.push(std::str::from_utf8(v_bytes(b, p)?).ok()?.to_owned());
        }
        let mut sent_by = Vec::new();
        for _ in 0..uvarint_get(b, p)? {
            let at = usize::try_from(uvarint_get(b, p)?).ok()?;
            sent_by.push(at);
            participants.get(at)?;
        }
        let schema_version = u32::try_from(uvarint_get(b, p)?).ok()?;
        let (flags, rest) = b.get(*p..)?.split_first_chunk::<2>()?;
        let non_promotable = match flags[0] {
            0 => false,
            1 => true,
            _ => return None,
        };
        let policy_rules_digest = match (flags[1], rest) {
            (0, []) => None,
            (1, digest) => Some(digest.try_into().ok()?),
            _ => return None,
        };
        Some(Self {
            participants,
            sent_by,
            schema_version,
            non_promotable,
            policy_rules_digest,
        })
    }

    /// The sender of each accepted message, message 0 first.
    pub fn senders(&self) -> impl ExactSizeIterator<Item = &str> {
        self.sent_by
            .iter()
            .map(|&at| self.participants[at].as_str())
    }
}
