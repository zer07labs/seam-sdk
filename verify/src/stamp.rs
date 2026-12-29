//! The contexts of a decision and the rights stamp among them (`contract/sealed-entry-v8/SPEC.md`, section
//! 9.1 of the shared contract; the examples are `conformance/v8/stamp-vectors.json`).
//!
//! A document sent with a decision is sealed by name only. Whoever holds the document can compare: the
//! answer says whether the decision names exactly these bytes, never whether the stamp is good.

use prost::Message;
use sha2::{Digest, Sha256};

/// The `doc_type` of a rights stamp.
pub const RIGHTS_STAMP: &str = "loop.rights_stamp.v1";

/// The name a decision seals for a document whose bytes came with the request.
pub fn context_name(document: &[u8]) -> String {
    let numbers: Vec<String> = document.iter().map(u8::to_string).collect();
    let json = format!("{{\"content\":[{}]}}", numbers.join(","));
    format!(
        "sha256:{}",
        crate::verify::hex(&Sha256::digest(json.as_bytes()))
    )
}

/// `context_digest` of a seal event over `(ctx_ref, fidelity, classification)`, in the order of the request,
/// for contexts whose bytes came with the request.
pub fn context_digest(contexts: &[(&str, &str, &str)]) -> [u8; 32] {
    fn put(out: &mut Vec<u8>, x: &[u8]) {
        out.extend_from_slice(&(x.len() as u32).to_le_bytes());
        out.extend_from_slice(x);
    }
    let mut m = Vec::new();
    put(&mut m, b"seam.audit.context-provenance.v4");
    m.extend_from_slice(&(contexts.len() as u32).to_le_bytes());
    for (name, fidelity, classification) in contexts {
        put(&mut m, name.as_bytes());
        put(&mut m, fidelity.as_bytes());
        put(&mut m, classification.as_bytes());
        // One version, the name itself, with the number 0; no sources; five fields that are absent.
        m.push(1);
        put(&mut m, name.as_bytes());
        put(&mut m, &[0; 4]);
        m.extend_from_slice(&[0; 4]);
        m.extend_from_slice(&[0; 5]);
    }
    Sha256::digest(&m).into()
}

#[derive(Clone, PartialEq, Message)]
struct SignedDocument {
    #[prost(bytes = "vec", tag = "1")]
    signed_bytes: Vec<u8>,
    #[prost(string, tag = "2")]
    doc_type: String,
    #[prost(string, tag = "3")]
    digest: String,
    #[prost(message, repeated, tag = "4")]
    signatures: Vec<DocumentSignature>,
}

#[derive(Clone, PartialEq, Message)]
struct DocumentSignature {
    #[prost(string, tag = "1")]
    key_id: String,
    #[prost(bytes = "vec", tag = "2")]
    signature: Vec<u8>,
}

/// What a reader says about the stamp of a decision. None of them changes whether the decision is verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StampState {
    /// This form does not list the contexts; the seal event covers them.
    LookElsewhere,
    /// The decision names exactly these bytes. Whether the stamp gives the right is not checked.
    SealedHere,
    /// The decision names its contexts, and this stamp is not one of them.
    NotInRecord,
    /// There are contexts, and no stamp was shown to compare with.
    NotShown,
    /// The decision has no context, so no stamp.
    None,
}

impl StampState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LookElsewhere => "look_elsewhere",
            Self::SealedHere => "sealed_here",
            Self::NotInRecord => "not_in_record",
            Self::NotShown => "not_shown",
            Self::None => "none",
        }
    }
}

/// Compare the names a decision seals (`None`: this form does not list them) with a shown stamp, given as
/// the exact bytes that were sent. What is no stamp is refused `not_a_stamp`, whatever the names are.
pub fn stamp_state(
    names: Option<&[String]>,
    stamp: Option<&[u8]>,
) -> Result<StampState, &'static str> {
    if let Some(bytes) = stamp {
        match SignedDocument::decode(bytes) {
            Ok(d) if d.doc_type == RIGHTS_STAMP => {}
            _ => return Err("not_a_stamp"),
        }
    }
    Ok(match (names, stamp) {
        (None, _) => StampState::LookElsewhere,
        (Some(names), Some(bytes)) if names.contains(&context_name(bytes)) => {
            StampState::SealedHere
        }
        (Some(_), Some(_)) => StampState::NotInRecord,
        (Some([]), None) => StampState::None,
        (Some(_), None) => StampState::NotShown,
    })
}
