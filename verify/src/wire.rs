//! The `seam-event.v1` wire format — **only the fields verification needs**.
//!
//! Transcribed from the published spec (`docs/seam-event.v1.md`) and the published schema
//! (`proto/seam/event/v1/seam_event.proto`). Nothing here is imported from Seam; the tags are read off
//! the spec, which is the point.
//!
//! Protobuf ignores fields it does not know, so this decodes a full `SeamEvent` while declaring only the
//! tags that bear on the chain. A verifier has no business decoding a decision's payload — it verifies a
//! hash chain, and the less of the message it needs to understand, the less there is to get wrong.

use prost::Message;
use serde::Deserialize;

/// The envelope, verification-relevant tags only.
#[derive(Clone, PartialEq, Message)]
pub struct SeamEventPb {
    #[prost(string, tag = "1")]
    pub schema_version: String,
    #[prost(string, tag = "2")]
    pub event_id: String,
    // Tag 3 is RESERVED: it was the outbox `seq`, deleted in seam-runtime#2821 (1a98cc4e0). An event's
    // position is `chain_locator` (tag 34); a stray tag 3 is an unknown field, ignored and outside identity.
    /// tag 4 — part of the event's IDENTITY. Two chain anchors over a quiet stream differ *only* here;
    /// drop it from the canonical form and they collapse into one "duplicate", discarding evidence.
    #[prost(uint64, tag = "4")]
    pub occurred_at: u64,
    /// tags 5/6 — part of the event's IDENTITY (like `occurred_at`): two otherwise-identical events in
    /// different tenants/namespaces are different events, and must not dedup into one.
    #[prost(string, tag = "5")]
    pub tenant: String,
    #[prost(string, tag = "6")]
    pub namespace: String,
    /// tag 7 — the envelope classification label. Outside every digest, but bound under `--issuer`: an
    /// `AUDIT_ENTRY`'s label must be the one its action fixes (spec (b′); see `entry.rs`). Identity too,
    /// so two chained copies differing only here are an impostor, not a duplicate.
    #[prost(string, tag = "7")]
    pub classification: String,
    #[prost(string, tag = "8")]
    pub kind: String,
    /// tag 9 — the envelope session. Inside an `AUDIT_ENTRY`'s preimage (absent and `""` frame alike),
    /// and part of the event's identity.
    #[prost(string, optional, tag = "9")]
    pub session_id: Option<String>,
    /// tag 12 — the head this event extends.
    #[prost(bytes = "vec", tag = "12")]
    pub prev_checksum: Vec<u8>,
    /// tag 13 — the `DECISION_SEALED` payload. Read ONLY under `--issuer` (design-a, Phase 4), to
    /// recompute the record's digest-v4 from its structural columns and catch a payload rewrite. A verifier
    /// otherwise has no business decoding a decision's payload — this is the deliberate, `--issuer`-gated
    /// widening the plan prices.
    #[prost(message, optional, tag = "13")]
    pub payload: Option<DecisionSealedPb>,
    /// tags 14/15 — the ADVISORY `LEARNING_DECISION` / `LEARNING_OUTCOME` payloads. **Presence only**:
    /// declared as opaque `bytes`, which share wire type 2 with a message, so prost reads "was the slot
    /// on the wire" without this crate modelling a single field of them. Presence is the whole of what
    /// verification needs (spec §Ordering & integrity, "payload binds to kind": "each payload field
    /// belongs to exactly one kind, so an event carries only its own kind's payload, and a known kind
    /// carries it"). The bytes themselves are never read; see [`PayloadPresence`].
    #[prost(bytes = "vec", optional, tag = "14")]
    pub learning_decision: Option<Vec<u8>>,
    #[prost(bytes = "vec", optional, tag = "15")]
    pub learning_outcome: Option<Vec<u8>>,
    /// tag 16 — an `AUDIT_ENTRY`. We need only its `action`, to spot the off-chain `chain_anchor`.
    #[prost(message, optional, tag = "16")]
    pub audit_entry: Option<AuditEntryPb>,
    /// tag 17 — the ADVISORY `BUDGET_BREACH` payload. Presence only, exactly as tags 14/15.
    #[prost(bytes = "vec", optional, tag = "17")]
    pub budget_breach: Option<Vec<u8>>,
    /// tag 18 — the signed erasure certificate.
    #[prost(message, optional, tag = "18")]
    pub erasure_certificate: Option<ErasureCertificatePb>,
    /// tag 19 — this entry's own digest. **Absent ⇒ not a chain link.**
    #[prost(bytes = "vec", optional, tag = "19")]
    pub digest: Option<Vec<u8>>,
    /// tag 20 — the head this entry produces, `= H(prev_checksum ‖ digest)`.
    #[prost(bytes = "vec", optional, tag = "20")]
    pub checksum: Option<Vec<u8>>,
    /// tag 21 — the ADVISORY `SESSION_LIFECYCLE` payload. Presence only, exactly as tags 14/15.
    #[prost(bytes = "vec", optional, tag = "21")]
    pub session_lifecycle: Option<Vec<u8>>,
    /// tag 22 — the issuer-signed `(len, head)` (A14). Present on a `CHAIN_HEAD_ATTESTATION`, which is
    /// itself chained (it carries digest/checksum like any link) AND additionally verified under `--issuer`.
    #[prost(message, optional, tag = "22")]
    pub chain_head_attestation: Option<ChainHeadAttestationPb>,
    /// tag 23 — the ADVISORY `AUTHORIZE_EVALUATED` payload (spec §AUTHORIZE_EVALUATED). Not chained: the
    /// authorize path seals nothing, so this row is the only trace the call happened. Decoded (not skipped)
    /// so the payload is part of the event's canonical identity across both transports.
    #[prost(message, optional, tag = "23")]
    pub authorize_evaluated: Option<AuthorizeEvaluatedPb>,
    // Tag 24 is RESERVED: it was the advisory `POLICY_DENIED` payload, retired in Authorize D3
    // (seam-runtime#2073). A commit-time policy refusal is one chained `AUDIT_ENTRY` (`commit.policy_deny`,
    // `seam.audit.denial.v1`), verified like every other entry.
    /// tag 26 — the ADVISORY `EVENT_REDRIVEN` wrapper. Presence only, exactly as tags 14/15: the
    /// re-driven row's bytes inside it are never decoded here (see `EVENT_REDRIVEN` in
    /// [`ADVISORY_KINDS`]).
    #[prost(bytes = "vec", optional, tag = "26")]
    pub event_redriven: Option<Vec<u8>>,
    // Tag 25 is RESERVED: it was the per-tenant outbox counter `tenant_seq`, deleted in seam-runtime#2821.
    /// tag 27 — the delivery stream the event was appended to (k8s P7, spec §stream). UNSEALED, so it is
    /// never verified here; decoded because it is canonical identity. Plain
    /// proto3 `string`: empty and absent are one value, which is what an event written before the
    /// field carries.
    #[prost(string, tag = "27")]
    pub stream_id: String,
    /// tag 28 — flow attribution (Flows W1, spec §Flow attribution). UNSEALED, and deliberately **not**
    /// part of the event's canonical identity ([`Event::with_identity`] leaves it out), unlike tag 27: a restamp after a flow revision must not turn every redriven chained event into a
    /// "forgery". Two copies differing only here dedup into one and raise `FLOW_REF_CONFLICT`
    /// ([`crate::verify::dedup_with_warnings`]), a warning.
    #[prost(message, optional, tag = "28")]
    pub flow_ref: Option<FlowRefPb>,
    // Tag 29 is RESERVED: it was `chain` (`ChainRef`, the W4 chain position with no stripe), deleted at T2
    // (seam-runtime#2821). `chain_locator` (tag 34) is the only chain position on the wire.
    /// tag 30 — the `CHAIN_MANIFEST` payload (`chain_bundle` v2). Decoded so a manifest is REFUSED by its
    /// payload as well as by its kind ([`crate::verify::refuse_old_chain_signing`]): the old chain signing
    /// is deleted (seam-runtime#2817) and this build verifies no manifest event. The format itself stays
    /// modelled ([`crate::manifest`]) for the published vectors.
    #[prost(message, optional, tag = "30")]
    pub chain_manifest: Option<ChainManifestPb>,
    /// tags 31-33 — S-3, this CHAINED event's place in its chain entry's Merkle batch
    /// ([`crate::merkle`], spec §Merkle batch link): `leaf_index` of `leaf_count` and the RFC 9162
    /// `inclusion_path`. UNSEALED, bound through `checksum`. Absent (`leaf_count` 0) on an advisory event
    /// and on a link below its chain's S-3 history boundary. Part of the identity.
    #[prost(uint32, tag = "31")]
    pub leaf_index: u32,
    #[prost(uint32, tag = "32")]
    pub leaf_count: u32,
    #[prost(bytes = "vec", repeated, tag = "33")]
    pub inclusion_path: Vec<Vec<u8>>,
    /// tag 34 — the Stage B position (SB-F1, spec §Stage B position): the chain `(tenant, flow_id, env,
    /// version, stripe)` and the entry's `flow_seq` in it. It replaced `seq` (tag 3), `tenant_seq` (tag 25)
    /// and `chain` (tag 29), deleted at T2. UNSEALED on the event (bound by the Stage B chain link), and
    /// part of the identity (with `event_id`, the dedup identity): two copies at different positions are
    /// two claims, not one event relabelled. Written only on a port-sealed `DECISION_SEALED`; checked by
    /// [`crate::verify::check_locator`].
    #[prost(message, optional, tag = "34")]
    pub chain_locator: Option<ChainLocatorPb>,
    /// tag 36 — the ADVISORY `AUTHORIZE_OUTCOME_RECORDED` payload. Presence only, exactly as tags 14/15.
    #[prost(bytes = "vec", optional, tag = "36")]
    pub authorize_outcome_recorded: Option<Vec<u8>>,
}

/// `ChainLocator` (envelope tag 34, SB-F1): `{tenant = 1, flow_id = 2, env = 3, version = 4, stripe = 5,
/// flow_seq = 6}`. Mirrors the runtime's `seam.event.v1.ChainLocator`; validity is
/// [`crate::stage_b::ChainKey::new`] over the first five fields.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ChainLocatorPb {
    #[prost(string, tag = "1")]
    pub tenant: String,
    #[prost(string, tag = "2")]
    pub flow_id: String,
    #[prost(string, tag = "3")]
    pub env: String,
    #[prost(uint32, tag = "4")]
    pub version: u32,
    #[prost(uint32, tag = "5")]
    pub stripe: u32,
    #[prost(uint64, tag = "6")]
    pub flow_seq: u64,
}

/// The JSON projection of tag 34. All six members REQUIRED (spec §Stage B position: "a reader refuses an
/// object missing any of them"); `flow_seq` 0, `version` 0 and `stripe` 0 are real values.
#[derive(Deserialize)]
pub struct ChainLocatorJson {
    pub tenant: String,
    pub flow_id: String,
    pub env: String,
    pub version: u32,
    pub stripe: u32,
    pub flow_seq: u64,
}

/// [`Event::at`]'s `Display`.
pub struct At<'a>(&'a Event);

impl std::fmt::Display for At<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "event {}", OneLine(&self.0.event_id))?;
        match &self.0.chain_locator {
            Some(l) => write!(
                f,
                " (flow_seq {} on {}/{}/{}/v{}/s{})",
                l.flow_seq,
                OneLine(&l.tenant),
                OneLine(&l.flow_id),
                OneLine(&l.env),
                l.version,
                l.stripe
            ),
            None => Ok(()),
        }
    }
}

/// Text from the wire with its control characters escaped: it can neither start a line of its own in a report
/// nor drive the terminal.
struct OneLine<'a>(&'a str);

impl std::fmt::Display for OneLine<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.chars().try_for_each(|c| {
            if c.is_control() {
                write!(f, "{}", c.escape_default())
            } else {
                write!(f, "{c}")
            }
        })
    }
}

/// `ChainManifest` (envelope tag 30), transcribed from `seam-event.v1.md` §CHAIN_MANIFEST. Fields 1-8,
/// 10 and 11 are signed under domain v2, fields 1-8 only under domain v1 (before D-163,
/// [`crate::manifest::is_v1`]); see [`crate::manifest::signed_preimage`]. 9 is the signature.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ChainManifestPb {
    #[prost(string, tag = "1")]
    pub stream_id: String,
    #[prost(string, tag = "2")]
    pub tenant: String,
    #[prost(bytes = "vec", tag = "3")]
    pub governing_doc_sha256: Vec<u8>,
    #[prost(uint64, tag = "4")]
    pub governing_generated_at: u64,
    #[prost(uint64, tag = "5")]
    pub manifest_at: u64,
    #[prost(message, repeated, tag = "6")]
    pub chains: Vec<ChainManifestEntryPb>,
    #[prost(string, tag = "7")]
    pub issuer_aid: String,
    #[prost(uint32, tag = "8")]
    pub digest_schema: u32,
    #[prost(bytes = "vec", tag = "9")]
    pub signature: Vec<u8>,
    /// tag 10 (D-163) — the tenant chain's length before this manifest's entry.
    #[prost(uint64, tag = "10")]
    pub tenant_len: u64,
    /// tag 11 (D-163) — that chain's head (`genesis(K)` when `tenant_len = 0`).
    #[prost(bytes = "vec", tag = "11")]
    pub tenant_head: Vec<u8>,
    /// tag 12 (S-3) — 3 on a v3 manifest (`seam.audit.chain-manifest.v3`, signs the history boundaries),
    /// 0 on v1/v2.
    #[prost(uint32, tag = "12")]
    pub manifest_version: u32,
    /// tag 13 (S-3, v3) — the tenant chain's history boundary below `tenant_len`, absent when none.
    #[prost(uint64, optional, tag = "13")]
    pub tenant_batch_boundary: Option<u64>,
}

/// `ChainManifestEntry`: one declared flow chain. `(flow_id, env, version)` is the chain key's flow part;
/// `state` 1 active, 2 retired, 3 moved_out, 4 destroyed.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ChainManifestEntryPb {
    #[prost(string, tag = "1")]
    pub flow_id: String,
    #[prost(string, tag = "2")]
    pub env: String,
    #[prost(uint64, tag = "3")]
    pub len: u64,
    #[prost(bytes = "vec", tag = "4")]
    pub head: Vec<u8>,
    #[prost(uint32, tag = "5")]
    pub state: u32,
    #[prost(uint32, tag = "6")]
    pub version: u32,
    /// tag 7 (S-3, v3) — this chain's history boundary below `len`, absent when none.
    #[prost(uint64, optional, tag = "7")]
    pub batch_boundary: Option<u64>,
}

/// `FlowRef` (envelope tag 28): `{flow_id = 1, rev = 2, env = 3, version = 4}`. `version` is the CP flow
/// version: `≥ 1` on sandbox (else [`FLOW_REF_SANDBOX_VERSION_MISSING`]); on live `0` before Promote or
/// `≥ 1` after. Attribution only, never in any byte.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct FlowRefPb {
    #[prost(string, tag = "1")]
    pub flow_id: String,
    #[prost(uint64, tag = "2")]
    pub rev: u64,
    #[prost(string, tag = "3")]
    pub env: String,
    #[prost(uint32, tag = "4")]
    pub version: u32,
}

/// A sandbox `flow_ref` without a version (`version = 0`) is refused at decode.
pub const FLOW_REF_SANDBOX_VERSION_MISSING: &str = "flow_ref_sandbox_version_missing";

/// The JSON projection of tag 28. Every member is REQUIRED (no `serde(default)`): a reader refuses an
/// object missing one. Unknown members are tolerated, as everywhere in the projection.
#[derive(Deserialize)]
pub struct FlowRefJson {
    pub flow_id: String,
    pub rev: u64,
    pub env: String,
    pub version: u32,
}

/// The `CHAIN_HEAD_ATTESTATION` payload (tag 22), transcribed from `seam-event.v1.md` §CHAIN_HEAD_ATTESTATION.
#[derive(Clone, PartialEq, Message)]
pub struct ChainHeadAttestationPb {
    #[prost(uint64, tag = "1")]
    pub attested_len: u64,
    #[prost(bytes = "vec", tag = "2")]
    pub attested_head: Vec<u8>,
    #[prost(uint64, tag = "3")]
    pub attested_at: u64,
    #[prost(string, tag = "4")]
    pub issuer_aid: String,
    #[prost(uint32, tag = "5")]
    pub digest_schema: u32,
    #[prost(bytes = "vec", tag = "6")]
    pub signature: Vec<u8>,
    /// tag 7 — the attesting tenant, added by U-RT-3 Phase 2; `""` for the system partition. Selects the
    /// signed framing (seam-runtime #835 step 4): non-empty ⇒ v2 only, which signs it; empty ⇒ v1 only.
    /// It must also EQUAL the envelope `tenant` — see `verify_authenticity_anchored`'s tenant-agreement
    /// check.
    #[prost(string, tag = "7")]
    pub tenant: String,
}

/// The `AUDIT_ENTRY` payload (envelope tag 16). ALL of its fields are part of the event's canonical
/// identity: two chained audit entries differing only in `subject`/`reason` are two DIFFERENT events, and
/// collapsing them into one "duplicate" would discard evidence (and hide an impostor wearing a real id).
#[derive(Clone, PartialEq, Message)]
pub struct AuditEntryPb {
    #[prost(string, tag = "1")]
    pub action: String,
    #[prost(string, tag = "2")]
    pub subject: String,
    #[prost(string, tag = "3")]
    pub reason: String,
    /// tag 4 — the authenticated operator subject (rt-D §4); `None` on the unauthenticated plane.
    #[prost(string, optional, tag = "4")]
    pub actor: Option<String>,
}

/// The `AUTHORIZE_EVALUATED` payload (envelope tag 23) — ADVISORY, unchained. Transcribed from
/// `seam-event.v1.md` §AUTHORIZE_EVALUATED. Never verified (nothing is sealed); decoded only so the
/// payload participates in the canonical dedup identity.
#[derive(Clone, PartialEq, Message)]
pub struct AuthorizeEvaluatedPb {
    #[prost(string, tag = "1")]
    pub authorize_id: String,
    #[prost(string, optional, tag = "2")]
    pub client_request_id: Option<String>,
    #[prost(string, tag = "3")]
    pub agent_aid: String,
    #[prost(string, tag = "4")]
    pub agent_id: String,
    #[prost(string, tag = "5")]
    pub tool_name: String,
    #[prost(string, tag = "6")]
    pub tool_input_digest: String,
    #[prost(string, tag = "7")]
    pub verdict: String,
    #[prost(string, tag = "8")]
    pub reason: String,
    #[prost(string, tag = "9")]
    pub policy_version: String,
    // Tag 10 (the singular `subject_digest`, always element 0 of tag 11) is reserved since runtime 0.121.0
    // (seam-runtime#1959). A stray tag 10 decodes as an unknown field and reaches nothing — neither the
    // canonical bytes nor the dedup identity — exactly as in the runtime's `AuthorizeEvaluatedPb`.
    /// tag 11 — one keyed commitment per effective subject (#715), the one subject carrier. Carried for the
    /// dedup identity, like every other field here: two rows differing only in their subject set are two
    /// different calls.
    #[prost(string, repeated, tag = "11")]
    pub subject_digests: Vec<String>,
    /// tag 12 (R5, seam-runtime#2076) — the recorded decision's `outcome`, present only when a decision was
    /// recorded. tag 13 — `true` when the call's authorize record was written with this row. Both are
    /// additive: unset, they put no bytes on the wire and no keys in the canonical JSON, so a pre-R5 row
    /// keeps its identity. Carried for the dedup identity like every field here: two rows differing only
    /// in either are two different events.
    #[prost(string, optional, tag = "12")]
    pub outcome: Option<String>,
    #[prost(bool, tag = "13")]
    pub record_stored: bool,
}

/// The `DECISION_SEALED` payload (envelope tag 13) — the structural columns the digest-v4 recompute covers,
/// plus `ciphertext_digest` (tag 10, the one input a stream consumer does not otherwise hold). Transcribed
/// from `seam-event.v1.md` §DECISION_SEALED + §Record digest. `mode`/`policy_version`/`supersedes` are
/// `optional` — proto3 explicit presence — because the v4 framing distinguishes `None` from `Some("")`.
#[derive(Clone, PartialEq, Message)]
pub struct DecisionSealedPb {
    #[prost(string, tag = "1")]
    pub decision_id: String,
    #[prost(string, tag = "2")]
    pub tenant: String,
    #[prost(string, tag = "3")]
    pub namespace: String,
    #[prost(string, optional, tag = "4")]
    pub mode: Option<String>,
    #[prost(string, optional, tag = "5")]
    pub policy_version: Option<String>,
    #[prost(string, tag = "6")]
    pub outcome: String,
    #[prost(string, optional, tag = "7")]
    pub supersedes: Option<String>,
    #[prost(uint64, tag = "8")]
    pub sealed_at: u64,
    #[prost(uint32, tag = "9")]
    pub schema_version: u32,
    /// tag 10 — `SHA256(ciphertext)`. Mandatory on v4. A record missing it is a strip/downgrade
    /// attack, refused under `--issuer`.
    #[prost(bytes = "vec", tag = "10")]
    pub ciphertext_digest: Vec<u8>,
    /// tags 11/12/13 (B3) — 32-byte sub-digests. 11 and 12 are MANDATORY on `schema_version = 4`;
    /// 13 is genuinely optional (absent means no policy was bound, today's common case).
    ///
    /// **SINGULAR, not `optional` — this said the opposite until seam-runtime#435 settled it.** The
    /// argument for explicit presence was that absent and present-empty must not alias, since a record
    /// with no participants still has a well-defined `participation_digest`. That conclusion was right
    /// and the mechanism was wrong. A digest slot's value domain is {absent} ∪ {exactly 32 bytes}, so
    /// a singular field makes the empty value UNREPRESENTABLE by a conforming encoder — proto3 emits
    /// no bytes for a singular scalar at its default. `optional` would make `Some(b"")` encodable and
    /// meaningless, and a representable-but-meaningless value is one some implementation eventually
    /// produces. Absent still drives the refusal; it is carried by LENGTH rather than by a presence bit.
    ///
    /// The consumer rule (spec §"Presence on the wire") is a TOTAL mapping: `len == 0` is absent
    /// however the bytes arose — including an explicitly-encoded `0x6a 0x00`, which proto3 obliges a
    /// decoder to accept even though a conforming producer never emits one. Keeping `Option` here made
    /// prost decode exactly those bytes as `Some(b"")`, which this verifier then refused as MALFORMED
    /// — refusing a record the contract calls valid, and disagreeing with the Python and TS twins on
    /// identical bytes. Tags 4/5/7 above are the real `optional` case: the empty string IS in their
    /// domain, so `None` and `Some("")` are two preimages the wire must keep apart.
    #[prost(bytes = "vec", tag = "11")]
    pub context_digest: Vec<u8>,
    /// See tag 11 for the cardinality rule these three share.
    #[prost(bytes = "vec", tag = "12")]
    pub participation_digest: Vec<u8>,
    /// See tag 11. Absent (`len == 0`) is legitimate and frames as `opt(None)` in the v4 preimage.
    #[prost(bytes = "vec", tag = "13")]
    pub policy_rules_digest: Vec<u8>,
    /// tags 14-17 (P7, record digest v4) — all MANDATORY on `schema_version = 4`, and singular for
    /// the same reason as tags 11-13: `len == 0` is absent, and absent is a strip. 14 is the
    /// canonical PascalCase classification, 15 the 32-byte `participants_digest`, 16 the keyed
    /// `trust_basis_commitment` string, 17 the plain `auth_method` label.
    #[prost(string, tag = "14")]
    pub classification: String,
    #[prost(bytes = "vec", tag = "15")]
    pub participants_digest: Vec<u8>,
    #[prost(string, tag = "16")]
    pub trust_basis_commitment: String,
    #[prost(string, tag = "17")]
    pub auth_method: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct ErasureCertificatePb {
    #[prost(string, tag = "1")]
    pub subject: String,
    #[prost(string, repeated, tag = "2")]
    pub erased: Vec<String>,
    #[prost(string, repeated, tag = "3")]
    pub held: Vec<String>,
    #[prost(uint64, tag = "4")]
    pub erased_at: u64,
    #[prost(bytes = "vec", tag = "5")]
    pub chain_head: Vec<u8>,
    #[prost(string, tag = "6")]
    pub issuer_aid: String,
    #[prost(bytes = "vec", tag = "7")]
    pub signature: Vec<u8>,
    // SB-P6.5 — the v3 fields (tags 12-14). Read only to tell a v3 certificate apart: this verifier has
    // no v3 preimage, so a v3 certificate is refused as unsupported, never checked against v1/v2.
    // `ChainLocator` (12) and `ErasureItem` (13) are messages, read as their raw bytes.
    #[prost(bytes = "vec", optional, tag = "12")]
    pub request_locator: Option<Vec<u8>>,
    #[prost(bytes = "vec", repeated, tag = "13")]
    pub pinned_items: Vec<Vec<u8>>,
    #[prost(bytes = "vec", tag = "14")]
    pub request_entry_digest: Vec<u8>,
}

// ---- the JSON projection (what a webhook sink holds) ----------------------------------------------
//
// Per the spec: a field-for-field mapping of the envelope with `bytes` fields **base64** and `u64` fields
// as JSON numbers. Absent optional fields are omitted entirely.

#[derive(Deserialize)]
pub struct SeamEventJson {
    #[serde(default)]
    pub schema_version: String,
    #[serde(default)]
    pub event_id: String,
    #[serde(default)]
    pub occurred_at: u64,
    #[serde(default)]
    pub tenant: String,
    #[serde(default)]
    pub namespace: String,
    #[serde(default)]
    pub classification: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub prev_checksum: String,
    #[serde(default)]
    pub digest: Option<String>,
    #[serde(default)]
    pub checksum: Option<String>,
    #[serde(default)]
    pub payload: Option<DecisionSealedJson>,
    #[serde(default)]
    pub audit_entry: Option<AuditEntryJson>,
    #[serde(default)]
    pub erasure_certificate: Option<ErasureCertificateJson>,
    #[serde(default)]
    pub chain_head_attestation: Option<ChainHeadAttestationJson>,
    #[serde(default)]
    pub authorize_evaluated: Option<AuthorizeEvaluatedJson>,
    #[serde(default)]
    pub stream_id: String,
    /// Tag 28; omitted when absent.
    #[serde(default)]
    pub flow_ref: Option<FlowRefJson>,
    /// Tag 34 (SB-F1); omitted when absent.
    #[serde(default)]
    pub chain_locator: Option<ChainLocatorJson>,
    /// Tag 30; omitted when absent.
    #[serde(default)]
    pub chain_manifest: Option<ChainManifestJson>,
    /// Tags 31-33 (S-3); each omitted when zero / empty. The path is a list of base64 strings.
    #[serde(default)]
    pub leaf_index: u32,
    #[serde(default)]
    pub leaf_count: u32,
    #[serde(default)]
    pub inclusion_path: Vec<String>,
    /// The six payloads this crate does not model (tags 14, 15, 17, 21, 26, 36). **Presence only**, as on
    /// the protobuf side: [`OpaqueObject`] consumes the value without modelling it, and `Option` makes
    /// `null` read as absent — the same reading serde's `Option` gives it on the runtime side.
    #[serde(default)]
    pub learning_decision: Option<OpaqueObject>,
    #[serde(default)]
    pub learning_outcome: Option<OpaqueObject>,
    #[serde(default)]
    pub budget_breach: Option<OpaqueObject>,
    #[serde(default)]
    pub session_lifecycle: Option<OpaqueObject>,
    #[serde(default)]
    pub event_redriven: Option<OpaqueObject>,
    #[serde(default)]
    pub authorize_outcome_recorded: Option<OpaqueObject>,
}

/// An unmodelled payload slot's JSON value: an object whose contents are consumed and discarded. A
/// payload is a message, so a scalar or an array here is malformed — the runtime's typed decoder
/// refuses it, and so does this one, rather than reading a stray `1` as "present".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpaqueObject;

impl<'de> Deserialize<'de> for OpaqueObject {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = OpaqueObject;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a payload object")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut m: A,
            ) -> Result<OpaqueObject, A::Error> {
                while m
                    .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
                    .is_some()
                {}
                Ok(OpaqueObject)
            }
        }
        d.deserialize_map(V)
    }
}

/// Which of the six **unmodelled** payload slots (tags 14, 15, 17, 21, 26, 36) an event carried. The
/// boolean is the whole record: nothing of their content is kept, because nothing of it is verified.
///
/// The other six slots are modelled on [`Event`] (`decision`, `audit`, `cert`, `attestation`,
/// `authorize`, `manifest`), and their `Option` is their presence. Together the twelve are the input to
/// [`crate::verify::check_kind_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PayloadPresence {
    pub learning_decision: bool,
    pub learning_outcome: bool,
    pub budget_breach: bool,
    pub session_lifecycle: bool,
    pub event_redriven: bool,
    pub authorize_outcome_recorded: bool,
}

/// The JSON projection of tag 30: `bytes` base64, `u64` JSON numbers. Every member defaults, as a
/// proto3 field does: a missing member reads as its zero value and then fails the structure or the
/// signature, never the parse.
#[derive(Deserialize)]
pub struct ChainManifestJson {
    #[serde(default)]
    pub stream_id: String,
    #[serde(default)]
    pub tenant: String,
    #[serde(default)]
    pub governing_doc_sha256: String,
    #[serde(default)]
    pub governing_generated_at: u64,
    #[serde(default)]
    pub manifest_at: u64,
    #[serde(default)]
    pub chains: Vec<ChainManifestEntryJson>,
    #[serde(default)]
    pub issuer_aid: String,
    #[serde(default)]
    pub digest_schema: u32,
    #[serde(default)]
    pub signature: String,
    #[serde(default)]
    pub tenant_len: u64,
    #[serde(default)]
    pub tenant_head: String,
    /// Tag 12 (S-3): 3 on a v3 manifest, 0 (omitted) on v1/v2.
    #[serde(default)]
    pub manifest_version: u32,
    /// Tag 13 (S-3, v3): the tenant chain's history boundary; omitted when absent.
    #[serde(default)]
    pub tenant_batch_boundary: Option<u64>,
}

#[derive(Deserialize)]
pub struct ChainManifestEntryJson {
    #[serde(default)]
    pub flow_id: String,
    #[serde(default)]
    pub env: String,
    #[serde(default)]
    pub len: u64,
    #[serde(default)]
    pub head: String,
    #[serde(default)]
    pub state: u32,
    #[serde(default)]
    pub version: u32,
    /// Tag 7 (S-3, v3): this chain's history boundary; omitted when absent.
    #[serde(default)]
    pub batch_boundary: Option<u64>,
}

#[derive(Deserialize)]
pub struct ChainHeadAttestationJson {
    pub attested_len: u64,
    pub attested_head: String,
    pub attested_at: u64,
    pub issuer_aid: String,
    pub digest_schema: u32,
    pub signature: String,
    /// Added by U-RT-3 Phase 2; `""` for the system partition. Selects the signed framing (seam-runtime
    /// #835 step 4): non-empty ⇒ v2 only, which signs it; empty ⇒ v1 only. `#[serde(default)]` is
    /// load-bearing: a six-field attestation (no `tenant` key, e.g. a pre-Phase-2 one) must still parse
    /// — it then verifies only as a v1 / system-partition attestation.
    #[serde(default)]
    pub tenant: String,
}

#[derive(Deserialize)]
pub struct AuditEntryJson {
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub subject: String,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub actor: Option<String>,
}

#[derive(Deserialize)]
pub struct AuthorizeEvaluatedJson {
    #[serde(default)]
    pub authorize_id: String,
    #[serde(default)]
    pub client_request_id: Option<String>,
    #[serde(default)]
    pub agent_aid: String,
    #[serde(default)]
    pub agent_id: String,
    #[serde(default)]
    pub tool_name: String,
    #[serde(default)]
    pub tool_input_digest: String,
    #[serde(default)]
    pub verdict: String,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub policy_version: String,
    // No `subject_digest`: reserved since runtime 0.121.0. A stray key is ignored (no deny_unknown_fields).
    #[serde(default)]
    pub subject_digests: Vec<String>,
    #[serde(default)]
    pub outcome: Option<String>,
    #[serde(default)]
    pub record_stored: bool,
}

#[derive(Deserialize)]
pub struct DecisionSealedJson {
    #[serde(default)]
    pub decision_id: String,
    #[serde(default)]
    pub tenant: String,
    #[serde(default)]
    pub namespace: String,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub policy_version: Option<String>,
    #[serde(default)]
    pub outcome: String,
    #[serde(default)]
    pub supersedes: Option<String>,
    #[serde(default)]
    pub sealed_at: u64,
    #[serde(default)]
    pub schema_version: u32,
    /// base64 (STANDARD); absent/empty on v1.
    #[serde(default)]
    pub ciphertext_digest: Option<String>,
    /// base64 (STANDARD), tags 11/12/13 (B3). The `Option` here is serde's — "was the key in the
    /// object?" — and is folded away at the parse site: a missing key and `""` BOTH mean absent,
    /// matching the wire's total `len == 0` rule. This comment said the opposite (that `""` is a
    /// distinct present-but-empty state, refused as malformed) until seam-runtime#435 pinned the
    /// projection to the same rule as the wire. It matters because webhook and `GET /v1/events`
    /// consumers read this projection rather than the wire, and two projections that disagreed about
    /// absence would recompute two different digests from one record.
    #[serde(default)]
    pub context_digest: Option<String>,
    #[serde(default)]
    pub participation_digest: Option<String>,
    #[serde(default)]
    pub policy_rules_digest: Option<String>,
    /// Tags 14-17 (P7). Strings are carried as-is; `participants_digest` is base64 (STANDARD).
    /// Missing and `""` both mean absent, as on the wire.
    #[serde(default)]
    pub classification: Option<String>,
    #[serde(default)]
    pub participants_digest: Option<String>,
    #[serde(default)]
    pub trust_basis_commitment: Option<String>,
    #[serde(default)]
    pub auth_method: Option<String>,
}

#[derive(Deserialize)]
pub struct ErasureCertificateJson {
    pub subject: String,
    pub erased: Vec<String>,
    pub held: Vec<String>,
    pub erased_at: u64,
    pub chain_head: String,
    pub issuer_aid: String,
    pub signature: String,
    /// SB-P6.5 v3 tags 12-14: read for presence only (see [`ErasureCertificatePb`]).
    #[serde(default)]
    pub request_locator: Option<serde_json::Value>,
    #[serde(default)]
    pub pinned_items: Vec<serde_json::Value>,
    #[serde(default)]
    pub request_entry_digest: Option<String>,
}

/// The one shape the verifier actually works on.
#[derive(Clone)]
pub struct Event {
    pub event_id: String,
    pub occurred_at: u64,
    pub tenant: String,
    pub namespace: String,
    /// The envelope classification (tag 7). Bound under `--issuer` for an `AUDIT_ENTRY`.
    pub classification: String,
    pub kind: String,
    /// The envelope session (tag 9). In an `AUDIT_ENTRY`'s preimage, where absent reads as `""`.
    pub session_id: Option<String>,
    pub prev_checksum: Vec<u8>,
    pub digest: Option<Vec<u8>>,
    pub checksum: Option<Vec<u8>>,
    /// The full `AUDIT_ENTRY` payload — all of it is dedup identity, not just `action` (two chained
    /// entries differing only in `subject`/`reason` are two different events).
    pub audit: Option<AuditEntry>,
    /// The `AUTHORIZE_EVALUATED` payload — advisory; carried only for the dedup identity.
    pub authorize: Option<AuthorizeEvaluatedPb>,
    /// The delivery stream (k8s P7) — unsealed; carried only for the dedup identity.
    pub stream_id: String,
    /// Tag 28, flow attribution — unsealed and OUTSIDE the dedup identity (see [`SeamEventPb::flow_ref`]).
    pub flow_ref: Option<FlowRefPb>,
    /// Tag 34, the Stage B chain and `flow_seq` (SB-F1) — inside the identity: with `event_id`, it is
    /// what tells two events apart.
    pub chain_locator: Option<ChainLocatorPb>,
    pub cert: Option<Cert>,
    /// The `CHAIN_HEAD_ATTESTATION` payload, when this event is one. `None` otherwise.
    pub attestation: Option<Attestation>,
    /// The `CHAIN_MANIFEST` payload (tag 30), when this event is one. `None` otherwise.
    pub manifest: Option<ChainManifestPb>,
    /// Tags 31-33 (S-3): this link's place in its batch. `leaf_count` 0 is the pre-S-3 shape.
    pub leaf_index: u32,
    pub leaf_count: u32,
    pub inclusion_path: Vec<Vec<u8>>,
    /// The `DECISION_SEALED` payload — read only for the digest-v4 recompute under `--issuer`.
    pub decision: Option<Decision>,
    /// Presence of the six payloads this crate does not model — read only by the kind/payload
    /// binding, and carried into the dedup identity.
    pub presence: PayloadPresence,
    /// The canonical bytes this event decoded from (or re-encodes to) — the dedup identity.
    pub bytes: Vec<u8>,
}

#[derive(Clone)]
pub struct AuditEntry {
    pub action: String,
    pub subject: String,
    pub reason: String,
    pub actor: Option<String>,
}

#[derive(Clone)]
pub struct Decision {
    pub decision_id: String,
    pub tenant: String,
    pub namespace: String,
    pub mode: Option<String>,
    pub policy_version: Option<String>,
    pub outcome: String,
    pub supersedes: Option<String>,
    pub sealed_at: u64,
    pub schema_version: u32,
    pub ciphertext_digest: Vec<u8>,
    /// Tags 11/12/13 (B3). Absence is carried by LENGTH, not by `Option`: empty means "not on the
    /// wire", per the spec's total `len == 0` mapping (§"Presence on the wire"). `record_digest_v4`
    /// still depends on absent-vs-present — absent on a v4 record is a strip and is refused, while a
    /// 32-byte digest of an empty participation list is a legitimate value — but the empty digest is
    /// out of these slots' domain entirely, so there is no third state for `Option` to represent.
    pub context_digest: Vec<u8>,
    pub participation_digest: Vec<u8>,
    pub policy_rules_digest: Vec<u8>,
    /// Tags 14-17 (P7, v4). Absence is again carried by LENGTH: empty is "not on the wire", and on a
    /// v4 record every one of the four is mandatory, so empty is a strip.
    pub classification: String,
    pub participants_digest: Vec<u8>,
    pub trust_basis_commitment: String,
    pub auth_method: String,
}

#[derive(Clone)]
pub struct Cert {
    pub subject: String,
    pub erased: Vec<String>,
    pub held: Vec<String>,
    pub erased_at: u64,
    pub chain_head: Vec<u8>,
    pub issuer_aid: String,
    pub signature: Vec<u8>,
    /// Which of the v3 fields (tags 12-14) the certificate carries. Any of them set means v3, which this
    /// verifier does not support: [`Cert::is_v3`].
    pub v3: CertV3Presence,
}

/// The presence of an erasure certificate's v3 fields (SB-P6.5, tags 12-14). Presence only: their content
/// is never read, because a v3 certificate is refused before any preimage is computed. Carried into the
/// dedup identity the same way over JSON and protobuf.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CertV3Presence {
    /// Tag 12 `request_locator` is present.
    pub request_locator: bool,
    /// Tag 13 `pinned_items`: how many.
    pub pinned_items: usize,
    /// Tag 14 `request_entry_digest` is non-empty.
    pub request_entry_digest: bool,
}

impl CertV3Presence {
    fn of_json(j: &ErasureCertificateJson) -> Self {
        Self {
            request_locator: j.request_locator.as_ref().is_some_and(|v| !v.is_null()),
            pinned_items: j.pinned_items.len(),
            request_entry_digest: j
                .request_entry_digest
                .as_deref()
                .is_some_and(|d| !d.is_empty()),
        }
    }
}

impl Cert {
    /// True when any of the v3 fields (tags 12-14) is set. A v3 certificate is refused as unsupported
    /// (seam-runtime SB-P6.5; the same ruling as seam-connectors, W52-687): it is never checked against
    /// the v1 signature payload or the `seam.audit.erasure-cert.v2` chained digest, which leave 12-14 out.
    pub fn is_v3(&self) -> bool {
        self.v3 != CertV3Presence::default()
    }

    /// Parse an erasure-certificate **document** in any of the shapes the reference emitter produces.
    ///
    /// A verifier that only accepts the form its author happened to test with is a verifier nobody can
    /// run, so all three are accepted:
    ///
    /// 1. a `{"issuer_aid": …, "cert": {…}}` wrapper (what `fixtures/` ships),
    /// 2. a bare `seam-event.v1` event line carrying an `ErasureCertificate` payload,
    /// 3. a bare certificate object.
    ///
    /// This lives here rather than in `main.rs` so the CLI and an embedding caller share ONE parse.
    /// When it was inline in the binary, an embedder had to reimplement the shape-sniffing to accept
    /// the same files the CLI accepts — which is exactly the kind of second implementation this crate
    /// exists to avoid.
    pub fn parse_document(raw: &str) -> Result<Self, String> {
        let raw = raw.trim();

        // Unwrap `{"cert": {...}}` if present; otherwise work on the input as given.
        let unwrapped: String = serde_json::from_str::<serde_json::Value>(raw)
            .ok()
            .and_then(|v| v.get("cert").cloned())
            .map(|c| c.to_string())
            .unwrap_or_else(|| raw.to_string());
        let raw = unwrapped.as_str();

        if let Some(cert) = Event::parse(raw).ok().and_then(|e| e.cert) {
            return Ok(cert);
        }

        let j: ErasureCertificateJson =
            serde_json::from_str(raw).map_err(|e| format!("not an erasure certificate: {e}"))?;
        use base64::Engine;
        let d = |s: &str| base64::engine::general_purpose::STANDARD.decode(s);
        let v3 = CertV3Presence::of_json(&j);
        match (d(&j.chain_head), d(&j.signature)) {
            (Ok(chain_head), Ok(signature)) => Ok(Cert {
                v3,
                subject: j.subject,
                erased: j.erased,
                held: j.held,
                erased_at: j.erased_at,
                chain_head,
                issuer_aid: j.issuer_aid,
                signature,
            }),
            _ => Err("chain_head/signature are not valid base64".to_string()),
        }
    }
}

/// The prefix of [`Attestation::parse_document`]'s refusal of a full-event anchor whose payload tenant
/// differs from its envelope's — a defect in the anchor itself, not an unreadable input.
pub const ANCHOR_SELF_CONTRADICTS: &str = "ANCHOR SELF-CONTRADICTS";

#[derive(Clone)]
pub struct Attestation {
    pub attested_len: u64,
    pub attested_head: Vec<u8>,
    pub attested_at: u64,
    pub issuer_aid: String,
    pub digest_schema: u32,
    pub signature: Vec<u8>,
    /// The attesting tenant (U-RT-3 Phase 2); empty for the system partition. Selects exactly one signed
    /// framing (seam-runtime #835 step 4, no fallback): empty → v1 only, non-empty → v2 only.
    pub tenant: String,
}

impl Attestation {
    /// Parse an **anchor document** — the seed for `--from-anchor` (spec clause (f)) — in either
    /// shape a caller can plausibly have:
    ///
    /// 1. a **bare six-field JSON object**, byte-for-byte one element of `GET /v1/anchors`' `anchors`
    ///    array;
    /// 2. a **full `seam-event.v1` event** (one line) carrying `chain_head_attestation` — what an
    ///    outbox consumer already holds.
    ///
    /// A file containing the WHOLE `/v1/anchors` feed response (`{"anchors": [...]}`) is refused by
    /// name rather than silently parsed as *something* — picking one element for the caller would
    /// mean the start actually verified is not the start the caller chose.
    ///
    /// This lives here, not in `main.rs`, so the CLI and an embedding caller share ONE parse — the
    /// same reasoning as [`Cert::parse_document`].
    pub fn parse_document(raw: &str) -> Result<Self, String> {
        let raw = raw.trim();

        if let Ok(v) = serde_json::from_str::<serde_json::Value>(raw) {
            if v.get("anchors").is_some() {
                return Err(
                    "this is the whole /v1/anchors feed — pick ONE element (e.g. jq -c \
                     '.anchors[0]') so the start you verify from is the start you chose"
                        .to_string(),
                );
            }
        }

        // Shape 2: a full seam-event.v1 event (JSON projection or base64 protobuf) carrying the
        // attestation. `Event::parse` requires schema_version/event_id, so a bare six-field object
        // (shape 1) fails here and falls through to the bare parse below — it never satisfies those.
        //
        // An anchor loaded this way has an envelope, so the same payload==envelope equality rule an
        // in-stream attestation meets applies (#835 step 4) — an empty payload tenant under a named
        // envelope included. The refusal starts with [`ANCHOR_SELF_CONTRADICTS`] so a caller can tell
        // this content-level defect (exit 2) from an unreadable file (exit 1).
        if let Ok(ev) = Event::parse(raw) {
            let att = ev.attestation.ok_or_else(|| {
                "this seam-event.v1 event carries no chain_head_attestation".to_string()
            })?;
            if att.tenant != ev.tenant {
                return Err(format!(
                    "{ANCHOR_SELF_CONTRADICTS} — the attestation payload names tenant {:?}, but its \
                     envelope says {:?}. One of the two is a lie, and an anchor this tool cannot \
                     attribute with confidence must never seed a verified start.",
                    att.tenant, ev.tenant
                ));
            }
            return Ok(att);
        }

        // Shape 1: the bare six-field object.
        let j: ChainHeadAttestationJson = serde_json::from_str(raw).map_err(|e| {
            format!(
                "not a CHAIN_HEAD_ATTESTATION in any recognised shape (a bare six-field object, or a \
                 seam-event.v1 event carrying one): {e}"
            )
        })?;
        Ok(Attestation {
            attested_len: j.attested_len,
            attested_head: b64(&j.attested_head)?,
            attested_at: j.attested_at,
            issuer_aid: j.issuer_aid,
            digest_schema: j.digest_schema,
            signature: b64(&j.signature)?,
            tenant: j.tenant,
        })
    }
}

fn b64(s: &str) -> Result<Vec<u8>, String> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .map_err(|e| format!("bad base64: {e}"))
}

impl Event {
    /// Decode one line: the JSON projection, or base64-encoded protobuf.
    ///
    /// A consumer holds whichever the transport gave them — a webhook sink has JSON, an outbox relay has
    /// protobuf — and the verdict must not depend on which. A sandbox `flow_ref` without a version is
    /// refused ([`FLOW_REF_SANDBOX_VERSION_MISSING`]).
    pub fn parse(line: &str) -> Result<Self, String> {
        let e = Self::decode_line(line)?;
        match &e.flow_ref {
            Some(f) if f.env == "sandbox" && f.version == 0 => Err(format!(
                "{FLOW_REF_SANDBOX_VERSION_MISSING}: event_id {} flow_ref names sandbox flow {:?} with \
                 no version",
                e.event_id, f.flow_id
            )),
            _ => Ok(e),
        }
    }

    fn decode_line(line: &str) -> Result<Self, String> {
        let line = line.trim();
        if line.starts_with('{') {
            let j: SeamEventJson =
                serde_json::from_str(line).map_err(|e| format!("not a seam-event.v1 JSON: {e}"))?;
            if j.schema_version.is_empty() || j.event_id.is_empty() {
                return Err(
                    "no schema_version/event_id — this is not a seam-event.v1 event".into(),
                );
            }
            let cert = j.erasure_certificate.map(|c| -> Result<Cert, String> {
                Ok(Cert {
                    v3: CertV3Presence::of_json(&c),
                    subject: c.subject,
                    erased: c.erased,
                    held: c.held,
                    erased_at: c.erased_at,
                    chain_head: b64(&c.chain_head)?,
                    issuer_aid: c.issuer_aid,
                    signature: b64(&c.signature)?,
                })
            });
            let attestation = j
                .chain_head_attestation
                .map(|a| -> Result<Attestation, String> {
                    Ok(Attestation {
                        attested_len: a.attested_len,
                        attested_head: b64(&a.attested_head)?,
                        attested_at: a.attested_at,
                        issuer_aid: a.issuer_aid,
                        digest_schema: a.digest_schema,
                        signature: b64(&a.signature)?,
                        tenant: a.tenant,
                    })
                });
            let manifest = j
                .chain_manifest
                .map(|m| -> Result<ChainManifestPb, String> {
                    Ok(ChainManifestPb {
                        stream_id: m.stream_id,
                        tenant: m.tenant,
                        governing_doc_sha256: b64(&m.governing_doc_sha256)?,
                        governing_generated_at: m.governing_generated_at,
                        manifest_at: m.manifest_at,
                        chains: m
                            .chains
                            .into_iter()
                            .map(|c| -> Result<ChainManifestEntryPb, String> {
                                Ok(ChainManifestEntryPb {
                                    flow_id: c.flow_id,
                                    env: c.env,
                                    len: c.len,
                                    head: b64(&c.head)?,
                                    state: c.state,
                                    version: c.version,
                                    batch_boundary: c.batch_boundary,
                                })
                            })
                            .collect::<Result<_, _>>()?,
                        issuer_aid: m.issuer_aid,
                        digest_schema: m.digest_schema,
                        signature: b64(&m.signature)?,
                        tenant_len: m.tenant_len,
                        tenant_head: b64(&m.tenant_head)?,
                        manifest_version: m.manifest_version,
                        tenant_batch_boundary: m.tenant_batch_boundary,
                    })
                });
            let decision = j.payload.map(|p| -> Result<Decision, String> {
                Ok(Decision {
                    decision_id: p.decision_id,
                    tenant: p.tenant,
                    namespace: p.namespace,
                    mode: p.mode,
                    policy_version: p.policy_version,
                    outcome: p.outcome,
                    supersedes: p.supersedes,
                    sealed_at: p.sealed_at,
                    schema_version: p.schema_version,
                    ciphertext_digest: p
                        .ciphertext_digest
                        .as_deref()
                        .map(b64)
                        .transpose()?
                        .unwrap_or_default(),
                    // Missing key and `""` BOTH mean absent, exactly as `len == 0` does on the wire.
                    // The spec pins this for the JSON projection explicitly ("all four fields
                    // serialize omitted-when-empty and parse missing-as-empty, so missing/`\"\"` ⇔
                    // absent there too"), and it matters because webhook and `GET /v1/events`
                    // consumers read this rather than the wire — if the two projections disagreed
                    // about absence they would recompute different digests from the same record.
                    // The strip signal is NOT lost by collapsing them: empty IS the absent signal,
                    // and `v4_required_digest` refuses it for tags 11/12/15.
                    context_digest: p
                        .context_digest
                        .as_deref()
                        .map(b64)
                        .transpose()?
                        .unwrap_or_default(),
                    participation_digest: p
                        .participation_digest
                        .as_deref()
                        .map(b64)
                        .transpose()?
                        .unwrap_or_default(),
                    policy_rules_digest: p
                        .policy_rules_digest
                        .as_deref()
                        .map(b64)
                        .transpose()?
                        .unwrap_or_default(),
                    classification: p.classification.unwrap_or_default(),
                    participants_digest: p
                        .participants_digest
                        .as_deref()
                        .map(b64)
                        .transpose()?
                        .unwrap_or_default(),
                    trust_basis_commitment: p.trust_basis_commitment.unwrap_or_default(),
                    auth_method: p.auth_method.unwrap_or_default(),
                })
            });
            let ev = Event {
                event_id: j.event_id,
                occurred_at: j.occurred_at,
                tenant: j.tenant,
                namespace: j.namespace,
                classification: j.classification,
                kind: j.kind,
                session_id: j.session_id,
                prev_checksum: b64(&j.prev_checksum)?,
                digest: j.digest.as_deref().map(b64).transpose()?,
                checksum: j.checksum.as_deref().map(b64).transpose()?,
                audit: j.audit_entry.map(|a| AuditEntry {
                    action: a.action,
                    subject: a.subject,
                    reason: a.reason,
                    actor: a.actor,
                }),
                authorize: j.authorize_evaluated.map(|a| AuthorizeEvaluatedPb {
                    authorize_id: a.authorize_id,
                    client_request_id: a.client_request_id,
                    agent_aid: a.agent_aid,
                    agent_id: a.agent_id,
                    tool_name: a.tool_name,
                    tool_input_digest: a.tool_input_digest,
                    verdict: a.verdict,
                    reason: a.reason,
                    policy_version: a.policy_version,
                    subject_digests: a.subject_digests,
                    outcome: a.outcome,
                    record_stored: a.record_stored,
                }),
                stream_id: j.stream_id,
                flow_ref: j.flow_ref.map(|f| FlowRefPb {
                    flow_id: f.flow_id,
                    rev: f.rev,
                    env: f.env,
                    version: f.version,
                }),
                chain_locator: j.chain_locator.map(|l| ChainLocatorPb {
                    tenant: l.tenant,
                    flow_id: l.flow_id,
                    env: l.env,
                    version: l.version,
                    stripe: l.stripe,
                    flow_seq: l.flow_seq,
                }),
                cert: cert.transpose()?,
                attestation: attestation.transpose()?,
                manifest: manifest.transpose()?,
                leaf_index: j.leaf_index,
                leaf_count: j.leaf_count,
                inclusion_path: j
                    .inclusion_path
                    .iter()
                    .map(|h| b64(h))
                    .collect::<Result<_, _>>()?,
                decision: decision.transpose()?,
                presence: PayloadPresence {
                    learning_decision: j.learning_decision.is_some(),
                    learning_outcome: j.learning_outcome.is_some(),
                    budget_breach: j.budget_breach.is_some(),
                    session_lifecycle: j.session_lifecycle.is_some(),
                    event_redriven: j.event_redriven.is_some(),
                    authorize_outcome_recorded: j.authorize_outcome_recorded.is_some(),
                },
                bytes: Vec::new(),
            };
            return Ok(ev.with_identity());
        }

        let raw = b64(line).map_err(|_| "neither JSON nor base64 protobuf".to_string())?;
        if raw.is_empty() {
            return Err("empty event".into());
        }
        let pb = SeamEventPb::decode(&raw[..])
            .map_err(|e| format!("base64 decoded, but is not a seam-event.v1 protobuf: {e}"))?;
        // Protobuf has no required fields — prost decodes arbitrary bytes into an all-default message.
        // Such a thing is not an event; it is noise that survived a decoder.
        if pb.schema_version.is_empty() || pb.event_id.is_empty() {
            return Err(
                "decoded as protobuf but has no schema_version/event_id — not a seam-event.v1 event"
                    .into(),
            );
        }
        Ok(Event {
            event_id: pb.event_id,
            occurred_at: pb.occurred_at,
            tenant: pb.tenant,
            namespace: pb.namespace,
            classification: pb.classification,
            kind: pb.kind,
            session_id: pb.session_id,
            prev_checksum: pb.prev_checksum,
            digest: pb.digest,
            checksum: pb.checksum,
            audit: pb.audit_entry.map(|a| AuditEntry {
                action: a.action,
                subject: a.subject,
                reason: a.reason,
                actor: a.actor,
            }),
            authorize: pb.authorize_evaluated,
            stream_id: pb.stream_id,
            flow_ref: pb.flow_ref,
            chain_locator: pb.chain_locator,
            cert: pb.erasure_certificate.map(|c| Cert {
                v3: CertV3Presence {
                    request_locator: c.request_locator.is_some(),
                    pinned_items: c.pinned_items.len(),
                    request_entry_digest: !c.request_entry_digest.is_empty(),
                },
                subject: c.subject,
                erased: c.erased,
                held: c.held,
                erased_at: c.erased_at,
                chain_head: c.chain_head,
                issuer_aid: c.issuer_aid,
                signature: c.signature,
            }),
            attestation: pb.chain_head_attestation.map(|a| Attestation {
                attested_len: a.attested_len,
                attested_head: a.attested_head,
                attested_at: a.attested_at,
                issuer_aid: a.issuer_aid,
                digest_schema: a.digest_schema,
                signature: a.signature,
                tenant: a.tenant,
            }),
            manifest: pb.chain_manifest,
            leaf_index: pb.leaf_index,
            leaf_count: pb.leaf_count,
            inclusion_path: pb.inclusion_path,
            decision: pb.payload.map(|p| Decision {
                decision_id: p.decision_id,
                tenant: p.tenant,
                namespace: p.namespace,
                mode: p.mode,
                policy_version: p.policy_version,
                outcome: p.outcome,
                supersedes: p.supersedes,
                sealed_at: p.sealed_at,
                schema_version: p.schema_version,
                ciphertext_digest: p.ciphertext_digest,
                context_digest: p.context_digest,
                participation_digest: p.participation_digest,
                policy_rules_digest: p.policy_rules_digest,
                classification: p.classification,
                participants_digest: p.participants_digest,
                trust_basis_commitment: p.trust_basis_commitment,
                auth_method: p.auth_method,
            }),
            presence: PayloadPresence {
                learning_decision: pb.learning_decision.is_some(),
                learning_outcome: pb.learning_outcome.is_some(),
                budget_breach: pb.budget_breach.is_some(),
                session_lifecycle: pb.session_lifecycle.is_some(),
                event_redriven: pb.event_redriven.is_some(),
                authorize_outcome_recorded: pb.authorize_outcome_recorded.is_some(),
            },
            bytes: raw,
        }
        .with_identity())
    }

    /// Give the event a canonical byte identity.
    ///
    /// **Always** re-encode from the parsed fields, never keep the raw input bytes. Delivery is
    /// at-least-once, and the same event can arrive twice over *different* transports — once as JSON on a
    /// webhook, once as protobuf on a relay. Keying identity on the raw bytes would make those two look
    /// like different events, the second would be read as a second link, and the verifier would cry
    /// forgery over a perfectly healthy stream. Re-encoding through one projection collapses them.
    fn with_identity(mut self) -> Self {
        let pb = SeamEventPb {
            schema_version: "seam-event.v1".into(),
            event_id: self.event_id.clone(),
            occurred_at: self.occurred_at,
            tenant: self.tenant.clone(),
            namespace: self.namespace.clone(),
            // Tags 7 and 9 are identity: two chained copies differing only in their label or session
            // are an impostor wearing a real id, never a duplicate to collapse.
            classification: self.classification.clone(),
            kind: self.kind.clone(),
            session_id: self.session_id.clone(),
            prev_checksum: self.prev_checksum.clone(),
            payload: self.decision.as_ref().map(|d| DecisionSealedPb {
                decision_id: d.decision_id.clone(),
                tenant: d.tenant.clone(),
                namespace: d.namespace.clone(),
                mode: d.mode.clone(),
                policy_version: d.policy_version.clone(),
                outcome: d.outcome.clone(),
                supersedes: d.supersedes.clone(),
                sealed_at: d.sealed_at,
                schema_version: d.schema_version,
                ciphertext_digest: d.ciphertext_digest.clone(),
                // These MUST be carried. Identity is the re-encoded payload, and it is what collapses
                // the same event arriving as JSON on a webhook and as protobuf on a relay into one
                // chain link. Drop a digest column here and two v4 records differing ONLY in
                // `participation_digest` re-encode to identical bytes — the dedup that exists to
                // prevent a false forgery alarm would start erasing evidence instead. This is the one
                // omission in the wire work that fails silently rather than loudly.
                context_digest: d.context_digest.clone(),
                participation_digest: d.participation_digest.clone(),
                policy_rules_digest: d.policy_rules_digest.clone(),
                // Tags 14-17 belong to the dedup identity for the same reason.
                classification: d.classification.clone(),
                participants_digest: d.participants_digest.clone(),
                trust_basis_commitment: d.trust_basis_commitment.clone(),
                auth_method: d.auth_method.clone(),
            }),
            // The FULL payload, not just `action`: identity narrowed to one field would dedup two audit
            // entries that differ only in subject/reason — two events collapsed into one, evidence gone.
            audit_entry: self.audit.as_ref().map(|a| AuditEntryPb {
                action: a.action.clone(),
                subject: a.subject.clone(),
                reason: a.reason.clone(),
                actor: a.actor.clone(),
            }),
            authorize_evaluated: self.authorize.clone(),
            stream_id: self.stream_id.clone(),
            // Tag 28 is deliberately NOT identity (client-surfaces A9): it is an unsealed attribution
            // stamp, and a restamp after a flow revision would otherwise make a redriven chained event
            // a "forgery" at `dedup`. Copies differing only here collapse into one, and `dedup`
            // compares the stamps separately (FLOW_REF_CONFLICT, a warning). Contrast tag 27.
            flow_ref: None,
            // Tag 34 IS identity: it names a chain and a position on it, so a copy relabelled into another
            // chain or position is an impostor, not a duplicate.
            chain_locator: self.chain_locator.clone(),
            // Presence is identity: each present unmodelled slot re-encodes as an EMPTY sub-message,
            // whichever transport delivered it, so one event has one identity over JSON and protobuf
            // alike. Left out, a copy carrying a foreign payload and a clean copy of the same event
            // would dedup into whichever arrived first — and the kind/payload binding would judge
            // only that one.
            learning_decision: self.presence.learning_decision.then(Vec::new),
            learning_outcome: self.presence.learning_outcome.then(Vec::new),
            budget_breach: self.presence.budget_breach.then(Vec::new),
            session_lifecycle: self.presence.session_lifecycle.then(Vec::new),
            event_redriven: self.presence.event_redriven.then(Vec::new),
            authorize_outcome_recorded: self.presence.authorize_outcome_recorded.then(Vec::new),
            erasure_certificate: self.cert.as_ref().map(|c| ErasureCertificatePb {
                subject: c.subject.clone(),
                erased: c.erased.clone(),
                held: c.held.clone(),
                erased_at: c.erased_at,
                chain_head: c.chain_head.clone(),
                issuer_aid: c.issuer_aid.clone(),
                signature: c.signature.clone(),
                // Presence is identity: each present v3 field re-encodes as an empty marker, whichever
                // transport delivered it, so a v3 copy and a v1 copy never dedup into one.
                request_locator: c.v3.request_locator.then(Vec::new),
                pinned_items: vec![Vec::new(); c.v3.pinned_items],
                request_entry_digest: if c.v3.request_entry_digest {
                    vec![0]
                } else {
                    Vec::new()
                },
            }),
            digest: self.digest.clone(),
            checksum: self.checksum.clone(),
            chain_manifest: self.manifest.clone(),
            // Tags 31-33 are identity like tag 34: two copies differing in their batch proof are two
            // claims, and at most one of them folds.
            leaf_index: self.leaf_index,
            leaf_count: self.leaf_count,
            inclusion_path: self.inclusion_path.clone(),
            chain_head_attestation: self.attestation.as_ref().map(|a| ChainHeadAttestationPb {
                attested_len: a.attested_len,
                attested_head: a.attested_head.clone(),
                attested_at: a.attested_at,
                issuer_aid: a.issuer_aid.clone(),
                digest_schema: a.digest_schema,
                signature: a.signature.clone(),
                tenant: a.tenant.clone(),
            }),
        };
        self.bytes = pb.encode_to_vec();
        self
    }

    /// Re-derive the canonical identity after a test edited a parsed event's fields.
    #[cfg(test)]
    pub(crate) fn with_identity_for_tests(self) -> Self {
        self.with_identity()
    }

    /// Where this event sits, for a refusal message: `event <event_id>`, plus
    /// ` (flow_seq F on tenant/flow/env/vV/sS)` when the event carries its Stage B position (tag 34). No
    /// event carries an outbox `seq` (tag 3, deleted at T2), so its id names it, as the runtime's verifier
    /// names it.
    pub fn at(&self) -> At<'_> {
        At(self)
    }

    /// Is this event a link in the chain? **By field presence, per the spec — never by `kind`.**
    pub fn is_link(&self) -> bool {
        self.digest.is_some() && self.checksum.is_some()
    }

    /// Is it legitimately unchained (advisory), rather than pre-cutover history we cannot verify?
    pub fn is_advisory(&self) -> bool {
        if ADVISORY_KINDS.contains(&self.kind.as_str()) {
            return true;
        }
        // The chain anchor: an AUDIT_ENTRY by kind, off-chain by design (spec §AUDIT_ENTRY).
        self.audit
            .as_ref()
            .is_some_and(|a| a.action == "chain_anchor")
    }

    /// Does this build model this event's `kind` at all? **Content coverage only — never linkage.**
    ///
    /// The one place keying on `kind` is correct, and the spec says so in the same breath as forbidding
    /// it for linkage (§Versioning): *"chain verification does not key on `kind` at all … what an
    /// unmodelled `kind` costs is *content* coverage, not linkage"*. [`Event::is_link`] stays presence-keyed
    /// and is the only thing the chain walk consults.
    pub fn is_modelled(&self) -> bool {
        MODELLED_KINDS.contains(&self.kind.as_str())
    }
}

/// The kinds that carry no chain fields BY DESIGN (spec `enum EventKind`, the `ADVISORY`-annotated ones).
///
/// **Must stay equal to the spec's ADVISORY set** (`seam-runtime/docs/specs/seam-event.v1.md`, mirrored
/// by the runtime verifier's `ADVISORY_KINDS` at `seam-runtime/crates/seam-verify/src/main.rs` and its
/// `advisory_kinds_matches_spec_annotations` tripwire). A kind missing here makes the verifier fail a
/// healthy stream carrying it — exactly the `AUTHORIZE_EVALUATED` false refusal this list once shipped
/// with. Pinned by `advisory_kinds_are_pinned_to_the_spec` below.
pub const ADVISORY_KINDS: &[&str] = &[
    "LEARNING_DECISION",
    "LEARNING_OUTCOME",
    "BUDGET_BREACH",
    "SESSION_LIFECYCLE",
    // ADVISORY per spec §AUTHORIZE_EVALUATED (tag 23): the authorize path seals nothing — no record, no
    // DEK, no chain append — so the row carries no digest/checksum by design. Its omission would fail
    // any stream containing a single ESCALATE verdict (emitted unconditionally).
    "AUTHORIZE_EVALUATED",
    // `POLICY_DENIED` (tag 24) is RETIRED (Authorize D3, seam-runtime#2073): a policy refusal is a
    // chained `AUDIT_ENTRY` (`commit.policy_deny`), verified like every other entry. A stream still
    // carrying the old advisory row is pre-cutover history, which the cutover resets rather than tolerates.
    // ADVISORY per spec §EVENT_REDRIVEN (tag 26, runtime #1176): an operator re-drove an existing outbox
    // row by reference; the wrapper carries that row's bytes verbatim, has no digest/checksum and an
    // empty prev_checksum by design. The ORIGINAL row is verified where it sits in the stream; the copy
    // inside the wrapper is never walked as a link (it would read as a replay).
    "EVENT_REDRIVEN",
    // ADVISORY per spec §History reset (tag 35, SB-F3 D-F3-15, seam-runtime#2297): unchained and unsigned,
    // no digest/checksum by design. The runtime verifier lists it too. This build does NOT yet apply the
    // spec's verifier rule (restart the tenant's running heads at the marker and report each reset), so a
    // stream that continues past a marker is refused at the first post-reset genesis link: fail-safe,
    // never a false green. seam-sdk#511.
    "HISTORY_RESET",
    // ADVISORY per spec §AUTHORIZE_OUTCOME_RECORDED (tag 36): what came of one recorded Authorize call, as it
    // was reported. No digest/checksum by design; it proves nothing and joins no decision.
    "AUTHORIZE_OUTCOME_RECORDED",
];

/// Every `kind` this build was written against — the vendored spec's `enum EventKind`, in full.
///
/// **A CONTENT-coverage list, never a linkage one.** Linkage keys on field presence
/// ([`Event::is_link`]) and this list is not consulted there; a kind absent from it is still verified
/// as a link and still advances the running head, exactly as spec §Versioning requires. What the list
/// decides is narrower: whether this build can claim to have checked an event's *payload*. For a kind
/// it has never seen it cannot — there is no payload model to decode into, so the `digest` can be
/// checked against the head but never recomputed from the content it commits to. Spec §Versioning
/// makes disclosing those events a MUST ("MUST disclose such events as unverified content … and MUST
/// NOT fold them into a green claim"); [`crate::verify::ChainReport::unmodelled`] is that disclosure.
///
/// **Being listed here is NOT a claim that the payload is parsed.** Six of these
/// (`LEARNING_DECISION`, `LEARNING_OUTCOME`, `BUDGET_BREACH`, `SESSION_LIFECYCLE`, `EVENT_REDRIVEN`,
/// `AUTHORIZE_OUTCOME_RECORDED`) have no content
/// slot on [`Event`] at all — only a presence bit in [`PayloadPresence`], for the kind/payload binding. They are ADVISORY — they carry no `digest`/`checksum` by design, so they are
/// never links, and content coverage is a question that does not arise for them. The claim this list
/// makes is only that the kind was **known when this build shipped**, which is precisely what
/// §Versioning's "unmodelled" means: a kind from a later additive spec revision.
///
/// The fail-safe direction is the default: a kind missing here is disclosed as unverified content.
/// The dangerous direction is a kind listed here that this build does not in fact understand — which
/// is why the list is pinned to the vendored spec by `modelled_kinds_are_pinned_to_the_spec` rather
/// than grown by hand. When the runtime adds a kind, refreshing the vendored copy turns that test
/// red, and the remedy is a DECISION (model the payload, or accept the coverage gap in writing) —
/// not a one-line append.
pub const MODELLED_KINDS: &[&str] = &[
    "DECISION_SEALED",
    "AUDIT_ENTRY",
    "LEARNING_DECISION",
    "LEARNING_OUTCOME",
    "BUDGET_BREACH",
    "ERASURE_CERTIFICATE",
    "CHAIN_HEAD_ATTESTATION",
    "SESSION_LIFECYCLE",
    "AUTHORIZE_EVALUATED",
    // Chained on the tenant chain (`chain_bundle` v2): payload, signature, entry digest and the D-163
    // tenant-head position are all checked (`crate::manifest`).
    "CHAIN_MANIFEST",
    // Advisory, like the four above with no slot on `Event`: no digest, so content coverage does not
    // arise. Its `event` bytes are a verbatim copy of a row this walk verifies in place — never decoded here.
    "EVENT_REDRIVEN",
    // Advisory too: no digest, so content coverage does not arise, and its content is not read.
    "AUTHORIZE_OUTCOME_RECORDED",
];

/// `seam.api.v1.Commitment`, the public form of a sealed record, field for field as the contract numbers
/// it. Enums stay numbers here: the reader refuses one it does not know.
#[derive(Clone, PartialEq, Message)]
pub struct CommitmentPb {
    #[prost(string, tag = "1")]
    pub id: String,
    #[prost(string, tag = "2")]
    pub action: String,
    #[prost(string, tag = "3")]
    pub authority: String,
    #[prost(string, tag = "4")]
    pub auth_method: String,
    #[prost(string, tag = "5")]
    pub trust_basis: String,
    #[prost(string, optional, tag = "6")]
    pub supersedes: Option<String>,
    #[prost(bytes = "vec", tag = "7")]
    pub signed_artifact: Vec<u8>,
    #[prost(string, tag = "8")]
    pub committer: String,
    #[prost(bytes = "vec", tag = "9")]
    pub explanation_digest: Vec<u8>,
    #[prost(message, repeated, tag = "10")]
    pub explanation: Vec<ExplanationEntryPb>,
    #[prost(bytes = "vec", optional, tag = "11")]
    pub governing_doc_sha256: Option<Vec<u8>>,
    #[prost(message, optional, tag = "12")]
    pub selection: Option<SelectionPb>,
    #[prost(message, optional, tag = "13")]
    pub gate: Option<GatePb>,
    #[prost(string, optional, tag = "14")]
    pub env: Option<String>,
    #[prost(message, optional, tag = "15")]
    pub gate_v2: Option<GatePb>,
    #[prost(message, optional, tag = "16")]
    pub items: Option<ItemsPb>,
    #[prost(message, optional, tag = "17")]
    pub requester: Option<RequesterPb>,
}

#[derive(Clone, PartialEq, Message)]
pub struct ExplanationEntryPb {
    #[prost(int32, tag = "1")]
    pub kind: i32,
    #[prost(string, tag = "2")]
    pub participant: String,
    #[prost(string, tag = "3")]
    pub proposal_id: String,
    #[prost(string, tag = "4")]
    pub value: String,
    #[prost(string, tag = "5")]
    pub reason: String,
    #[prost(double, optional, tag = "6")]
    pub confidence: Option<f64>,
    #[prost(string, optional, tag = "7")]
    pub rationale_ref: Option<String>,
    #[prost(message, optional, tag = "8")]
    pub voter_verification: Option<VoterVerificationPb>,
}

#[derive(Clone, PartialEq, Message)]
pub struct VoterVerificationPb {
    #[prost(int32, tag = "1")]
    pub method: i32,
    #[prost(string, tag = "2")]
    pub principal: String,
    #[prost(bytes = "vec", tag = "3")]
    pub content_digest: Vec<u8>,
    #[prost(uint64, tag = "4")]
    pub issued_at_ms: u64,
    #[prost(uint64, tag = "5")]
    pub expires_at_ms: u64,
    #[prost(bytes = "vec", tag = "6")]
    pub signature: Vec<u8>,
    #[prost(bytes = "vec", tag = "7")]
    pub signer_certificate: Vec<u8>,
    #[prost(string, tag = "8")]
    pub tenant: String,
    #[prost(string, tag = "9")]
    pub namespace: String,
    #[prost(string, tag = "10")]
    pub session_id: String,
    #[prost(uint64, tag = "11")]
    pub opened_at_millis: u64,
    #[prost(string, tag = "12")]
    pub issuer: String,
    #[prost(string, tag = "13")]
    pub audience: String,
    #[prost(uint64, tag = "14")]
    pub accepted_at_ms: u64,
}

/// A Gate body, exact bytes.
#[derive(Clone, PartialEq, Message)]
pub struct GatePb {
    #[prost(bytes = "vec", tag = "1")]
    pub body: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct SelectionPb {
    #[prost(string, tag = "1")]
    pub rule: String,
    #[prost(uint32, tag = "2")]
    pub rule_version: u32,
    #[prost(uint32, tag = "3")]
    pub default_weight: u32,
    #[prost(message, repeated, tag = "4")]
    pub weights: Vec<SelectionWeightPb>,
    #[prost(string, tag = "5")]
    pub tie: String,
    #[prost(string, tag = "6")]
    pub abstention: String,
    #[prost(uint32, tag = "7")]
    pub min_ballots: u32,
    #[prost(string, tag = "8")]
    pub policy_version: String,
    #[prost(bytes = "vec", tag = "9")]
    pub rules_digest: Vec<u8>,
    #[prost(string, repeated, tag = "10")]
    pub participants: Vec<String>,
    #[prost(string, repeated, tag = "11")]
    pub on_behalf_of: Vec<String>,
    #[prost(message, repeated, tag = "12")]
    pub context: Vec<SelectionContextPb>,
    #[prost(string, tag = "13")]
    pub winner_proposal_id: String,
    #[prost(bytes = "vec", optional, tag = "14")]
    pub statement_digest: Option<Vec<u8>>,
}

#[derive(Clone, PartialEq, Message)]
pub struct SelectionWeightPb {
    #[prost(string, tag = "1")]
    pub participant: String,
    #[prost(uint32, tag = "2")]
    pub weight: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct SelectionContextPb {
    #[prost(string, tag = "1")]
    pub ctx_ref: String,
    #[prost(string, tag = "2")]
    pub content_hash: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct ItemsPb {
    #[prost(bytes = "vec", tag = "1")]
    pub digest: Vec<u8>,
    #[prost(uint32, repeated, tag = "2")]
    pub critical_types: Vec<u32>,
    #[prost(bytes = "vec", optional, tag = "3")]
    pub raw: Option<Vec<u8>>,
}

#[derive(Clone, PartialEq, Message)]
pub struct RequesterPb {
    #[prost(bytes = "vec", tag = "1")]
    pub digest: Vec<u8>,
    #[prost(bytes = "vec", optional, tag = "2")]
    pub raw: Option<Vec<u8>>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    /// Spec-sync tripwire, mirroring the runtime verifier's `advisory_kinds_matches_spec_annotations`
    /// (`seam-runtime/crates/seam-verify/src/main.rs`, which pins its list against the ADVISORY-annotated
    /// `enum EventKind` block of `docs/specs/seam-event.v1.md`).
    ///
    /// Two layers, so it bites in every environment:
    ///
    /// 1. **Always** — the list is pinned against the hardcoded expected set below. A kind can only be
    ///    added/removed here by ALSO editing this test, and the loud names point straight at the spec
    ///    section to reconcile against.
    /// 2. **Always, against the spec text itself** — the list is additionally checked EQUAL to the
    ///    spec's own ADVISORY annotations, parsed the same way the runtime tripwire parses them, read
    ///    from the VENDORED copy at `docs/seam-event.v1.md`.
    ///
    ///    That source used to be a sibling `../../seam-runtime` working tree, and it was the wrong
    ///    one in both directions. A working tree is whatever branch someone last checked out: it made
    ///    this test fail against a current `ADVISORY_KINDS` when the sibling sat on an older branch,
    ///    and — the direction that matters — it would PASS a stale `ADVISORY_KINDS` against an equally
    ///    stale sibling. It also skipped entirely in CI, where no sibling is ever checked out, so the
    ///    layer billed as "the spec itself" ran nowhere reliable and reached no pull request.
    ///
    ///    The vendored copy has neither problem. It is always present (it ships inside this crate, so
    ///    a third party building standalone gets it too — independence is the product claim), and it
    ///    is not merely assumed current: `scripts/check_vendored_spec.py` proves it byte-identical to
    ///    the runtime's own file at a named commit AND at the tracked ref's tip, over the GitHub API,
    ///    in the `spec-pin` CI job. Comparing against it is not circular — `ADVISORY_KINDS` and the
    ///    vendored markdown are independent artifacts, and the thing that keeps the markdown honest
    ///    lives outside this crate entirely.
    ///
    ///    `SEAM_RUNTIME_DIR` still overrides the path, for deliberately checking against a runtime
    ///    checkout. A set-but-wrong one stays a hard FAILURE: someone asked for the check, and
    ///    silently skipping it would keep a broken gate green.
    #[test]
    fn advisory_kinds_are_pinned_to_the_spec() {
        // Layer 1 — the hardcoded pin. Reconcile ONLY against seam-event.v1.md `enum EventKind`'s
        // ADVISORY annotations (the runtime tripwire enforces that side of the equality).
        let expected: BTreeSet<&str> = [
            "LEARNING_DECISION",
            "LEARNING_OUTCOME",
            "BUDGET_BREACH",
            "SESSION_LIFECYCLE",
            "AUTHORIZE_EVALUATED",
            "EVENT_REDRIVEN",
            "HISTORY_RESET",
            "AUTHORIZE_OUTCOME_RECORDED",
        ]
        .into();
        let ours: BTreeSet<&str> = ADVISORY_KINDS.iter().copied().collect();
        assert_eq!(
            ours, expected,
            "ADVISORY_KINDS drifted from the expected set. Reconcile with the spec's ADVISORY-annotated \
             EventKinds (seam-runtime/docs/specs/seam-event.v1.md) — a kind advisory in the spec but \
             missing here makes the verifier fail a healthy stream (the AUTHORIZE_EVALUATED regression); \
             one here but not in the spec would green an unverifiable stream."
        );

        // Layer 2 — the spec itself. Shares ONE parse of the `enum EventKind` block with
        // `modelled_kinds_are_pinned_to_the_spec` (see `spec_event_kinds`); this side filters the
        // block down to the ADVISORY-annotated lines, that one keeps all of them.
        let (spec_path, spec_set) = spec_event_kinds(|l| l.contains("ADVISORY"));
        let ours: BTreeSet<String> = ADVISORY_KINDS.iter().map(|s| (*s).to_owned()).collect();
        assert_eq!(
            ours,
            spec_set,
            "ADVISORY_KINDS must equal the spec's ADVISORY-annotated EventKinds ({})",
            spec_path.display()
        );
    }

    /// The twin of `advisory_kinds_are_pinned_to_the_spec`, one axis over: that test pins the
    /// ADVISORY-annotated SUBSET, this one pins the WHOLE `enum EventKind`.
    ///
    /// It exists because `MODELLED_KINDS` has a silent failure mode the advisory list does not. The
    /// unverified-content counter is fail-safe against *omission* — a kind nobody added here is
    /// disclosed, which is the correct answer — so nothing ever goes red to announce that the spec
    /// grew a kind. Without this test the counter would simply start reporting production traffic as
    /// unverified content, on a stream that is perfectly healthy, and the first person to notice
    /// would be an auditor reading a coverage number rather than a maintainer reading a red build.
    ///
    /// So the trigger is deliberately the vendored-copy refresh: `scripts/check_vendored_spec.py`
    /// forces that copy to track the runtime's file, and the moment it carries a kind this build does
    /// not list, this test fails and names it. The remedy is a DECISION — model the payload, or
    /// record in the PR why this SDK does not — exactly the rule `CLAUDE.md` states for a field the
    /// stubs carry and the manifest does not. Appending the name to silence the test, without either,
    /// converts a disclosed coverage gap into an undisclosed one, which is the whole thing the
    /// counter exists to prevent.
    ///
    /// Parsed from the same vendored copy and with the same reasoning as the advisory tripwire above
    /// (see its doc comment for why a sibling working tree was the wrong source in both directions);
    /// `SEAM_RUNTIME_DIR` overrides identically, and a set-but-wrong one is a hard failure.
    #[test]
    fn modelled_kinds_are_pinned_to_the_spec() {
        // Layer 1 — the hardcoded pin. Reconcile ONLY against the spec's `enum EventKind`.
        let expected: BTreeSet<&str> = [
            "DECISION_SEALED",
            "AUDIT_ENTRY",
            "LEARNING_DECISION",
            "LEARNING_OUTCOME",
            "BUDGET_BREACH",
            "ERASURE_CERTIFICATE",
            "CHAIN_HEAD_ATTESTATION",
            "SESSION_LIFECYCLE",
            "AUTHORIZE_EVALUATED",
            "EVENT_REDRIVEN",
            "CHAIN_MANIFEST",
            "AUTHORIZE_OUTCOME_RECORDED",
        ]
        .into();
        let ours: BTreeSet<&str> = MODELLED_KINDS.iter().copied().collect();
        assert_eq!(
            ours, expected,
            "MODELLED_KINDS drifted from the expected set."
        );

        // Layer 2 — the spec itself. Same source, same override, same no-skip rule as the advisory
        // tripwire; see `spec_event_kinds` for why there is no environment in which this cannot read.
        //
        // The one recorded gap: `HISTORY_RESET` (tag 35, SB-F3, seam-runtime#2297). Its payload (epoch,
        // reason, reset_at) is not modelled and the spec's reset rule is not applied, so a marker is
        // disclosed as unverified content (`ChainReport::unmodelled`), never folded into a green claim.
        // Remove the entry when seam-sdk#511 models it. (`CHAIN_MANIFEST`, the previous gap, is modelled
        // since W5, rt#1910.)
        const RECORDED_UNMODELLED: &[&str] = &["HISTORY_RESET"];
        let (spec_path, spec_set) = spec_event_kinds(|l| {
            !RECORDED_UNMODELLED
                .iter()
                .any(|k| l.trim_start().starts_with(k))
        });
        let ours: BTreeSet<String> = MODELLED_KINDS.iter().map(|s| (*s).to_owned()).collect();
        assert_eq!(
            ours,
            spec_set,
            "MODELLED_KINDS must equal the spec's FULL enum EventKind ({}). A kind in the spec but \
             not here is a CONTENT-coverage gap: this build cannot recompute its payload, so every \
             such event on a live stream is disclosed as unverified content (spec §Versioning) even \
             though the stream is healthy. Decide — model the payload, or record in the PR why this \
             SDK does not — and only then add the name. Adding it to silence this test claims \
             coverage that does not exist, which is the failure the disclosure exists to prevent. \
             (Linkage is unaffected either way: it keys on field presence, never on kind.)",
            spec_path.display()
        );
    }

    /// The vendored spec's `enum EventKind` block, filtered by `keep` over the raw declaration line.
    ///
    /// Shared by both kind tripwires so there is exactly ONE parse of that block to get wrong:
    /// `advisory_kinds_are_pinned_to_the_spec` passes `|l| l.contains("ADVISORY")`, this one passes
    /// everything. Returns the path too, so a failure names the file it read.
    fn spec_event_kinds(keep: impl Fn(&str) -> bool) -> (std::path::PathBuf, BTreeSet<String>) {
        let spec_path = match std::env::var("SEAM_RUNTIME_DIR") {
            Ok(dir) => {
                let p = std::path::PathBuf::from(dir).join("docs/specs/seam-event.v1.md");
                assert!(
                    p.is_file(),
                    "SEAM_RUNTIME_DIR is set but {} does not exist. It was set on purpose; skipping \
                     would keep a broken spec-sync gate green forever.",
                    p.display()
                );
                p
            }
            // No skip path — the vendored copy ships with this crate. See the advisory tripwire.
            Err(_) => {
                let p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .join("docs/seam-event.v1.md");
                assert!(
                    p.is_file(),
                    "{} is missing. It is the vendored spec this crate documents itself against; \
                     without it there is nothing to check the kind lists against, and a silent skip \
                     here is how the AUTHORIZE_EVALUATED regression shipped.",
                    p.display()
                );
                p
            }
        };
        let spec = std::fs::read_to_string(&spec_path).expect("read seam-event.v1.md");
        let body = spec
            .split_once("enum EventKind {")
            .expect("spec must declare `enum EventKind {`")
            .1
            .split_once('}')
            .expect("`enum EventKind {` must be closed by `}`")
            .0;
        let set: BTreeSet<String> = body
            .lines()
            .filter(|l| keep(l))
            .filter_map(|l| l.split_whitespace().next())
            .filter(|t| !t.is_empty() && t.chars().all(|c| c.is_ascii_uppercase() || c == '_'))
            .map(str::to_owned)
            .collect();
        (spec_path, set)
    }

    fn b64e(b: &[u8]) -> String {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(b)
    }

    /// An AUTHORIZE_EVALUATED event must be recognized on BOTH transports — decoded from base64 protobuf
    /// (tag 23) and from the JSON projection — classify as advisory, and canonicalize to the SAME identity
    /// bytes (so an at-least-once redelivery over the other transport dedups instead of doubling).
    #[test]
    fn authorize_evaluated_is_advisory_on_both_transports() {
        let pb = SeamEventPb {
            schema_version: "seam-event.v1".into(),
            event_id: "az01#az#7".into(),
            occurred_at: 1_700,
            tenant: "acme".into(),
            namespace: "fraud".into(),
            kind: "AUTHORIZE_EVALUATED".into(),
            authorize_evaluated: Some(AuthorizeEvaluatedPb {
                authorize_id: "az01".into(),
                client_request_id: None,
                agent_aid: "aid:pubkey:agent".into(),
                agent_id: "agent-1".into(),
                tool_name: "payments.transfer".into(),
                tool_input_digest: "sha256:00".into(),
                verdict: "ESCALATE".into(),
                reason: "amount_over_floor".into(),
                policy_version: "p1".into(),
                subject_digests: Vec::new(),
                outcome: None,
                record_stored: false,
            }),
            ..Default::default()
        };
        let from_pb = Event::parse(&b64e(&pb.encode_to_vec())).expect("pb transport must parse");
        assert!(from_pb.is_advisory(), "AUTHORIZE_EVALUATED is advisory");
        assert!(!from_pb.is_link());
        assert_eq!(
            from_pb.authorize.as_ref().map(|a| a.verdict.as_str()),
            Some("ESCALATE"),
            "the tag-23 payload must be decoded, not skipped"
        );

        let json = r#"{"schema_version":"seam-event.v1","event_id":"az01#az#7",
            "occurred_at":1700,"tenant":"acme","namespace":"fraud","kind":"AUTHORIZE_EVALUATED",
            "prev_checksum":"","authorize_evaluated":{"authorize_id":"az01",
            "agent_aid":"aid:pubkey:agent","agent_id":"agent-1","tool_name":"payments.transfer",
            "tool_input_digest":"sha256:00","verdict":"ESCALATE","reason":"amount_over_floor",
            "policy_version":"p1"}}"#
            .replace('\n', "");
        let from_json = Event::parse(&json).expect("JSON transport must parse");
        assert!(from_json.is_advisory());
        assert_eq!(
            from_pb.bytes, from_json.bytes,
            "one event, two transports — the canonical identity must collapse them"
        );
    }

    /// `subject_digests` (AUTHORIZE_EVALUATED tag 11) is unsealed — nothing verifies it — but it is part
    /// of the canonical identity, so it must survive BOTH transports to the same bytes, and a difference
    /// in it must NOT dedup two events into one.
    #[test]
    fn subject_digests_are_identity_on_both_transports() {
        let mk_pb = |subjects: &[&str]| SeamEventPb {
            schema_version: "seam-event.v1".into(),
            event_id: "az02#az#8".into(),
            occurred_at: 1_700,
            tenant: "acme".into(),
            namespace: "fraud".into(),
            kind: "AUTHORIZE_EVALUATED".into(),
            authorize_evaluated: Some(AuthorizeEvaluatedPb {
                authorize_id: "az02".into(),
                agent_aid: "aid:pubkey:agent".into(),
                agent_id: "agent-1".into(),
                tool_name: "payments.transfer".into(),
                tool_input_digest: "sha256:00".into(),
                verdict: "ALLOW".into(),
                policy_version: "p1".into(),
                subject_digests: subjects.iter().map(|s| s.to_string()).collect(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let parse = |pb: &SeamEventPb| Event::parse(&b64e(&pb.encode_to_vec())).expect("pb parses");

        let from_pb = parse(&mk_pb(&["hmac-sha256:k1:aa", "hmac-sha256:k1:bb"]));
        assert_eq!(
            from_pb.authorize.as_ref().map(|a| a.subject_digests.len()),
            Some(2),
            "tag 11 must be decoded, not skipped"
        );

        let json = r#"{"schema_version":"seam-event.v1","event_id":"az02#az#8",
            "occurred_at":1700,"tenant":"acme","namespace":"fraud","kind":"AUTHORIZE_EVALUATED",
            "prev_checksum":"","authorize_evaluated":{"authorize_id":"az02",
            "agent_aid":"aid:pubkey:agent","agent_id":"agent-1","tool_name":"payments.transfer",
            "tool_input_digest":"sha256:00","verdict":"ALLOW","policy_version":"p1",
            "subject_digests":["hmac-sha256:k1:aa","hmac-sha256:k1:bb"]}}"#
            .replace('\n', "");
        let from_json = Event::parse(&json).expect("JSON transport must parse");
        assert_eq!(
            from_pb.bytes, from_json.bytes,
            "one event, two transports — subject_digests must reach the same identity"
        );

        let base = &from_pb.bytes;
        let other_subjects = parse(&mk_pb(&["hmac-sha256:k1:aa", "hmac-sha256:k1:cc"]));
        assert_ne!(
            base, &other_subjects.bytes,
            "subject_digests must reach the canonical bytes"
        );
    }

    /// Tag 10 (`subject_digest`) is reserved since runtime 0.121.0 (seam-runtime#1959): `subject_digests`
    /// (tag 11) is the one carrier. A row that still carries tag 10 — an older producer, or a JSON row with
    /// the legacy key — must parse, and the stray value must reach NOTHING: the same canonical bytes as the
    /// row without it, on both transports. Otherwise two copies of one event (old and new producer) would
    /// stop deduplicating, and a verifier that kept the field would disagree with the runtime's.
    #[test]
    fn reserved_subject_digest_tag_10_carries_nothing() {
        let pb = SeamEventPb {
            schema_version: "seam-event.v1".into(),
            event_id: "az03#az#9".into(),
            occurred_at: 1_700,
            tenant: "acme".into(),
            namespace: "fraud".into(),
            kind: "AUTHORIZE_EVALUATED".into(),
            authorize_evaluated: Some(AuthorizeEvaluatedPb {
                authorize_id: "az03".into(),
                agent_aid: "aid:pubkey:agent".into(),
                agent_id: "agent-1".into(),
                tool_name: "payments.transfer".into(),
                tool_input_digest: "sha256:00".into(),
                verdict: "ALLOW".into(),
                policy_version: "p1".into(),
                subject_digests: vec!["hmac-sha256:k1:aa".into()],
                ..Default::default()
            }),
            ..Default::default()
        };
        let clean = pb.encode_to_vec();

        // A legacy producer's tag 10. Protobuf merges repeated occurrences of an embedded message, so a
        // second envelope tag 23 holding only `subject_digest = 10` merges into the same payload, exactly
        // as if the producer had written it inline.
        let legacy = b"hmac-sha256:k1:aa";
        let mut inner = vec![(10 << 3) | 2, legacy.len() as u8];
        inner.extend_from_slice(legacy);
        let mut with_tag_10 = clean.clone();
        with_tag_10.extend_from_slice(&[(23 << 3) | 2, 0x01, inner.len() as u8]);
        with_tag_10.extend_from_slice(&inner);

        let from_clean = Event::parse(&b64e(&clean)).expect("pb parses");
        let from_legacy =
            Event::parse(&b64e(&with_tag_10)).expect("a stray tag 10 must still parse");
        assert_eq!(
            from_legacy.authorize.as_ref().map(|a| a.verdict.as_str()),
            Some("ALLOW"),
            "the merged occurrence must land on the same tag-23 payload, not replace it"
        );
        assert_eq!(
            from_clean.bytes, from_legacy.bytes,
            "a reserved tag 10 must not reach the canonical bytes"
        );

        let json = |legacy_key: &str| {
            format!(
                r#"{{"schema_version":"seam-event.v1","event_id":"az03#az#9","occurred_at":1700,"tenant":"acme","namespace":"fraud","kind":"AUTHORIZE_EVALUATED","prev_checksum":"","authorize_evaluated":{{"authorize_id":"az03","agent_aid":"aid:pubkey:agent","agent_id":"agent-1","tool_name":"payments.transfer","tool_input_digest":"sha256:00","verdict":"ALLOW","policy_version":"p1",{legacy_key}"subject_digests":["hmac-sha256:k1:aa"]}}}}"#
            )
        };
        let json_clean = Event::parse(&json("")).expect("JSON parses");
        let json_legacy = Event::parse(&json(r#""subject_digest":"hmac-sha256:k1:aa","#))
            .expect("a legacy subject_digest key must still parse");
        assert_eq!(
            json_clean.bytes, json_legacy.bytes,
            "a legacy subject_digest key must not reach the canonical bytes"
        );
        assert_eq!(
            from_clean.bytes, json_clean.bytes,
            "one event, two transports — the canonical identity must collapse them"
        );
    }
    /// `stream_id` (envelope tag 27, k8s P7) is unsealed and canonical identity: one event reaches the same bytes over both transports, two events that differ only in their
    /// stream are two events, and an event written before the field (absent) is the empty stream.
    #[test]
    fn stream_id_is_identity_on_both_transports() {
        let mk_pb = |stream_id: &str| SeamEventPb {
            schema_version: "seam-event.v1".into(),
            event_id: "prd/az03#az#9".into(),
            occurred_at: 1_700,
            tenant: "acme".into(),
            namespace: "fraud".into(),
            kind: "AUTHORIZE_EVALUATED".into(),
            authorize_evaluated: Some(AuthorizeEvaluatedPb {
                authorize_id: "az03".into(),
                verdict: "DENY".into(),
                reason: "over limit".into(),
                ..Default::default()
            }),
            stream_id: stream_id.into(),
            ..Default::default()
        };
        let parse = |pb: &SeamEventPb| Event::parse(&b64e(&pb.encode_to_vec())).expect("pb parses");

        let from_pb = parse(&mk_pb("prd"));
        assert_eq!(from_pb.stream_id, "prd", "tag 27 must be decoded");

        let json = r#"{"schema_version":"seam-event.v1","event_id":"prd/az03#az#9",
            "occurred_at":1700,"tenant":"acme","namespace":"fraud","kind":"AUTHORIZE_EVALUATED",
            "prev_checksum":"","stream_id":"prd","authorize_evaluated":{
            "authorize_id":"az03","verdict":"DENY","reason":"over limit"}}"#
            .replace('\n', "");
        let from_json = Event::parse(&json).expect("JSON transport must parse");
        assert_eq!(
            from_pb.bytes, from_json.bytes,
            "one event, two transports — stream_id must reach the same identity"
        );

        assert_ne!(
            from_pb.bytes,
            parse(&mk_pb("partner")).bytes,
            "stream_id must reach the canonical bytes"
        );
        let legacy = json.replace(r#""stream_id":"prd","#, "");
        assert_eq!(
            parse(&mk_pb("")).bytes,
            Event::parse(&legacy)
                .expect("a pre-field JSON event parses")
                .bytes,
            "absent and empty are one value on both transports"
        );
    }

    /// The v4 digest columns (tags 11-17) must survive BOTH transports, land in the slots their tag names,
    /// and canonicalize to the same identity.
    ///
    /// The slot assertions are the point. `context_digest` and `participation_digest` are adjacent,
    /// identically typed and identically sized, so a mapping that reads tag 12 into `context_digest`
    /// compiles, parses, and produces a perfectly well-formed record. Nothing but distinct values and
    /// a direct check can see it — and a swap on the PROTOBUF arm in particular is invisible to every
    /// stream-level test in this crate, because those all synthesize the JSON projection.
    #[test]
    fn the_v4_columns_survive_both_transports_and_land_in_the_slots_their_tags_name() {
        let ctx = vec![0x11u8; 32];
        let part = vec![0x22u8; 32];
        let rules = vec![0x33u8; 32];
        let cipher = vec![0x44u8; 32];
        let roster = vec![0x55u8; 32];

        let pb = SeamEventPb {
            schema_version: "seam-event.v1".into(),
            event_id: "d1#7".into(),
            occurred_at: 1_700,
            tenant: "acme".into(),
            namespace: "fraud".into(),
            kind: "DECISION_SEALED".into(),
            payload: Some(DecisionSealedPb {
                decision_id: "dec:v4".into(),
                tenant: "acme".into(),
                namespace: "fraud".into(),
                mode: None,
                policy_version: None,
                outcome: "Resolved".into(),
                supersedes: None,
                sealed_at: 1_700_000_000_000,
                schema_version: 4,
                ciphertext_digest: cipher.clone(),
                context_digest: ctx.clone(),
                participation_digest: part.clone(),
                policy_rules_digest: rules.clone(),
                classification: "Internal".into(),
                participants_digest: roster.clone(),
                trust_basis_commitment: "hmac-sha256:k1:ab".into(),
                auth_method: "aitp-pinned-handshake".into(),
            }),
            ..Default::default()
        };
        let from_pb = Event::parse(&b64e(&pb.encode_to_vec())).expect("pb transport must parse");
        let d = from_pb.decision.as_ref().expect("a decision payload");
        assert_eq!(d.context_digest, ctx, "tag 11");
        assert_eq!(d.participation_digest, part, "tag 12");
        assert_eq!(d.policy_rules_digest, rules, "tag 13");
        assert_eq!(d.classification, "Internal", "tag 14");
        assert_eq!(d.participants_digest, roster, "tag 15");
        assert_eq!(d.trust_basis_commitment, "hmac-sha256:k1:ab", "tag 16");
        assert_eq!(d.auth_method, "aitp-pinned-handshake", "tag 17");

        let json = format!(
            r#"{{"schema_version":"seam-event.v1","event_id":"d1#7","occurred_at":1700,
            "tenant":"acme","namespace":"fraud","kind":"DECISION_SEALED","prev_checksum":"",
            "payload":{{"decision_id":"dec:v4","tenant":"acme","namespace":"fraud",
            "outcome":"Resolved","sealed_at":1700000000000,"schema_version":4,
            "ciphertext_digest":"{}","context_digest":"{}","participation_digest":"{}",
            "policy_rules_digest":"{}","classification":"Internal","participants_digest":"{}",
            "trust_basis_commitment":"hmac-sha256:k1:ab","auth_method":"aitp-pinned-handshake"}}}}"#,
            b64e(&cipher),
            b64e(&ctx),
            b64e(&part),
            b64e(&rules),
            b64e(&roster)
        )
        .replace('\n', "");
        let from_json = Event::parse(&json).expect("JSON transport must parse");
        let j = from_json.decision.as_ref().expect("a decision payload");
        assert_eq!(j.context_digest, ctx, "tag 11 (JSON)");
        assert_eq!(j.participation_digest, part, "tag 12 (JSON)");
        assert_eq!(j.policy_rules_digest, rules, "tag 13 (JSON)");
        assert_eq!(j.classification, "Internal", "tag 14 (JSON)");
        assert_eq!(j.participants_digest, roster, "tag 15 (JSON)");
        assert_eq!(
            j.trust_basis_commitment, "hmac-sha256:k1:ab",
            "tag 16 (JSON)"
        );
        assert_eq!(j.auth_method, "aitp-pinned-handshake", "tag 17 (JSON)");

        assert_eq!(
            from_pb.bytes, from_json.bytes,
            "one v4 event, two transports — the canonical identity must collapse them, which it can \
             only do if `with_identity` carries every digest column"
        );
    }

    /// Absent and present-and-empty are ONE thing on tags 11/12/13 — absent — and present-and-set is the
    /// other. This comment (and this test's name) asserted the opposite three-state reading until
    /// seam-runtime#435 pinned the rule; the body below always had to change with it, so leaving the
    /// prose behind would have left the file arguing with itself.
    ///
    /// The retracted argument was that folding `""` into absent would report a malformed record as a
    /// strip. It does reclassify that diagnostic — and the spec sanctions exactly that: telling
    /// "omitted" from "explicitly-encoded-empty" requires reading raw wire bytes rather than a decoded
    /// message, and "both inputs verify identically either way; only the diagnostic differs". What the
    /// old reading actually cost was worse than a diagnostic: it made a zero-length tag 13 — a
    /// legitimate absent policy — a MALFORMED refusal, failing records the contract calls valid.
    #[test]
    fn the_v4_columns_read_a_missing_key_and_an_empty_one_as_the_same_absence() {
        let parse = |field: &str| {
            Event::parse(&format!(
                r#"{{"schema_version":"seam-event.v1","event_id":"d1#7",
                   "kind":"DECISION_SEALED","prev_checksum":"","payload":{{"decision_id":"dec:v4",
                   "tenant":"acme","namespace":"fraud","outcome":"Resolved","sealed_at":1,
                   "schema_version":4{field}}}}}"#
            ))
            .expect("parse")
            .decision
            .expect("a decision payload")
        };
        // Missing key and `""` are the SAME state — absent — matching the wire's total `len == 0`
        // rule. This assertion read the opposite way (`""` stays present) until seam-runtime#435
        // pinned the JSON projection to the same rule as the wire. Keeping them distinct here meant
        // a webhook consumer and a wire consumer could disagree about absence on the same record,
        // and so recompute two different digests from it — each believing the other's was tampered.
        assert!(
            parse("").context_digest.is_empty(),
            "an absent key is absent"
        );
        assert!(
            parse(r#","context_digest":"""#).context_digest.is_empty(),
            "a present-but-empty key means absent too — missing/`\"\"` are one state, not two"
        );
    }

    /// Two chained AUDIT_ENTRY events differing ONLY in the payload's subject/reason/actor are two
    /// DIFFERENT events. Identity narrowed to `action` alone deduped them into one — evidence discarded,
    /// and an impostor wearing a real id invisible.
    #[test]
    fn audit_entries_differing_only_in_subject_or_reason_are_distinct_identities() {
        let entry = |subject: &str, reason: &str, actor: Option<&str>| {
            let actor = actor
                .map(|a| format!(r#","actor":{}"#, serde_json::to_string(a).unwrap()))
                .unwrap_or_default();
            Event::parse(&format!(
                r#"{{"schema_version":"seam-event.v1","event_id":"a1","kind":"AUDIT_ENTRY",
                   "prev_checksum":"","audit_entry":{{"action":"execute.scope_deny",
                   "subject":"{subject}","reason":"{reason}"{actor}}}}}"#
            ))
            .expect("parse audit entry")
        };
        let base = entry("agent-1", "scope", None);
        assert_ne!(base.bytes, entry("agent-2", "scope", None).bytes, "subject");
        assert_ne!(base.bytes, entry("agent-1", "other", None).bytes, "reason");
        assert_ne!(
            base.bytes,
            entry("agent-1", "scope", Some("op@x")).bytes,
            "actor"
        );
        // And byte-identical redeliveries still collapse.
        assert_eq!(base.bytes, entry("agent-1", "scope", None).bytes);
    }

    /// Presence decode for each of the six unmodelled slots (tags 14, 15, 17, 21, 26, 36), on both
    /// transports: the slot sets exactly its own bit and no other, its content is never needed, and
    /// JSON `null` is absence.
    #[test]
    fn each_unmodelled_payload_slot_decodes_as_presence_only() {
        let bit = |p: &PayloadPresence, tag: u32| match tag {
            14 => p.learning_decision,
            15 => p.learning_outcome,
            17 => p.budget_breach,
            21 => p.session_lifecycle,
            26 => p.event_redriven,
            36 => p.authorize_outcome_recorded,
            _ => unreachable!(),
        };
        for (tag, key) in [
            (14u32, "learning_decision"),
            (15, "learning_outcome"),
            (17, "budget_breach"),
            (21, "session_lifecycle"),
            (26, "event_redriven"),
            (36, "authorize_outcome_recorded"),
        ] {
            // Protobuf: the envelope, then the slot hand-appended as a length-delimited field whose
            // body is arbitrary bytes this crate has no model for.
            let mut raw = SeamEventPb {
                schema_version: "seam-event.v1".into(),
                event_id: "e".into(),
                kind: "K".into(),
                ..Default::default()
            }
            .encode_to_vec();
            // The field key `tag << 3 | 2` as a varint: one byte for tags 14/15, two from tag 16 up.
            let field_key = (tag << 3) | 2;
            if field_key < 0x80 {
                raw.push(field_key as u8);
            } else {
                raw.extend_from_slice(&[(field_key as u8) | 0x80, (field_key >> 7) as u8]);
            }
            raw.extend_from_slice(&[3, 0xff, 0x00, 0x7f]);
            let from_pb = Event::parse(&b64e(&raw)).expect("pb must parse");

            let json = format!(
                r#"{{"schema_version":"seam-event.v1","event_id":"e","kind":"K","prev_checksum":"","{key}":{{"any":[1,{{"x":null}}]}}}}"#
            );
            let from_json = Event::parse(&json).expect("json must parse");

            for (transport, e) in [("protobuf", &from_pb), ("json", &from_json)] {
                for other in [14u32, 15, 17, 21, 26, 36] {
                    assert_eq!(
                        bit(&e.presence, other),
                        other == tag,
                        "{key} ({transport}): tag {other}'s bit"
                    );
                }
            }
            assert_eq!(
                from_pb.bytes, from_json.bytes,
                "{key}: presence re-encodes identically from either transport"
            );

            let null = format!(
                r#"{{"schema_version":"seam-event.v1","event_id":"e","kind":"K","prev_checksum":"","{key}":null}}"#
            );
            let e = Event::parse(&null).expect("json null must parse");
            assert_eq!(
                e.presence,
                PayloadPresence::default(),
                "{key}: null is absent"
            );
        }
    }

    /// SB-F1 tag 34 on both transports, in the post-T2 shape (no tag 3, no tag 25): pb and JSON decode to
    /// the same locator and the same identity, and the identity carries the locator.
    #[test]
    fn chain_locator_is_identity_on_both_transports_without_seq() {
        let locator = ChainLocatorPb {
            tenant: "acme".into(),
            flow_id: "payments".into(),
            env: "sandbox".into(),
            version: 2,
            stripe: 3,
            flow_seq: 0,
        };
        let pb = SeamEventPb {
            schema_version: "seam-event.v1".into(),
            event_id: "dev/x1".into(),
            stream_id: "dev".into(),
            tenant: "acme".into(),
            kind: "AUDIT_ENTRY".into(),
            chain_locator: Some(locator.clone()),
            ..Default::default()
        };
        let raw = pb.encode_to_vec();
        let from_pb = Event::parse(&b64e(&raw)).expect("pb parses");
        let json = r#"{"schema_version":"seam-event.v1","event_id":"dev/x1","stream_id":"dev",
            "tenant":"acme","kind":"AUDIT_ENTRY","prev_checksum":"",
            "chain_locator":{"tenant":"acme","flow_id":"payments","env":"sandbox","version":2,
                             "stripe":3,"flow_seq":0}}"#
            .replace('\n', "");
        let from_json = Event::parse(&json).expect("JSON parses");
        assert_eq!(from_pb.chain_locator.as_ref(), Some(&locator));
        assert_eq!(
            from_json.chain_locator.as_ref(),
            Some(&locator),
            "flow_seq 0 is a real position"
        );
        assert_eq!(
            from_pb.bytes, from_json.bytes,
            "one event, two transports, one identity"
        );

        let mut bare = from_pb.clone();
        bare.chain_locator = None;
        assert_ne!(
            bare.with_identity_for_tests().bytes,
            from_pb.bytes,
            "tag 34 reaches the identity"
        );
    }

    /// A present JSON locator writes all six members; a reader refuses one missing any of them.
    #[test]
    fn a_json_locator_missing_a_member_is_refused() {
        let full = serde_json::json!({"tenant":"acme","flow_id":"_default","env":"live","version":0,
                                      "stripe":0,"flow_seq":5});
        for member in ["tenant", "flow_id", "env", "version", "stripe", "flow_seq"] {
            let mut l = full.clone();
            l.as_object_mut().unwrap().remove(member);
            let line = serde_json::json!({"schema_version":"seam-event.v1","event_id":"dev/x1",
                "stream_id":"dev","tenant":"acme","kind":"AUDIT_ENTRY","prev_checksum":"",
                "chain_locator": l})
            .to_string();
            let err = Event::parse(&line)
                .err()
                .unwrap_or_else(|| panic!("missing {member} parsed"));
            assert!(err.contains(member), "missing {member}: {err}");
        }
        let line = serde_json::json!({"schema_version":"seam-event.v1","event_id":"dev/x1",
            "stream_id":"dev","tenant":"acme","kind":"AUDIT_ENTRY","prev_checksum":"",
            "chain_locator": null})
        .to_string();
        assert!(Event::parse(&line)
            .expect("null is absent")
            .chain_locator
            .is_none());
    }
}
