//! Stage B F1 (seamd-v0.162.0): the identifiers, chain keys, entry envelope v1 and entry payloads v1 that
//! carry a record format v7 ([`crate::record_v7`]), and the one-record offline check
//! [`verify_record_entry_v7`]. Written from the runtime's specs and checked against the hub-vendored
//! vectors in `conformance/v7/`. Nothing here links Seam code.
//!
//! The runtime sources these mirror, at seam-runtime `f78d4e03c`:
//!
//! * [`SessionUuidV7`], [`id_day`], [`open_window_ok`]: `crates/seam-types/src/session_id.rs`.
//! * [`valid_flow_id`], [`is_reserved_flow_id`]: `crates/seam-types/src/flow_id.rs`.
//! * [`DecisionIdV2`]: `crates/seam-types/src/ids.rs` (`DecisionIdV2::parse`, :407).
//! * [`ChainKey`], [`Placement`]: `crates/seam-types/src/chain_key.rs` (`ChainKey::new` :133,
//!   `placement` :202, `Placement::parse` :244). This is the Stage B chain key, not the S-3
//!   chain-bundle key in [`crate::chain_key`].
//! * [`EntryEnvelope`], [`entry_preimage`]: `crates/seam-types/src/entry.rs`.
//! * [`RecordHeaderV1`], [`RecordV1`], [`ControlV1`], [`PayloadError`]:
//!   `crates/seam-types/src/entry_payload.rs` (codes :99-128, `RecordHeaderV1` :308, `RecordV1` :478,
//!   `ControlV1` :766).
//! * [`ControlV2`], [`ControlEntry`] (SB-P6.5, control payload v2): `entry_payload.rs` on the runtime's
//!   `lanes/lane-1-sb-p6.5`; [`AuditBodyV1`], [`CertificateBodyV1`]: `crates/seam-types/src/control_body.rs`.
//! * [`verify_record_entry_v7`]: `crates/seam-trust-aitp/src/lib.rs` :2847.
//!
//! Framing here is the entry framing: a u32 **little-endian** length, then the bytes.

use std::fmt;

use sha2::{Digest, Sha256};

use crate::record_v7::{
    bound_seal_ms_tct, check_record_person_rule, refused_for_unknown_item, verify_record_v7_tct,
    RecordPersonRefusal, RecordV7, RecordV7Error, SealKeyCertBody,
};

/// How far a session id's v7 time may be from the chain leader's clock at open, either way: 5 minutes.
pub const OPEN_WINDOW_MS: u64 = 300_000;
/// Milliseconds in a UTC day.
pub const DAY_MS: u64 = 86_400_000;
/// The longest tenant id and flow id: 128 bytes.
pub const ID_MAX: usize = 128;
/// The `_default` flow id.
pub const DEFAULT_FLOW_ID: &str = "_default";
/// The `_control` flow id.
pub const CONTROL_FLOW_ID: &str = "_control";
/// The reserved flow ids the runtime defines; every other `_`-prefixed flow id is reserved and undefined.
pub const RESERVED_FLOW_IDS: [&str; 2] = [DEFAULT_FLOW_ID, CONTROL_FLOW_ID];
/// The entry envelope version.
pub const ENTRY_VERSION_V1: u8 = 1;
/// The entry digest domain.
pub const ENTRY_DOMAIN_V1: &str = "seam-entry:v1";
/// The entry payload version byte.
pub const PAYLOAD_VERSION_V1: u8 = 1;
/// The control payload version that carries only the shapes v1 cannot (SB-P6.5): kind 8 `audit` and the
/// kind-1 certificate. Every v1 shape stays v1-only, so no control entry has two encodings.
pub const PAYLOAD_VERSION_V2: u8 = 2;
/// The request-id prefix of an erasure certificate entry (control v2, kind 1, form 0): `cert:<request id>`.
pub const CERTIFICATE_REQUEST_PREFIX: &str = "cert:";
/// The length of an audit body's `ids_digest` when present, and of its `domain_digest` (SHA-256).
pub const AUDIT_DIGEST_LEN: usize = 32;
/// The erasure tag scheme.
pub const ERASURE_TAG_SCHEME: &str = "hmac-sha256";

fn id_grammar(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= ID_MAX
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// A tenant id: 1-128 bytes of `[A-Za-z0-9_-]`.
pub fn valid_tenant_id(s: &str) -> bool {
    id_grammar(s)
}

/// A flow id: 1-128 bytes of `[A-Za-z0-9_-]`.
pub fn valid_flow_id(s: &str) -> bool {
    id_grammar(s)
}

/// The leading-underscore space is the runtime's.
pub fn is_reserved_flow_id(s: &str) -> bool {
    s.starts_with('_')
}

// ---------------------------------------------------------------------------------------------------
// Session id

/// A refused session id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionUuidError {
    /// Not 36 bytes, a hyphen out of place, or a byte that is not lowercase hex.
    Shape,
    /// The version nibble is not 7.
    Version,
    /// The variant bits are not `10`.
    Variant,
}

impl SessionUuidError {
    /// The vectors' word.
    pub fn code(self) -> &'static str {
        match self {
            Self::Shape => "shape",
            Self::Version => "version",
            Self::Variant => "variant",
        }
    }
}

impl fmt::Display for SessionUuidError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "session id refused: {}", self.code())
    }
}
impl std::error::Error for SessionUuidError {}

/// A canonical lowercase UUIDv7 with the RFC 9562 variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SessionUuidV7([u8; 16]);

impl SessionUuidV7 {
    /// Parse the canonical 36-byte lowercase form only.
    pub fn parse(s: &str) -> Result<Self, SessionUuidError> {
        let b = s.as_bytes();
        if b.len() != 36 {
            return Err(SessionUuidError::Shape);
        }
        let mut out = [0u8; 16];
        let mut n = 0;
        let mut hi: Option<u8> = None;
        for (i, &c) in b.iter().enumerate() {
            if [8, 13, 18, 23].contains(&i) {
                if c != b'-' {
                    return Err(SessionUuidError::Shape);
                }
                continue;
            }
            let v = match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                _ => return Err(SessionUuidError::Shape),
            };
            match hi.take() {
                None => hi = Some(v),
                Some(h) => {
                    out[n] = (h << 4) | v;
                    n += 1;
                }
            }
        }
        Self::from_bytes(out)
    }

    /// Build from 16 raw bytes, checking the version and variant.
    pub fn from_bytes(bytes: [u8; 16]) -> Result<Self, SessionUuidError> {
        if bytes[6] >> 4 != 7 {
            return Err(SessionUuidError::Version);
        }
        if bytes[8] >> 6 != 0b10 {
            return Err(SessionUuidError::Variant);
        }
        Ok(Self(bytes))
    }

    /// The 16 raw bytes.
    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// The v7 time: the first 48 bits, Unix milliseconds.
    pub fn unix_ms(&self) -> u64 {
        self.0[..6]
            .iter()
            .fold(0u64, |a, &b| (a << 8) | u64::from(b))
    }

    /// The UTC day of the v7 time.
    pub fn id_day(&self) -> u32 {
        id_day(self.unix_ms())
    }
}

impl fmt::Display for SessionUuidV7 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, b) in self.0.iter().enumerate() {
            if [4, 6, 8, 10].contains(&i) {
                f.write_str("-")?;
            }
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

/// The UTC day of a millisecond, saturating at `u32::MAX`.
pub fn id_day(ms: u64) -> u32 {
    u32::try_from(ms / DAY_MS).unwrap_or(u32::MAX)
}

/// True when a session id's v7 time is within [`OPEN_WINDOW_MS`] of the leader's clock, either way.
pub fn open_window_ok(id_ms: u64, leader_now_ms: u64) -> bool {
    id_ms.abs_diff(leader_now_ms) <= OPEN_WINDOW_MS
}

// ---------------------------------------------------------------------------------------------------
// Chain key and placement

/// A chain's env.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChainEnv {
    /// A sandbox chain (version >= 1).
    Sandbox,
    /// The live chain (version 0).
    Live,
    /// The `_control` chain's env, and only its.
    None,
}

impl ChainEnv {
    /// `sandbox`, `live` or the empty string.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sandbox => "sandbox",
            Self::Live => "live",
            Self::None => "",
        }
    }

    /// The envelope byte.
    pub fn as_byte(self) -> u8 {
        match self {
            Self::None => 0,
            Self::Sandbox => 1,
            Self::Live => 2,
        }
    }

    /// From the envelope byte.
    pub fn from_byte(b: u8) -> Option<Self> {
        match b {
            0 => Some(Self::None),
            1 => Some(Self::Sandbox),
            2 => Some(Self::Live),
            _ => None,
        }
    }

    /// From `sandbox`, `live` or the empty string.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "sandbox" => Some(Self::Sandbox),
            "live" => Some(Self::Live),
            "" => Some(Self::None),
            _ => None,
        }
    }
}

/// A decision id's placement: `l` or `s<version>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Placement {
    /// `l`.
    Live,
    /// `s<version>`, version >= 1.
    Sandbox(u32),
}

impl Placement {
    /// `l`, or `s` then decimal digits with no leading zero naming 1..=u32::MAX.
    pub fn parse(s: &str) -> Option<Self> {
        if s == "l" {
            return Some(Self::Live);
        }
        let d = s.strip_prefix('s')?;
        if d.is_empty() || d.starts_with('0') || !d.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        d.parse::<u32>().ok().filter(|v| *v != 0).map(Self::Sandbox)
    }

    /// The env this placement names.
    pub fn env(self) -> ChainEnv {
        match self {
            Self::Live => ChainEnv::Live,
            Self::Sandbox(_) => ChainEnv::Sandbox,
        }
    }

    /// The chain version (0 for live).
    pub fn version(self) -> u32 {
        match self {
            Self::Live => 0,
            Self::Sandbox(v) => v,
        }
    }
}

impl fmt::Display for Placement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Live => f.write_str("l"),
            Self::Sandbox(v) => write!(f, "s{v}"),
        }
    }
}

/// A refused chain key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainKeyError {
    /// Tenant grammar.
    Tenant,
    /// Flow id grammar.
    FlowId,
    /// A `_`-prefixed flow id other than `_default` / `_control`.
    ReservedFlowId,
    /// Sandbox at version 0.
    SandboxVersionZero,
    /// Live at a version other than 0.
    LiveVersionNonZero,
    /// Env none off `_control`, or `_control` on another env.
    ControlEnv,
    /// `_control` at a version other than 0.
    ControlVersion,
    /// `_default` not live.
    DefaultEnv,
    /// `_default` / `_control` on a stripe other than 0.
    ReservedStripe,
}

impl ChainKeyError {
    /// A snake-case word.
    pub fn code(self) -> &'static str {
        match self {
            Self::Tenant => "tenant",
            Self::FlowId => "flow_id",
            Self::ReservedFlowId => "reserved_flow_id",
            Self::SandboxVersionZero => "sandbox_version_zero",
            Self::LiveVersionNonZero => "live_version_non_zero",
            Self::ControlEnv => "control_env",
            Self::ControlVersion => "control_version",
            Self::DefaultEnv => "default_env",
            Self::ReservedStripe => "reserved_stripe",
        }
    }
}

impl fmt::Display for ChainKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "chain key refused: {}", self.code())
    }
}
impl std::error::Error for ChainKeyError {}

/// A Stage B chain key: `(tenant, flow_id, env, version, stripe)`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ChainKey {
    tenant: String,
    flow_id: String,
    env: ChainEnv,
    version: u32,
    stripe: u32,
}

impl ChainKey {
    /// Build one, refusing every key the runtime refuses, in its order.
    pub fn new(
        tenant: &str,
        flow_id: &str,
        env: ChainEnv,
        version: u32,
        stripe: u32,
    ) -> Result<Self, ChainKeyError> {
        if !valid_tenant_id(tenant) {
            return Err(ChainKeyError::Tenant);
        }
        if !valid_flow_id(flow_id) {
            return Err(ChainKeyError::FlowId);
        }
        let control = flow_id == CONTROL_FLOW_ID;
        let default = flow_id == DEFAULT_FLOW_ID;
        if is_reserved_flow_id(flow_id) && !control && !default {
            return Err(ChainKeyError::ReservedFlowId);
        }
        if control != (env == ChainEnv::None) {
            return Err(ChainKeyError::ControlEnv);
        }
        match env {
            ChainEnv::Sandbox if version == 0 => return Err(ChainKeyError::SandboxVersionZero),
            ChainEnv::Live if version != 0 => return Err(ChainKeyError::LiveVersionNonZero),
            ChainEnv::None if version != 0 => return Err(ChainKeyError::ControlVersion),
            _ => {}
        }
        if default && env != ChainEnv::Live {
            return Err(ChainKeyError::DefaultEnv);
        }
        if (control || default) && stripe != 0 {
            return Err(ChainKeyError::ReservedStripe);
        }
        Ok(Self {
            tenant: tenant.to_owned(),
            flow_id: flow_id.to_owned(),
            env,
            version,
            stripe,
        })
    }

    /// The tenant.
    pub fn tenant(&self) -> &str {
        &self.tenant
    }
    /// The flow id.
    pub fn flow_id(&self) -> &str {
        &self.flow_id
    }
    /// The env.
    pub fn env(&self) -> ChainEnv {
        self.env
    }
    /// The version.
    pub fn version(&self) -> u32 {
        self.version
    }
    /// The stripe.
    pub fn stripe(&self) -> u32 {
        self.stripe
    }

    /// The placement a decision id on this chain carries; `None` for the `_control` chain.
    pub fn placement(&self) -> Option<Placement> {
        match self.env {
            ChainEnv::Live => Some(Placement::Live),
            ChainEnv::Sandbox if self.version != 0 => Some(Placement::Sandbox(self.version)),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------------------------------
// Decision id v2

/// A refused decision id v2. Non-exhaustive since 0.16.0: a later refusal is a new variant, not a break.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DecisionIdV2Error {
    /// Not `dec:{tenant}:{flow_id}:{placement}:{uuidv7}`.
    Shape,
    /// Tenant grammar.
    Tenant,
    /// Flow id grammar.
    FlowId,
    /// A reserved flow id (only `_default` on `l` is allowed).
    ReservedFlowId,
    /// Not `l` or `s<version>`.
    Placement,
    /// The session part.
    Uuid(SessionUuidError),
    /// Tenant, flow id and placement together pass [`DECISION_ID_V2_PARTS_MAX`] bytes, so the id would
    /// pass [`DECISION_ID_V2_MAX`]. Checked last, in the runtime's order.
    TooLong,
}

/// The longest a whole v2 decision id may be (seam-types `DECISION_ID_V2_MAX`).
pub const DECISION_ID_V2_MAX: usize = 128;
/// Tenant + flow id + placement together: the rest of a v2 id is a fixed 43 bytes (`dec:`, three `:`
/// and the 36-byte UUIDv7), so 85 keeps every id within [`DECISION_ID_V2_MAX`]. Refused, never truncated.
pub const DECISION_ID_V2_PARTS_MAX: usize = DECISION_ID_V2_MAX - 43;

impl DecisionIdV2Error {
    /// The vectors' word.
    pub fn code(self) -> &'static str {
        match self {
            Self::Shape => "shape",
            Self::Tenant => "tenant",
            Self::FlowId => "flow_id",
            Self::ReservedFlowId => "reserved_flow_id",
            Self::Placement => "placement",
            Self::Uuid(_) => "uuid",
            Self::TooLong => "decision_id_too_long",
        }
    }
}

impl fmt::Display for DecisionIdV2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "decision id v2 refused: {}", self.code())
    }
}
impl std::error::Error for DecisionIdV2Error {}

/// `dec:{tenant}:{flow_id}:{l|s<version>}:{uuidv7}`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DecisionIdV2 {
    tenant: String,
    flow_id: String,
    placement: Placement,
    session: SessionUuidV7,
}

impl DecisionIdV2 {
    /// Parse, in the runtime's order: shape, tenant, placement, session, flow id, reserved flow id, length.
    pub fn parse(s: &str) -> Result<Self, DecisionIdV2Error> {
        let mut p = s.split(':');
        let (Some("dec"), Some(tenant), Some(flow), Some(placement), Some(uuid), None) =
            (p.next(), p.next(), p.next(), p.next(), p.next(), p.next())
        else {
            return Err(DecisionIdV2Error::Shape);
        };
        if !valid_tenant_id(tenant) {
            return Err(DecisionIdV2Error::Tenant);
        }
        let placement_text = placement;
        let placement = Placement::parse(placement).ok_or(DecisionIdV2Error::Placement)?;
        let session = SessionUuidV7::parse(uuid).map_err(DecisionIdV2Error::Uuid)?;
        if !valid_flow_id(flow) {
            return Err(DecisionIdV2Error::FlowId);
        }
        if is_reserved_flow_id(flow) && !(flow == DEFAULT_FLOW_ID && placement == Placement::Live) {
            return Err(DecisionIdV2Error::ReservedFlowId);
        }
        if tenant.len() + flow.len() + placement_text.len() > DECISION_ID_V2_PARTS_MAX {
            return Err(DecisionIdV2Error::TooLong);
        }
        Ok(Self {
            tenant: tenant.to_owned(),
            flow_id: flow.to_owned(),
            placement,
            session,
        })
    }

    /// The tenant.
    pub fn tenant(&self) -> &str {
        &self.tenant
    }
    /// The flow id.
    pub fn flow_id(&self) -> &str {
        &self.flow_id
    }
    /// The placement.
    pub fn placement(&self) -> Placement {
        self.placement
    }
    /// The session id.
    pub fn session(&self) -> SessionUuidV7 {
        self.session
    }
}

impl fmt::Display for DecisionIdV2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "dec:{}:{}:{}:{}",
            self.tenant, self.flow_id, self.placement, self.session
        )
    }
}

// ---------------------------------------------------------------------------------------------------
// Framing

fn put(buf: &mut Vec<u8>, x: &[u8]) {
    // Every caller frames a field the decoders bounded to a u32 length.
    buf.extend_from_slice(&u32::try_from(x.len()).unwrap_or(u32::MAX).to_le_bytes());
    buf.extend_from_slice(x);
}

pub(crate) fn get<'a>(b: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    let len_end = pos.checked_add(4)?;
    let len = u32::from_le_bytes(b.get(*pos..len_end)?.try_into().ok()?);
    let end = len_end.checked_add(usize::try_from(len).ok()?)?;
    let out = b.get(len_end..end)?;
    *pos = end;
    Some(out)
}

pub(crate) fn take<const N: usize>(b: &[u8], pos: &mut usize) -> Option<[u8; N]> {
    let end = pos.checked_add(N)?;
    let out: [u8; N] = b.get(*pos..end)?.try_into().ok()?;
    *pos = end;
    Some(out)
}

// ---------------------------------------------------------------------------------------------------
// Entry envelope v1

/// The entry kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EntryKind {
    /// 1: a Record.
    Record,
    /// 2: a step batch.
    StepBatch,
    /// 3: a checkpoint.
    Checkpoint,
    /// 4: a Control.
    Control,
    /// 5: a format gate (the only kind that may carry an empty payload).
    FormatGate,
}

impl EntryKind {
    /// From the envelope byte.
    pub fn from_byte(b: u8) -> Option<Self> {
        match b {
            1 => Some(Self::Record),
            2 => Some(Self::StepBatch),
            3 => Some(Self::Checkpoint),
            4 => Some(Self::Control),
            5 => Some(Self::FormatGate),
            _ => None,
        }
    }

    /// The envelope byte.
    pub fn as_byte(self) -> u8 {
        match self {
            Self::Record => 1,
            Self::StepBatch => 2,
            Self::Checkpoint => 3,
            Self::Control => 4,
            Self::FormatGate => 5,
        }
    }
}

/// A refused entry envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryError {
    /// The version byte is not 1.
    Version,
    /// The kind is not 1-5.
    Kind,
    /// An empty payload on a kind other than a format gate.
    EmptyPayload,
    /// Truncated, a bad env byte, or a frame that is not UTF-8.
    Malformed,
    /// Bytes after the payload.
    TrailingBytes,
    /// The chain key is refused.
    Chain(ChainKeyError),
}

impl EntryError {
    /// A snake-case word.
    pub fn code(self) -> &'static str {
        match self {
            Self::Version => "version",
            Self::Kind => "kind",
            Self::EmptyPayload => "empty_payload",
            Self::Malformed => "malformed",
            Self::TrailingBytes => "trailing_bytes",
            Self::Chain(_) => "chain",
        }
    }
}

impl fmt::Display for EntryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Chain(e) => write!(f, "entry envelope refused: {e}"),
            _ => write!(f, "entry envelope refused: {}", self.code()),
        }
    }
}
impl std::error::Error for EntryError {}

/// `01 ‖ kind ‖ P(tenant) ‖ P(flow_id) ‖ env ‖ be32 version ‖ be32 stripe ‖ be64 flow_seq ‖ P(payload)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryEnvelope {
    /// The kind.
    pub kind: EntryKind,
    /// The chain.
    pub chain: ChainKey,
    /// The position on the chain.
    pub flow_seq: u64,
    /// The payload.
    pub payload: Vec<u8>,
}

impl EntryEnvelope {
    /// Decode strictly, in the runtime's order.
    pub fn decode(bytes: &[u8]) -> Result<Self, EntryError> {
        let (&version, rest) = bytes.split_first().ok_or(EntryError::Malformed)?;
        if version != ENTRY_VERSION_V1 {
            return Err(EntryError::Version);
        }
        let &kind = rest.first().ok_or(EntryError::Malformed)?;
        let kind = EntryKind::from_byte(kind).ok_or(EntryError::Kind)?;
        let mut pos = 2usize;
        let text = |pos: &mut usize| {
            get(bytes, pos)
                .and_then(|r| std::str::from_utf8(r).ok())
                .ok_or(EntryError::Malformed)
        };
        let tenant = text(&mut pos)?;
        let flow_id = text(&mut pos)?;
        let [env] = take(bytes, &mut pos).ok_or(EntryError::Malformed)?;
        let env = ChainEnv::from_byte(env).ok_or(EntryError::Malformed)?;
        let version = u32::from_be_bytes(take(bytes, &mut pos).ok_or(EntryError::Malformed)?);
        let stripe = u32::from_be_bytes(take(bytes, &mut pos).ok_or(EntryError::Malformed)?);
        let flow_seq = u64::from_be_bytes(take(bytes, &mut pos).ok_or(EntryError::Malformed)?);
        let payload = get(bytes, &mut pos).ok_or(EntryError::Malformed)?.to_vec();
        if pos != bytes.len() {
            return Err(EntryError::TrailingBytes);
        }
        let chain =
            ChainKey::new(tenant, flow_id, env, version, stripe).map_err(EntryError::Chain)?;
        if payload.is_empty() && kind != EntryKind::FormatGate {
            return Err(EntryError::EmptyPayload);
        }
        Ok(Self {
            kind,
            chain,
            flow_seq,
            payload,
        })
    }

    /// The canonical bytes (what [`EntryEnvelope::decode`] accepted).
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = vec![ENTRY_VERSION_V1, self.kind.as_byte()];
        put(&mut buf, self.chain.tenant.as_bytes());
        put(&mut buf, self.chain.flow_id.as_bytes());
        buf.push(self.chain.env.as_byte());
        buf.extend_from_slice(&self.chain.version.to_be_bytes());
        buf.extend_from_slice(&self.chain.stripe.to_be_bytes());
        buf.extend_from_slice(&self.flow_seq.to_be_bytes());
        put(&mut buf, &self.payload);
        buf
    }
}

/// `P("seam-entry:v1") ‖ P(envelope)`.
pub fn entry_preimage(envelope: &EntryEnvelope) -> Vec<u8> {
    let mut buf = Vec::new();
    put(&mut buf, ENTRY_DOMAIN_V1.as_bytes());
    put(&mut buf, &envelope.encode());
    buf
}

/// `SHA-256(entry_preimage)`.
pub fn entry_digest(envelope: &EntryEnvelope) -> [u8; 32] {
    Sha256::digest(entry_preimage(envelope)).into()
}

// ---------------------------------------------------------------------------------------------------
// Entry payloads v1

/// A refused entry payload; [`PayloadError::code`] is the vectors' word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayloadError {
    /// The version byte is not one the payload has, or a version 1 Record payload is labelled 2.
    Version,
    /// Truncated, an overrun frame, or text that is not UTF-8.
    Malformed,
    /// Bytes after the payload.
    TrailingBytes,
    /// A sealed Control with an empty body.
    EmptyBlob,
    /// A Control kind outside 1-7.
    ControlKind,
    /// A Control body form other than its kind's.
    ControlForm,
    /// A Control with an empty request id.
    EmptyRequestId,
    /// The Record header's decision id is not a v2 id.
    DecisionId,
    /// The Record header's id day is not the decision id's session day.
    IdDay,
    /// The Record header's key ref is empty.
    EmptyKeyRef,
    /// Subject tags not strictly ascending.
    TagOrder,
    /// The trust-basis tag presence byte is not one the header version has, its index is out of range, or a
    /// version 2 header writes a subject tag again in full.
    TagPresence,
    /// An empty Record body.
    EmptyBody,
    /// The Record header's decision id does not name the chain.
    WrongChain,
    /// A control v2 body field outside its rules (empty, a zero count, a wrong digest length, an actor
    /// presence byte that disagrees with its text).
    ControlBodyField,
    /// A certificate entry's request id is not `cert:` and the request id its body names.
    CertificateRequestId,
    /// Version 3: the event's role byte is not 0 (no event), 1 or 2.
    HeaderEventRole,
    /// Version 3: the waiting case is not a decision id of the record's own tenant, flow and placement.
    HeaderCase,
    /// Version 3: a waiting case without the tag of its event.
    HeaderCaseWithoutTag,
}

impl PayloadError {
    /// The stable snake-case code the vectors name.
    pub fn code(self) -> &'static str {
        match self {
            Self::Version => "payload_version",
            Self::Malformed => "malformed",
            Self::TrailingBytes => "trailing_bytes",
            Self::EmptyBlob => "empty_blob",
            Self::ControlKind => "control_kind",
            Self::ControlForm => "control_form",
            Self::EmptyRequestId => "empty_request_id",
            Self::DecisionId => "decision_id",
            Self::IdDay => "id_day",
            Self::EmptyKeyRef => "empty_key_ref",
            Self::TagOrder => "tag_order",
            Self::TagPresence => "tag_presence",
            Self::EmptyBody => "empty_body",
            Self::WrongChain => "wrong_chain",
            Self::ControlBodyField => "control_body_field",
            Self::CertificateRequestId => "certificate_request_id",
            Self::HeaderEventRole => "header_event_role",
            Self::HeaderCase => "header_case",
            Self::HeaderCaseWithoutTag => "header_case_without_tag",
        }
    }
}

impl fmt::Display for PayloadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "entry payload refused: {}", self.code())
    }
}
impl std::error::Error for PayloadError {}

struct Reader<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn versioned(b: &'a [u8]) -> Result<Self, PayloadError> {
        match b.first() {
            None => Err(PayloadError::Malformed),
            Some(&PAYLOAD_VERSION_V1) => Ok(Self { b, pos: 1 }),
            Some(_) => Err(PayloadError::Version),
        }
    }
    /// Starts after a version byte that must be one of `versions`.
    fn versioned_in(b: &'a [u8], versions: &[u8]) -> Result<(u8, Self), PayloadError> {
        match b.first() {
            None => Err(PayloadError::Malformed),
            Some(v) if versions.contains(v) => Ok((*v, Self { b, pos: 1 })),
            Some(_) => Err(PayloadError::Version),
        }
    }
    fn fixed<const N: usize>(&mut self) -> Result<[u8; N], PayloadError> {
        take(self.b, &mut self.pos).ok_or(PayloadError::Malformed)
    }
    fn u8(&mut self) -> Result<u8, PayloadError> {
        let [x] = self.fixed()?;
        Ok(x)
    }
    fn be32(&mut self) -> Result<u32, PayloadError> {
        Ok(u32::from_be_bytes(self.fixed()?))
    }
    fn be64(&mut self) -> Result<u64, PayloadError> {
        Ok(u64::from_be_bytes(self.fixed()?))
    }
    fn frame(&mut self) -> Result<&'a [u8], PayloadError> {
        get(self.b, &mut self.pos).ok_or(PayloadError::Malformed)
    }
    fn text(&mut self) -> Result<&'a str, PayloadError> {
        std::str::from_utf8(self.frame()?).map_err(|_| PayloadError::Malformed)
    }
    fn remaining(&self) -> usize {
        self.b.len().saturating_sub(self.pos)
    }
    fn end(&self) -> Result<(), PayloadError> {
        if self.pos == self.b.len() {
            Ok(())
        } else {
            Err(PayloadError::TrailingBytes)
        }
    }
}

/// An erasure tag: a 4-byte key id and a 32-byte HMAC-SHA256. Ordered by its 36 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ErasureTag {
    /// The key id.
    pub kid: [u8; 4],
    /// The MAC.
    pub mac: [u8; 32],
}

impl ErasureTag {
    fn read(r: &mut Reader<'_>) -> Result<Self, PayloadError> {
        Ok(Self {
            kid: r.fixed()?,
            mac: r.fixed()?,
        })
    }

    /// The tag of the person `id` in `tenant`, under the tenant's erasure key. The same person has the same
    /// tag in every decision of the tenant.
    pub fn derive(erasure_key: &[u8], tenant: &str, id: &str) -> Self {
        let hmac = |parts: &[&str]| -> [u8; 32] {
            let mut framed = Vec::new();
            for p in parts {
                put(&mut framed, p.as_bytes());
            }
            crate::parts::hmac_sha256(erasure_key, &[&framed])
        };
        let number = hmac(&["seam-authz-commitment-kid-v1"]);
        Self {
            kid: [number[0], number[1], number[2], number[3]],
            mac: hmac(&["seam.subject-tombstone.v1", tenant, id]),
        }
    }
}

impl fmt::Display for ErasureTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{ERASURE_TAG_SCHEME}:{}:{}",
            crate::verify::hex(&self.kid),
            crate::verify::hex(&self.mac)
        )
    }
}

/// The Record payload versions this build decodes: 1 (the frozen vectors) and 2 (every seal since
/// seam-runtime's slim entry).
const RECORD_VERSIONS: &[u8] = &[PAYLOAD_VERSION_V1, PAYLOAD_VERSION_V2, RECORD_VERSION_V3];
/// A Record payload whose header says which event it is about, and which waiting case it decides.
const RECORD_VERSION_V3: u8 = 3;

/// Run a Record decode. A payload labelled 2 that fails, but reads whole under label 1, is refused as
/// [`PayloadError::Version`] (version 1 bytes with the wrong label), never as whatever the version 2 read
/// tripped on.
fn version_refusal<T>(
    bytes: &[u8],
    decode: impl Fn(&[u8]) -> Result<T, PayloadError>,
) -> Result<T, PayloadError> {
    match decode(bytes) {
        Err(e) if bytes.first() == Some(&PAYLOAD_VERSION_V2) => {
            let mut other = bytes.to_vec();
            let mut reads_as = |version| {
                other[0] = version;
                decode(&other).is_ok()
            };
            Err(
                if reads_as(PAYLOAD_VERSION_V1) || reads_as(RECORD_VERSION_V3) {
                    PayloadError::Version
                } else {
                    e
                },
            )
        }
        other => other,
    }
}

/// What a record is to the event its header names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventRole {
    /// 1: this record decides the event.
    Decides = 1,
    /// 2: a later record about it.
    About = 2,
}

impl EventRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Decides => "decides",
            Self::About => "about",
        }
    }
}

/// Why a header may not stand before a record of a person's decision in an outage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutageHeaderError {
    WithoutTag,
    Role,
    WithoutCase,
}

impl OutageHeaderError {
    pub fn rule(self) -> &'static str {
        match self {
            Self::WithoutTag => "outage_without_tag",
            Self::Role => "outage_role",
            Self::WithoutCase => "outage_without_case",
        }
    }
}

/// The clear Record header, version 1, 2 or 3: `version ‖ be32 id_day ‖ be64 admitted_at_ms ‖
/// (v2: facts_digest[32]) ‖ P(decision_id) ‖ P(key_ref) ‖ be32 n ‖ n × tag ‖ trust tag`. The trust tag is
/// `00`, `01 ‖ tag`, or in version 2 `02 ‖ u8 index` into the subject tags. A version 2 header must use the
/// index for one of its first 256 subject tags, so each header has one encoding. Version 3 is version 2, then
/// `event (00 | role ‖ tag) ‖ case (00 | 01 ‖ P(decision id))`. Only the holder of the customer's key can
/// check a tag, also the event's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordHeaderV1 {
    /// The decision id (v2).
    pub decision_id: DecisionIdV2,
    /// The admission millisecond. Not authenticated offline (the chain link covers it).
    pub admitted_at_ms: u64,
    /// The SHA-256 of the seal-time facts (version 2); `None` in a version 1 header.
    pub facts_digest: Option<[u8; 32]>,
    /// The data-key reference.
    pub key_ref: String,
    /// The subject tags, strictly ascending.
    pub subject_tags: Vec<ErasureTag>,
    /// The trust-basis tag.
    pub trust_basis_tag: Option<ErasureTag>,
    /// The event the record is about, as a tag under the customer's key (version 3).
    pub event: Option<(EventRole, ErasureTag)>,
    /// The waiting case that the record decides (version 3).
    pub waiting_case_id: Option<DecisionIdV2>,
}

impl RecordHeaderV1 {
    /// The waiting case, when this header may stand before a record of a person's decision in an outage.
    pub fn outage_case(&self) -> Result<&DecisionIdV2, OutageHeaderError> {
        match (&self.event, &self.waiting_case_id) {
            (None, _) => Err(OutageHeaderError::WithoutTag),
            (Some((EventRole::About, _)), _) => Err(OutageHeaderError::Role),
            (_, None) => Err(OutageHeaderError::WithoutCase),
            (_, Some(case)) => Ok(case),
        }
    }

    /// The id day the header carries (the session's).
    pub fn id_day(&self) -> u32 {
        self.decision_id.session().id_day()
    }

    /// True when the decision id names `chain`: its tenant, flow id and placement.
    pub fn names_chain(&self, chain: &ChainKey) -> bool {
        self.decision_id.tenant() == chain.tenant()
            && self.decision_id.flow_id() == chain.flow_id()
            && chain.placement() == Some(self.decision_id.placement())
    }

    fn read(version: u8, r: &mut Reader<'_>) -> Result<Self, PayloadError> {
        let id_day = r.be32()?;
        let admitted_at_ms = r.be64()?;
        let v2_on = version != PAYLOAD_VERSION_V1;
        let facts_digest = if v2_on { Some(r.fixed()?) } else { None };
        let decision_id = DecisionIdV2::parse(r.text()?).map_err(|_| PayloadError::DecisionId)?;
        if decision_id.session().id_day() != id_day {
            return Err(PayloadError::IdDay);
        }
        let key_ref = r.text()?;
        if key_ref.is_empty() {
            return Err(PayloadError::EmptyKeyRef);
        }
        let n = usize::try_from(r.be32()?).map_err(|_| PayloadError::Malformed)?;
        if n.checked_mul(36).is_none_or(|need| need > r.remaining()) {
            return Err(PayloadError::Malformed);
        }
        let mut subject_tags: Vec<ErasureTag> = Vec::with_capacity(n);
        for _ in 0..n {
            let t = ErasureTag::read(r)?;
            if subject_tags.last().is_some_and(|prev| *prev >= t) {
                return Err(PayloadError::TagOrder);
            }
            subject_tags.push(t);
        }
        let trust_basis_tag = match r.u8()? {
            0 => None,
            1 => {
                let t = ErasureTag::read(r)?;
                if v2_on && subject_tags.iter().take(256).any(|s| *s == t) {
                    return Err(PayloadError::TagPresence);
                }
                Some(t)
            }
            2 if v2_on => Some(
                subject_tags
                    .get(usize::from(r.u8()?))
                    .copied()
                    .ok_or(PayloadError::TagPresence)?,
            ),
            _ => return Err(PayloadError::TagPresence),
        };
        let (event, waiting_case_id) = if version == RECORD_VERSION_V3 {
            Self::read_event_and_case(&decision_id, r)?
        } else {
            (None, None)
        };
        Ok(Self {
            decision_id,
            admitted_at_ms,
            facts_digest,
            key_ref: key_ref.to_owned(),
            subject_tags,
            trust_basis_tag,
            event,
            waiting_case_id,
        })
    }

    #[allow(clippy::type_complexity)]
    fn read_event_and_case(
        own: &DecisionIdV2,
        r: &mut Reader<'_>,
    ) -> Result<(Option<(EventRole, ErasureTag)>, Option<DecisionIdV2>), PayloadError> {
        if r.remaining() == 0 {
            // It ends where version 2 ends.
            return Err(PayloadError::Version);
        }
        let role = match r.u8()? {
            0 => None,
            1 => Some(EventRole::Decides),
            2 => Some(EventRole::About),
            _ => return Err(PayloadError::HeaderEventRole),
        };
        let event = match role {
            Some(role) => Some((role, ErasureTag::read(r)?)),
            None => None,
        };
        let case = match r.u8()? {
            0 => None,
            1 => {
                let id = std::str::from_utf8(r.frame()?)
                    .ok()
                    .and_then(|s| DecisionIdV2::parse(s).ok())
                    .filter(|x| {
                        x.tenant() == own.tenant()
                            && x.flow_id() == own.flow_id()
                            && x.placement() == own.placement()
                    });
                Some(id.ok_or(PayloadError::HeaderCase)?)
            }
            _ => return Err(PayloadError::HeaderCase),
        };
        if case.is_some() && event.is_none() {
            return Err(PayloadError::HeaderCaseWithoutTag);
        }
        Ok((event, case))
    }

    /// Decode a header standing alone.
    pub fn decode(bytes: &[u8]) -> Result<Self, PayloadError> {
        version_refusal(bytes, |b| {
            let (v, mut r) = Reader::versioned_in(b, RECORD_VERSIONS)?;
            let h = Self::read(v, &mut r)?;
            r.end()?;
            Ok(h)
        })
    }

    /// [`RecordHeaderV1::decode`], then [`RecordHeaderV1::names_chain`] (`wrong_chain`).
    pub fn decode_for_chain(bytes: &[u8], chain: &ChainKey) -> Result<Self, PayloadError> {
        let h = Self::decode(bytes)?;
        if h.names_chain(chain) {
            Ok(h)
        } else {
            Err(PayloadError::WrongChain)
        }
    }
}

/// The additional data that encrypts a record's body under its version 2 or 3 header: everything from
/// `facts_digest` on. `None` for bytes that are no such header; the rest of it is not checked here
/// ([`RecordHeaderV1::decode`] does that).
pub fn record_body_aad(header: &[u8]) -> Option<Vec<u8>> {
    // The version byte, `id_day` and `admitted_at_ms` stay outside.
    let bound = header.get(13..)?;
    matches!(header[0], PAYLOAD_VERSION_V2 | RECORD_VERSION_V3)
        .then(|| [&b"seam.record-body.v1\x01"[..], bound].concat())
}

/// The Record entry payload, version 1, 2 or 3: the header, then `P(body)` (a record format v7, in clear).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordV1 {
    /// The clear header.
    pub header: RecordHeaderV1,
    /// The body (non-empty).
    pub body: Vec<u8>,
}

impl RecordV1 {
    /// Decode strictly.
    pub fn decode(bytes: &[u8]) -> Result<Self, PayloadError> {
        version_refusal(bytes, |b| {
            let (v, mut r) = Reader::versioned_in(b, RECORD_VERSIONS)?;
            let header = RecordHeaderV1::read(v, &mut r)?;
            let body = r.frame()?.to_vec();
            r.end()?;
            if body.is_empty() {
                return Err(PayloadError::EmptyBody);
            }
            Ok(Self { header, body })
        })
    }

    /// Check a whole payload as strictly as [`RecordV1::decode`] and return its header only, without
    /// copying the body.
    pub fn decode_header(bytes: &[u8]) -> Result<RecordHeaderV1, PayloadError> {
        version_refusal(bytes, |b| {
            let (v, mut r) = Reader::versioned_in(b, RECORD_VERSIONS)?;
            let header = RecordHeaderV1::read(v, &mut r)?;
            if r.frame()?.is_empty() {
                return Err(PayloadError::EmptyBody);
            }
            r.end()?;
            Ok(header)
        })
    }

    /// [`RecordV1::decode`], then the header must name `chain` (`wrong_chain`).
    pub fn decode_for_chain(bytes: &[u8], chain: &ChainKey) -> Result<Self, PayloadError> {
        let p = Self::decode(bytes)?;
        if p.header.names_chain(chain) {
            Ok(p)
        } else {
            Err(PayloadError::WrongChain)
        }
    }
}

/// The Control kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ControlKind {
    /// 1, sealed body.
    Erasure,
    /// 2, sealed body.
    Hold,
    /// 3.
    Suspend,
    /// 4.
    Destroy,
    /// 5.
    KeyRotation,
    /// 6.
    RetentionChange,
    /// 7: a seal-key certificate (record format v7's certificate reference).
    SealKeyCert,
}

impl ControlKind {
    /// From the payload byte.
    pub fn from_byte(b: u8) -> Option<Self> {
        Some(match b {
            1 => Self::Erasure,
            2 => Self::Hold,
            3 => Self::Suspend,
            4 => Self::Destroy,
            5 => Self::KeyRotation,
            6 => Self::RetentionChange,
            7 => Self::SealKeyCert,
            _ => return None,
        })
    }

    /// The vectors' word.
    pub fn name(self) -> &'static str {
        match self {
            Self::Erasure => "erasure",
            Self::Hold => "hold",
            Self::Suspend => "suspend",
            Self::Destroy => "destroy",
            Self::KeyRotation => "key_rotation",
            Self::RetentionChange => "retention_change",
            Self::SealKeyCert => "seal_key_cert",
        }
    }

    /// True for the kinds whose body is sealed (form byte 1); the rest are plain (0).
    pub fn sealed(self) -> bool {
        matches!(self, Self::Erasure | Self::Hold)
    }
}

/// The Control entry payload v1: `01 ‖ kind ‖ P(request_id) ‖ form ‖ P(body)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlV1 {
    /// The kind.
    pub kind: ControlKind,
    /// The request id (non-empty).
    pub request_id: String,
    /// The body (non-empty when sealed).
    pub body: Vec<u8>,
}

impl ControlV1 {
    /// Decode strictly, in the runtime's order.
    pub fn decode(bytes: &[u8]) -> Result<Self, PayloadError> {
        let mut r = Reader::versioned(bytes)?;
        let kind = ControlKind::from_byte(r.u8()?).ok_or(PayloadError::ControlKind)?;
        let request_id = r.text()?;
        if r.u8()? != u8::from(kind.sealed()) {
            return Err(PayloadError::ControlForm);
        }
        let body = r.frame()?.to_vec();
        r.end()?;
        if request_id.is_empty() {
            return Err(PayloadError::EmptyRequestId);
        }
        if kind.sealed() && body.is_empty() {
            return Err(PayloadError::EmptyBlob);
        }
        Ok(Self {
            kind,
            request_id: request_id.to_owned(),
            body,
        })
    }
}

/// The kind of a control payload v2. Its bytes share the v1 kind space: `Certificate` is kind 1 (the
/// erasure family) in form 0, `Audit` is kind 8. Every other byte under v2 is refused (`control_kind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ControlKindV2 {
    /// 1: the signed erasure certificate of a completed kind-1 request. Plain body.
    Certificate,
    /// 8: a denial or management audit record. Plain body.
    Audit,
}

impl ControlKindV2 {
    /// From the payload byte; every byte but 1 and 8 is `None`.
    pub fn from_byte(b: u8) -> Option<Self> {
        match b {
            1 => Some(Self::Certificate),
            8 => Some(Self::Audit),
            _ => None,
        }
    }

    /// The vectors' word.
    pub fn name(self) -> &'static str {
        match self {
            Self::Certificate => "certificate",
            Self::Audit => "audit",
        }
    }
}

/// The control payload v2 (SB-P6.5): `02 ‖ kind ‖ P(request_id) ‖ 00 ‖ P(body)`, the v1 framing. Only
/// [`ControlKindV2`] kinds, in the plain form, with a non-empty body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlV2 {
    /// The kind.
    pub kind: ControlKindV2,
    /// The request id (non-empty; a certificate's is `cert:` and a non-empty request id).
    pub request_id: String,
    /// The plain body (non-empty).
    pub body: Vec<u8>,
}

impl ControlV2 {
    /// Decode strictly, in the runtime's order. A v1-only kind (2-7) under v2 is `control_kind`; kind 1 in
    /// the sealed form (the request, which is v1-only) is `control_form`.
    pub fn decode(bytes: &[u8]) -> Result<Self, PayloadError> {
        let (_, mut r) = Reader::versioned_in(bytes, &[PAYLOAD_VERSION_V2])?;
        let kind = ControlKindV2::from_byte(r.u8()?).ok_or(PayloadError::ControlKind)?;
        let request_id = r.text()?;
        if r.u8()? != 0 {
            return Err(PayloadError::ControlForm);
        }
        let body = r.frame()?.to_vec();
        r.end()?;
        if request_id.is_empty() {
            return Err(PayloadError::EmptyRequestId);
        }
        if kind == ControlKindV2::Certificate {
            match request_id.strip_prefix(CERTIFICATE_REQUEST_PREFIX) {
                Some(rest) if !rest.is_empty() => {}
                _ => return Err(PayloadError::CertificateRequestId),
            }
        }
        if body.is_empty() {
            return Err(PayloadError::EmptyBlob);
        }
        Ok(Self {
            kind,
            request_id: request_id.to_owned(),
            body,
        })
    }
}

/// The body of a control v2 certificate: `01 ‖ P(request_id) ‖ P(certificate)`. The certificate is the
/// encoded `ErasureCertificate` protobuf, opaque here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateBodyV1 {
    /// The request id of the kind-1 request this certifies (non-empty).
    pub request_id: String,
    /// The encoded certificate (non-empty).
    pub certificate: Vec<u8>,
}

impl CertificateBodyV1 {
    /// Decode strictly.
    pub fn decode(bytes: &[u8]) -> Result<Self, PayloadError> {
        let mut r = Reader::versioned(bytes)?;
        let request_id = r.text()?.to_owned();
        let certificate = r.frame()?.to_vec();
        r.end()?;
        if request_id.is_empty() || certificate.is_empty() {
            return Err(PayloadError::ControlBodyField);
        }
        Ok(Self {
            request_id,
            certificate,
        })
    }
}

/// The body of a control v2 audit record: `01 ‖ P(action) ‖ P(entry_id) ‖ P(subject) ‖ P(reason) ‖
/// be64 occurred_at_ms ‖ P(actor) ‖ u8 actor_present ‖ be32 count ‖ P(ids_digest) ‖ P(domain_digest)`.
///
/// `count` is 1 for a single record, with an empty `ids_digest`; a coalesced record (`count > 1`) carries
/// the 32-byte digest of the coalesced ids (the writer's hash: only its length is checked).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditBodyV1 {
    /// The audit action (non-empty).
    pub action: String,
    /// The audit entry id (non-empty).
    pub entry_id: String,
    /// The subject (may be empty).
    pub subject: String,
    /// The reason (may be empty).
    pub reason: String,
    /// When it happened (ms since the epoch).
    pub occurred_at_ms: u64,
    /// Who acted, if anyone. `Some("")` and `None` are distinct.
    pub actor: Option<String>,
    /// How many records this one stands for (at least 1).
    pub count: u32,
    /// Empty when `count` is 1; else 32 bytes.
    pub ids_digest: Vec<u8>,
    /// The record's domain digest (32 bytes).
    pub domain_digest: Vec<u8>,
}

impl AuditBodyV1 {
    /// Decode strictly.
    pub fn decode(bytes: &[u8]) -> Result<Self, PayloadError> {
        let mut r = Reader::versioned(bytes)?;
        let action = r.text()?.to_owned();
        let entry_id = r.text()?.to_owned();
        let subject = r.text()?.to_owned();
        let reason = r.text()?.to_owned();
        let occurred_at_ms = r.be64()?;
        let actor_text = r.text()?.to_owned();
        let actor = match r.u8()? {
            0 if actor_text.is_empty() => None,
            1 => Some(actor_text),
            _ => return Err(PayloadError::ControlBodyField),
        };
        let count = r.be32()?;
        let ids_digest = r.frame()?.to_vec();
        let domain_digest = r.frame()?.to_vec();
        r.end()?;
        let ids_ok = match count {
            0 => false,
            1 => ids_digest.is_empty(),
            _ => ids_digest.len() == AUDIT_DIGEST_LEN,
        };
        if action.is_empty()
            || entry_id.is_empty()
            || !ids_ok
            || domain_digest.len() != AUDIT_DIGEST_LEN
        {
            return Err(PayloadError::ControlBodyField);
        }
        Ok(Self {
            action,
            entry_id,
            subject,
            reason,
            occurred_at_ms,
            actor,
            count,
            ids_digest,
            domain_digest,
        })
    }
}

/// A decoded control entry of either payload version, its v2 body decoded too. The seal-key certificate
/// path keeps [`ControlV1::decode`], which refuses v2 by its version byte.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlEntry {
    /// A v1 control payload (kinds 1-7 in their v1 shapes).
    V1(ControlV1),
    /// A v2 kind-8 audit record.
    Audit {
        /// The entry's request id.
        request_id: String,
        /// The plain body bytes.
        raw: Vec<u8>,
        /// The decoded body.
        body: AuditBodyV1,
    },
    /// A v2 kind-1 erasure certificate; the entry's request id is `cert:` and `body.request_id`.
    Certificate {
        /// The plain body bytes.
        raw: Vec<u8>,
        /// The decoded body.
        body: CertificateBodyV1,
    },
}

impl ControlEntry {
    /// Decode strictly, dispatching on the version byte. A certificate whose body names another request
    /// than its entry's `cert:` request id is `certificate_request_id`.
    pub fn decode(bytes: &[u8]) -> Result<Self, PayloadError> {
        let (version, _) = Reader::versioned_in(bytes, &[PAYLOAD_VERSION_V1, PAYLOAD_VERSION_V2])?;
        if version == PAYLOAD_VERSION_V1 {
            return ControlV1::decode(bytes).map(Self::V1);
        }
        let c = ControlV2::decode(bytes)?;
        match c.kind {
            ControlKindV2::Audit => Ok(Self::Audit {
                body: AuditBodyV1::decode(&c.body)?,
                request_id: c.request_id,
                raw: c.body,
            }),
            ControlKindV2::Certificate => {
                let body = CertificateBodyV1::decode(&c.body)?;
                if c.request_id.strip_prefix(CERTIFICATE_REQUEST_PREFIX)
                    != Some(body.request_id.as_str())
                {
                    return Err(PayloadError::CertificateRequestId);
                }
                Ok(Self::Certificate { raw: c.body, body })
            }
        }
    }

    /// The payload version.
    pub fn version(&self) -> u8 {
        match self {
            Self::V1(_) => PAYLOAD_VERSION_V1,
            _ => PAYLOAD_VERSION_V2,
        }
    }

    /// The vectors' word for the kind.
    pub fn kind_name(&self) -> &'static str {
        match self {
            Self::V1(c) => c.kind.name(),
            Self::Audit { .. } => ControlKindV2::Audit.name(),
            Self::Certificate { .. } => ControlKindV2::Certificate.name(),
        }
    }

    /// The entry's request id.
    pub fn request_id(&self) -> String {
        match self {
            Self::V1(c) => c.request_id.clone(),
            Self::Audit { request_id, .. } => request_id.clone(),
            Self::Certificate { body, .. } => {
                format!("{CERTIFICATE_REQUEST_PREFIX}{}", body.request_id)
            }
        }
    }

    /// The body bytes as framed in the payload.
    pub fn body(&self) -> &[u8] {
        match self {
            Self::V1(c) => &c.body,
            Self::Audit { raw, .. } | Self::Certificate { raw, .. } => raw,
        }
    }

    /// True when the body is sealed (only v1 erasure and hold).
    pub fn sealed(&self) -> bool {
        matches!(self, Self::V1(c) if c.kind.sealed())
    }
}

// ---------------------------------------------------------------------------------------------------
// One exported record

/// Why [`verify_record_entry_v7`] refuses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordEntryV7Refusal {
    /// The Record entry payload is refused.
    Entry(PayloadError),
    /// The certificate entry is not a strict Control kind 7 carrying a seal-key certificate body.
    CertEntry,
    /// The record format v7 body is refused (its own code).
    Record(RecordV7Error),
    /// No TCT, or the TCT does not verify under the pinned issuer and the placement's env.
    Signature,
    /// The v8 record carries a critical item this version does not know (`unknown_item`): not a bad
    /// signature, and never a pass. The text is the record check's refusal.
    UnknownItem(String),
    /// The TCT's `jti` does not bind the header's decision id.
    DecisionBinding,
    /// person-decision.v1's reader rule, under the header's decision id (its own rule name).
    PersonRoute(crate::person::PersonRouteError),
    /// A record carrying a `person_decision` entry whose voter records do not re-verify from the header's
    /// decision's session (`person_decision_voter_record`).
    PersonVoter(crate::voter::VoterFailure),
    /// The Gate body's seal kind disagrees with its answer, `unit_ref` or action (its own rule name).
    SealKind(crate::gate_answer::SealKindError),
    /// A person's decision in an outage behind a header that does not name its event and waiting case.
    OutageHeader(OutageHeaderError),
}

impl RecordEntryV7Refusal {
    /// The rule name.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Entry(_) => "record_entry_payload",
            Self::CertEntry => "record_v7_cert_entry",
            Self::Record(e) => e.code(),
            Self::Signature => "record_v7_signature",
            Self::UnknownItem(_) => "unknown_item",
            Self::DecisionBinding => "record_v7_decision_binding",
            Self::PersonRoute(e) => e.rule(),
            Self::PersonVoter(_) => "person_decision_voter_record",
            Self::SealKind(e) => e.rule(),
            Self::OutageHeader(e) => e.rule(),
        }
    }
}

impl fmt::Display for RecordEntryV7Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}
impl std::error::Error for RecordEntryV7Refusal {}

/// A record [`verify_record_entry_v7`] verified.
#[derive(Debug, Clone)]
pub struct VerifiedRecordEntryV7 {
    /// The decoded record.
    pub record: RecordV7,
    /// The header's decision id, bound to the TCT's `jti`.
    pub decision_id: DecisionIdV2,
    /// The seal millisecond the `jti` binding recovered (authenticated by the TCT).
    pub sealed_at_ms: u64,
    /// The header's admission millisecond. **Not authenticated offline**: the chain link covers it.
    pub admitted_at_ms: u64,
    /// The event and the waiting case as the clear header names them. **Not authenticated offline**, like
    /// the admission time.
    pub event: Option<(EventRole, ErasureTag)>,
    pub waiting_case_id: Option<DecisionIdV2>,
}

/// Verify one exported record from the pinned issuer AID alone, as the runtime's
/// `verify_record_entry_v7` (seam-trust-aitp `lib.rs` :2847): decode the Record entry payload and the
/// Control kind 7 entry strictly, resolve the record's certificate reference against it, verify the TCT
/// under the env of the header's decision-id placement, and bind the header's decision id to the `jti`.
/// Then, as the runtime's `verify_opened_record_entry_v7`, person-decision.v1's reader rule under that
/// decision id ([`check_record_person_rule`]): a `person_decided` seal (kind 6) rebuilds its person's
/// decision, a `person_decision` entry on any other kind and an `answer` seal over `escalate` are refused,
/// and a record carrying a `person_decision` entry has its voter records re-verified from the decision's
/// session. An `explore` or `explore_prepared` seal is held to the runtime's rule for its kind
/// ([`crate::gate_answer::check_record_seal_kind`]). Not checked: the entry's inclusion under its chain head, anything else inside a Gate block, and
/// the voter records of a record without a person's decision (callers run them on `record.commitment`).
pub fn verify_record_entry_v7(
    pinned_aid: &str,
    entry_payload: &[u8],
    seal_key_cert_entry: &[u8],
    now_secs: u64,
) -> Result<VerifiedRecordEntryV7, RecordEntryV7Refusal> {
    let entry = RecordV1::decode(entry_payload).map_err(RecordEntryV7Refusal::Entry)?;
    let control =
        ControlV1::decode(seal_key_cert_entry).map_err(|_| RecordEntryV7Refusal::CertEntry)?;
    if control.kind != ControlKind::SealKeyCert {
        return Err(RecordEntryV7Refusal::CertEntry);
    }
    // An empty cert or a sig that is not 64 bytes is a malformed certificate entry, as in the runtime
    // (its `SealKeyCertBody::decode` is `None` there too); `record_v7_cert_splice` is the refusal of a
    // record resolving a listed certificate ([`crate::record_v7::replay_record_without_binding`]).
    let cert = SealKeyCertBody::decode(&control.body).ok_or(RecordEntryV7Refusal::CertEntry)?;
    let cert_ref = cert.cert_ref();
    let record = RecordV7::decode(&entry.body, &|r| (*r == cert_ref).then(|| cert.clone()))
        .map_err(RecordEntryV7Refusal::Record)?;
    verify_opened_record_entry_v7(pinned_aid, entry.header, record, now_secs)
}

/// The half of [`verify_record_entry_v7`] after decoding: the checks of a record that its caller has read, from the
/// clear or from a sealed body ([`crate::record_body`]), behind the header it stood behind.
pub(crate) fn verify_opened_record_entry_v7(
    pinned_aid: &str,
    header: RecordHeaderV1,
    record: RecordV7,
    now_secs: u64,
) -> Result<VerifiedRecordEntryV7, RecordEntryV7Refusal> {
    let decision_id = header.decision_id.clone();
    let env = decision_id.placement().env().as_str();
    if record.signed_artifact.is_empty() {
        return Err(RecordEntryV7Refusal::Signature);
    }
    verify_record_v7_tct(pinned_aid, &record, Some(env), now_secs).map_err(|e| {
        if refused_for_unknown_item(&e) {
            RecordEntryV7Refusal::UnknownItem(e)
        } else {
            RecordEntryV7Refusal::Signature
        }
    })?;
    let sealed_at_ms = bound_seal_ms_tct(
        pinned_aid,
        &record,
        Some(env),
        now_secs,
        &decision_id.to_string(),
    )
    .map_err(|_| RecordEntryV7Refusal::Signature)?
    .ok_or(RecordEntryV7Refusal::DecisionBinding)?;
    check_record_person_rule(pinned_aid, &record, Some(&decision_id.to_string())).map_err(|e| {
        match e {
            RecordPersonRefusal::Route(r) => RecordEntryV7Refusal::PersonRoute(r),
            RecordPersonRefusal::Voter(v) => RecordEntryV7Refusal::PersonVoter(v.failure),
            RecordPersonRefusal::SealKind(e) => RecordEntryV7Refusal::SealKind(e),
        }
    })?;
    if record
        .gate_v2
        .as_ref()
        .is_some_and(|(g, _)| g.v4().is_some())
    {
        header
            .outage_case()
            .map_err(RecordEntryV7Refusal::OutageHeader)?;
    }
    Ok(VerifiedRecordEntryV7 {
        record,
        decision_id,
        sealed_at_ms,
        admitted_at_ms: header.admitted_at_ms,
        event: header.event,
        waiting_case_id: header.waiting_case_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const V7: &str = "019b0c4e-8f00-7abc-8def-0123456789ab";

    #[test]
    fn session_id_round_trips() {
        let s = SessionUuidV7::parse(V7).unwrap();
        assert_eq!(s.to_string(), V7);
    }

    #[test]
    fn placement_forms() {
        assert_eq!(Placement::parse("l"), Some(Placement::Live));
        assert_eq!(Placement::parse("s1"), Some(Placement::Sandbox(1)));
        for bad in ["", "s", "s0", "s01", "S1", "s4294967296", "L", "sx"] {
            assert_eq!(Placement::parse(bad), None, "{bad}");
        }
        assert_eq!(Placement::Sandbox(7).to_string(), "s7");
    }

    #[test]
    fn chain_key_rules() {
        use ChainEnv as E;
        use ChainKeyError as K;
        let k = |t, f, e, v, s| ChainKey::new(t, f, e, v, s).err();
        assert_eq!(k("acme", "f", E::Live, 0, 9), None);
        assert_eq!(k("", "f", E::Live, 0, 0), Some(K::Tenant));
        assert_eq!(k("acme", "a:b", E::Live, 0, 0), Some(K::FlowId));
        assert_eq!(k("acme", "_x", E::Live, 0, 0), Some(K::ReservedFlowId));
        assert_eq!(k("acme", "_control", E::Live, 0, 0), Some(K::ControlEnv));
        assert_eq!(k("acme", "f", E::None, 0, 0), Some(K::ControlEnv));
        assert_eq!(
            k("acme", "f", E::Sandbox, 0, 0),
            Some(K::SandboxVersionZero)
        );
        assert_eq!(k("acme", "f", E::Live, 1, 0), Some(K::LiveVersionNonZero));
        assert_eq!(
            k("acme", "_control", E::None, 1, 0),
            Some(K::ControlVersion)
        );
        assert_eq!(k("acme", "_default", E::Sandbox, 1, 0), Some(K::DefaultEnv));
        assert_eq!(
            k("acme", "_default", E::Live, 0, 1),
            Some(K::ReservedStripe)
        );
        assert_eq!(
            k("acme", "_control", E::None, 0, 1),
            Some(K::ReservedStripe)
        );
    }

    #[test]
    fn envelope_refusals_in_order() {
        assert_eq!(EntryEnvelope::decode(&[]), Err(EntryError::Malformed));
        assert_eq!(EntryEnvelope::decode(&[2, 1]), Err(EntryError::Version));
        assert_eq!(EntryEnvelope::decode(&[1]), Err(EntryError::Malformed));
        assert_eq!(EntryEnvelope::decode(&[1, 6]), Err(EntryError::Kind));
        assert_eq!(EntryEnvelope::decode(&[1, 0]), Err(EntryError::Kind));
        let chain = ChainKey::new("acme", "f", ChainEnv::Live, 0, 0).unwrap();
        let e = EntryEnvelope {
            kind: EntryKind::Record,
            chain,
            flow_seq: 1,
            payload: vec![1],
        };
        let mut b = e.encode();
        assert_eq!(EntryEnvelope::decode(&b).as_ref(), Ok(&e));
        b.push(0);
        assert_eq!(EntryEnvelope::decode(&b), Err(EntryError::TrailingBytes));
        b.pop();
        b.pop();
        assert_eq!(EntryEnvelope::decode(&b), Err(EntryError::Malformed));
        let empty = EntryEnvelope {
            payload: vec![],
            ..e.clone()
        };
        assert_eq!(
            EntryEnvelope::decode(&empty.encode()),
            Err(EntryError::EmptyPayload)
        );
        let gate = EntryEnvelope {
            kind: EntryKind::FormatGate,
            ..empty
        };
        assert!(EntryEnvelope::decode(&gate.encode()).is_ok());
        let mut bad_env = e.encode();
        // 01 kind | P(acme)=8 | P(f)=5 → env byte at 15.
        bad_env[15] = 3;
        assert_eq!(EntryEnvelope::decode(&bad_env), Err(EntryError::Malformed));
        bad_env[15] = 1;
        assert_eq!(
            EntryEnvelope::decode(&bad_env),
            Err(EntryError::Chain(ChainKeyError::SandboxVersionZero))
        );
    }

    #[test]
    fn control_new_rules() {
        let c = |kind: u8, rid: &[u8], form: u8, body: &[u8]| {
            let mut b = vec![1, kind];
            put(&mut b, rid);
            b.push(form);
            put(&mut b, body);
            ControlV1::decode(&b).err()
        };
        assert_eq!(c(7, b"r", 0, b"x"), None);
        assert_eq!(c(7, b"", 0, b"x"), Some(PayloadError::EmptyRequestId));
        assert_eq!(c(1, b"r", 1, b""), Some(PayloadError::EmptyBlob));
        assert_eq!(c(3, b"r", 0, b""), None);
        assert_eq!(c(2, b"r", 0, b"x"), Some(PayloadError::ControlForm));
        assert_eq!(c(1, &[0xff], 1, b"x"), Some(PayloadError::Malformed));
    }
}
