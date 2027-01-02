//! One decision from one file (`seam.decision-file.v1`), checked offline: that it stands in the archive, and who decided.
//!
//! The file is one line of compact JSON with a newline, its members in this order, bytes as lowercase hex:
//!
//! | member | |
//! |---|---|
//! | `entry` | the record's entry as the archive holds it: a clear header and the sealed body |
//! | `format` | `seam.decision-file.v1` |
//! | `path` | the hashes from the entry up to the top of its segment's tree, leaf first (RFC 9162 §2.1.3) |
//! | `record_key` | the key of this one record |
//! | `seal_key_cert` | the certificate of the key that sealed the record, or `null` when the record names none |
//! | `stamp` | a time stamp by its `form` (`path.v1`), or `{"form":"none","why":…}` |
//! | `statement` | the segment's signed statement |
//!
//! A statement is `01 ‖ P(cell) ‖ P(tenant) ‖ P(flow) ‖ env ‖ be32 version ‖ be32 stripe ‖ be64 from ‖ be64 upto ‖
//! prev_link ‖ head_link ‖ segment_sha256 ‖ batch_digest ‖ signer ‖ signature`, where `P(x)` is `le32(len) ‖ x`. The
//! signature is Ed25519 over `"seam.raft.archive.statement.v1\n"` and all bytes before it. The leaf of an entry is
//! `SHA-256(00 ‖ "seam.raft.archive.leaf.v1" ‖ SHA-256(entry))`, and the batch digest is
//! `SHA-256("seam.raft.archive.batch.v1" ‖ root ‖ be64 entries)`.
//!
//! A stamp `path.v1` has the members `at_line`, `form`, `later`, `lines`, `path`, `salt`, `token`: statements are stamped
//! many at a time, as the lines of one tree. `later` are the statements from the entry's to the stamped one, each linked to
//! the one before; `salt`, `at_line` (from 0), `lines` and `path` lead from that statement's line to what the `token` is over.
//! With `key` the stamped statement's name in the archive, `raft/<cell>/<chain>/<from, 20 digits>.<signer>.att`, the line is
//! `SHA-256(00 ‖ "seam.raft.archive.stamp-line.v1" ‖ salt ‖ P(key) ‖ SHA-256(statement))`, and the token is over
//! `SHA-256("seam.raft.archive.stamp.v2" ‖ root ‖ be64 lines)`.
//!
//! The pins come from outside the file, never from it: the archive's key, the issuer and the roots of the time stamp
//! authority.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::evidence::{self, Evidence};
use crate::parts::{part_proof, HeldItem};
use crate::proof::{check_record, hex_decode};
use crate::record_body::{self, OpenError};
use crate::record_v7::{RecordV7, SealKeyCertBody};
use crate::record_v8::{content_state, ContentState, ItemValue, PartOutcome, ReadAs, Secret};
use crate::stage_b::{
    get, take, verify_opened_record_entry_v7, ChainEnv, ChainKey, EntryEnvelope, EntryKind,
    RecordV1, VerifiedRecordEntryV7,
};
use crate::verify::{ed25519_verify_strict, hex};

const FORMAT: &str = "seam.decision-file.v1";
const MEMBERS: [&str; 7] = [
    "entry",
    "format",
    "path",
    "record_key",
    "seal_key_cert",
    "stamp",
    "statement",
];
/// The most bytes of a decision file: 64 MiB. A record of the largest size is half of it, in hex.
pub const FILE_MAX: usize = 64 << 20;
/// The most entries one statement covers.
const MAX_SEGMENT_ENTRIES: u64 = 4096;
/// The most files of the caller's folder that are named one by one.
const NOT_NAMED_SHOWN: usize = 20;

/// Said with every answer.
const NOT_PROVED: [&str; 4] = [
    "not proved: that the control plane admitted the archive key, or did not withdraw it since; only a check of the \
     whole archive with the root key shows the admission",
    "not proved: that no later decision or erasure undid this one, and that the chain is complete",
    "not proved: when it was made, unless a time stamp is shown above as OK",
    "whoever has this file can read this decision: it holds the decision's own key",
];

/// What the caller gives beside the file.
#[derive(Debug, Clone)]
pub struct Pins {
    /// The archive's keys (Ed25519): one of them signed the statement.
    pub archive_keys: BTreeSet<[u8; 32]>,
    /// The issuer AID, in the spelling its certificates use.
    pub issuer: String,
    /// The roots of the time stamp authority ([`crate::tsa::pem_certificates`]). `None`: no token is checked.
    pub tsa_roots: Option<Vec<Vec<u8>>>,
    /// A folder with the decision's attachments, `<decision id>/<item>`.
    pub attachments: Option<PathBuf>,
}

/// An archive key as it is handed over: 64 lowercase hex digits.
pub fn archive_key(hex: &str) -> Option<[u8; 32]> {
    hex_decode(hex)?.try_into().ok()
}

/// What a check found. `failures` and `unchecked` both empty: verified.
#[derive(Debug, Clone, Default)]
pub struct Report {
    pub lines: Vec<String>,
    pub failures: Vec<String>,
    /// What was not checked. With any of these the answer is not a yes.
    pub unchecked: Vec<String>,
}

impl Report {
    pub(crate) fn fail(&mut self, part: &str, why: impl std::fmt::Display) {
        self.failures.push(format!("{part}: {why}"));
    }

    /// 0 verified, 2 something failed, 3 nothing failed but something was not checked.
    pub fn exit_code(&self) -> u8 {
        match (self.failures.is_empty(), self.unchecked.is_empty()) {
            (false, _) => 2,
            (true, false) => 3,
            (true, true) => 0,
        }
    }
}

/// The texts of a record and the names of files are written by others: each stays on its own line, with every character
/// that does not print written out.
fn one_line(text: &str) -> String {
    let mut s = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\\' | '\'' | '"' => s.push(c),
            _ => s.extend(c.escape_debug()),
        }
    }
    s
}

impl std::fmt::Display for Report {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for l in &self.lines {
            writeln!(f, "{}", one_line(l))?;
        }
        for l in &self.failures {
            writeln!(f, "FAIL: {}", one_line(l))?;
        }
        for l in &self.unchecked {
            writeln!(f, "NOT CHECKED: {}", one_line(l))?;
        }
        match self.exit_code() {
            0 => writeln!(f, "RESULT: VERIFIED"),
            2 => writeln!(f, "RESULT: FAILED ({} problem(s))", self.failures.len()),
            _ => writeln!(
                f,
                "RESULT: NOT ALL CHECKED (nothing wrong found; {} line(s) above say what was not checked)",
                self.unchecked.len()
            ),
        }
    }
}

/// Checks the bytes of one decision file. Each failure starts with the part that is wrong: `file`, `statement`, `entry`,
/// `path`, `seal_key_cert`, `record_key`, `stamp`, or `record <decision id>` for the content behind a record that is whole.
pub fn check(file: &[u8], pins: &Pins, now_secs: u64) -> Report {
    check_with_evidence(file, pins, None, now_secs)
}

/// [`check`], and with an evidence file also the settings that the record names and the model's answer. Its failures start
/// with `evidence`, `settings <hash>`, `answer` or `certificate <hash>`.
pub fn check_with_evidence(
    file: &[u8],
    pins: &Pins,
    evidence: Option<&Evidence>,
    now_secs: u64,
) -> Report {
    let mut r = Report::default();
    match DecisionFile::read(file) {
        Ok(f) => check_parts(&f, pins, evidence, now_secs, &mut r),
        Err(why) => r.fail("file", why),
    }
    r
}

// ----- the file --------------------------------------------------------------------------------------

struct DecisionFile {
    entry: Vec<u8>,
    path: Vec<Vec<u8>>,
    record_key: [u8; 32],
    seal_key_cert: Option<Vec<u8>>,
    stamp: Stamp,
    statement: Vec<u8>,
}

enum Stamp {
    /// No stamp, and the writer's reason.
    None(&'static str),
    Path(StampPath),
    /// A form that this version does not know.
    Unknown,
}

/// The way from the stamped statement's line to what the token is over.
struct StampPath {
    salt: [u8; 32],
    at_line: u64,
    lines: u64,
    path: Vec<Vec<u8>>,
    /// The statements after the entry's, up to the stamped one.
    later: Vec<Vec<u8>>,
    token: Vec<u8>,
}

fn why_no_stamp(code: &str) -> Option<&'static str> {
    Some(match code {
        "not_found" => {
            "none was found for this decision, and not every list of the archive was looked at"
        }
        "not_valid" => "a list was stamped, but it or its token did not hold, so it was left out",
        "not_there" => {
            "the archive had none of this form for this decision when the file was written"
        }
        _ => return None,
    })
}

impl DecisionFile {
    fn read(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > FILE_MAX {
            return Err("larger than 64 MiB, which no decision file is".into());
        }
        let doc: Value = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
        // One form only. The members of an object come back sorted and once each, so this also refuses a doubled
        // member, another order, another spelling and anything after the end.
        if format!("{doc}\n").as_bytes() != bytes {
            return Err(
                "not in the one form of this format (compact JSON, each member once and in order, one line end)"
                    .into(),
            );
        }
        if doc["format"] != FORMAT {
            return Err(format!("`format` is not {FORMAT}"));
        }
        members(&doc, &MEMBERS)?;
        let part = |name: &str| {
            let bytes = doc[name].as_str().and_then(hex_decode);
            bytes.ok_or_else(|| format!("`{name}` is not lowercase hex"))
        };
        let stamp = &doc["stamp"];
        Ok(Self {
            entry: part("entry")?,
            path: hashes(&doc["path"]).ok_or("`path` is not a list of 32-byte hashes in hex")?,
            record_key: part("record_key")?
                .try_into()
                .map_err(|_| "`record_key` is not 32 bytes")?,
            seal_key_cert: match &doc["seal_key_cert"] {
                Value::Null => None,
                _ => Some(part("seal_key_cert")?),
            },
            stamp: match stamp["form"].as_str().ok_or("`stamp` has no form")? {
                "none" => {
                    members(stamp, &["form", "why"]).map_err(|e| format!("`stamp`: {e}"))?;
                    let why = stamp["why"].as_str().and_then(why_no_stamp);
                    Stamp::None(why.ok_or("`stamp.why` is not a known reason")?)
                }
                "path.v1" => {
                    Stamp::Path(StampPath::read(stamp).map_err(|e| format!("`stamp`: {e}"))?)
                }
                _ => Stamp::Unknown,
            },
            statement: part("statement")?,
        })
    }
}

impl StampPath {
    fn read(stamp: &Value) -> Result<Self, String> {
        members(
            stamp,
            &["at_line", "form", "later", "lines", "path", "salt", "token"],
        )?;
        let bytes = |name: &str| stamp[name].as_str().and_then(hex_decode);
        let number = |name: &str| {
            let n = stamp[name].as_u64();
            n.ok_or_else(|| format!("`{name}` is not a number"))
        };
        Ok(Self {
            salt: bytes("salt")
                .and_then(|s| s.try_into().ok())
                .filter(|s| *s != [0; 32])
                .ok_or("`salt` is not 32 random bytes of hex")?,
            at_line: number("at_line")?,
            lines: number("lines")?,
            path: hashes(&stamp["path"]).ok_or("`path` is not a list of 32-byte hashes in hex")?,
            later: list(&stamp["later"]).ok_or("`later` is not a list of hex")?,
            token: bytes("token").ok_or("`token` is not lowercase hex")?,
        })
    }

    /// What the token must be over: the later statements lead from the entry's statement to the stamped one, and its line
    /// with the path leads to the top of the stamped tree. `first` is read from `first_bytes`.
    fn digest(
        &self,
        first: &Statement,
        first_bytes: &[u8],
        keys: &BTreeSet<[u8; 32]>,
    ) -> Result<[u8; 32], String> {
        let (mut stamped, mut stamped_bytes) = (None, first_bytes);
        for bytes in &self.later {
            let last = stamped.as_ref().unwrap_or(first);
            let next = Statement::signed_by(bytes, keys)
                .map_err(|why| format!("a later statement: {why}"))?;
            if next.cell != last.cell
                || next.chain != last.chain
                || Some(next.from) != last.upto.checked_add(1)
                || next.prev_link != last.head_link
            {
                return Err("a later statement does not follow the one before it".into());
            }
            (stamped, stamped_bytes) = (Some(next), bytes);
        }
        if self.at_line >= self.lines {
            return Err("its line is not one of the stamped lines".into());
        }
        let key = stamped.as_ref().unwrap_or(first).object_key();
        let line = Sha256::new()
            .chain_update(b"\x00seam.raft.archive.stamp-line.v1")
            .chain_update(self.salt)
            // A cell, tenant and flow name are each far below 4 GiB, as the file is.
            .chain_update((key.len() as u32).to_le_bytes())
            .chain_update(&key)
            .chain_update(Sha256::digest(stamped_bytes))
            .finalize()
            .into();
        let root = crate::merkle::root_from_path(&line, self.at_line, self.lines, &self.path)
            .ok_or("its path has not the length that the number of lines asks for")?;
        Ok(Sha256::new()
            .chain_update(b"seam.raft.archive.stamp.v2")
            .chain_update(root)
            .chain_update(self.lines.to_be_bytes())
            .finalize()
            .into())
    }
}

fn list(v: &Value) -> Option<Vec<Vec<u8>>> {
    let bytes = |h: &Value| hex_decode(h.as_str()?);
    v.as_array()?.iter().map(bytes).collect()
}

fn hashes(v: &Value) -> Option<Vec<Vec<u8>>> {
    list(v).filter(|hashes| hashes.iter().all(|h| h.len() == 32))
}

fn members(v: &Value, want: &[&str]) -> Result<(), String> {
    let have = v.as_object().map(|o| o.keys().map(String::as_str));
    if have.is_some_and(|have| have.eq(want.iter().copied())) {
        Ok(())
    } else {
        Err(format!("its members are not exactly {}", want.join(", ")))
    }
}

// ----- the archive's statement -----------------------------------------------------------------------

struct Statement {
    cell: String,
    chain: ChainKey,
    from: u64,
    upto: u64,
    /// The chain's links before and after the segment.
    prev_link: [u8; 32],
    head_link: [u8; 32],
    batch_digest: [u8; 32],
    signer: [u8; 32],
}

impl Statement {
    /// Reads a statement and verifies it under one of the pinned keys.
    fn signed_by(bytes: &[u8], keys: &BTreeSet<[u8; 32]>) -> Result<Self, &'static str> {
        let (st, signature) = Self::decode(bytes)?;
        if !keys.contains(&st.signer) {
            return Err("signed by an archive key that is not pinned (--archive-key)");
        }
        let key = ed25519_dalek::VerifyingKey::from_bytes(&st.signer)
            .map_err(|_| "the archive key is not an Ed25519 key")?;
        let signed = &bytes[..bytes.len() - signature.len()];
        let message = [&b"seam.raft.archive.statement.v1\n"[..], signed].concat();
        if !ed25519_verify_strict(&key, &message, &signature) {
            return Err("its signature does not verify");
        }
        Ok(st)
    }

    /// The statement and its signature, which is the last bytes.
    fn decode(b: &[u8]) -> Result<(Self, [u8; 64]), &'static str> {
        const SHORT: &str = "it is cut short";
        if b.first() != Some(&0x01) {
            return Err("it is not a statement version 1");
        }
        let p = &mut 1usize;
        let text = |p: &mut usize| std::str::from_utf8(get(b, p)?).ok().map(str::to_owned);
        let cell = text(p).ok_or(SHORT)?;
        if !(1..=128).contains(&cell.len()) {
            return Err("its cell name is not 1 to 128 bytes");
        }
        let (tenant, flow) = text(p).zip(text(p)).ok_or(SHORT)?;
        let [env] = take(b, p).ok_or(SHORT)?;
        let version = u32::from_be_bytes(take(b, p).ok_or(SHORT)?);
        let stripe = u32::from_be_bytes(take(b, p).ok_or(SHORT)?);
        let chain = ChainEnv::from_byte(env)
            .and_then(|env| ChainKey::new(&tenant, &flow, env, version, stripe).ok())
            .ok_or("it does not name a chain")?;
        let from = u64::from_be_bytes(take(b, p).ok_or(SHORT)?);
        let upto = u64::from_be_bytes(take(b, p).ok_or(SHORT)?);
        if upto < from {
            return Err("its last entry is before its first");
        }
        let prev_link = take(b, p).ok_or(SHORT)?;
        let head_link = take(b, p).ok_or(SHORT)?;
        // The segment file's own hash is for a reader of the whole archive.
        let _: [u8; 32] = take(b, p).ok_or(SHORT)?;
        let batch_digest = take(b, p).ok_or(SHORT)?;
        let signer = take(b, p).ok_or(SHORT)?;
        let signature = take(b, p).ok_or(SHORT)?;
        if *p != b.len() {
            return Err("it has bytes after its signature");
        }
        let st = Self {
            cell,
            chain,
            from,
            upto,
            prev_link,
            head_link,
            batch_digest,
            signer,
        };
        Ok((st, signature))
    }

    /// The chain's name, as the archive spells it.
    fn chain_name(&self) -> String {
        let c = &self.chain;
        let env = match c.env() {
            ChainEnv::None => "_control",
            env => env.as_str(),
        };
        let (tenant, flow) = (c.tenant(), c.flow_id());
        format!("{tenant}/{flow}/{env}/v{}/s{}", c.version(), c.stripe())
    }

    /// The name of the statement's object in the archive.
    fn object_key(&self) -> String {
        format!(
            "raft/{}/{}/{:020}.{}.att",
            self.cell,
            self.chain_name(),
            self.from,
            hex(&self.signer)
        )
    }

    /// The entry is the leaf that this statement covers at the entry's own position.
    fn covers(
        &self,
        entry: &[u8],
        env: &EntryEnvelope,
        path: &[Vec<u8>],
    ) -> Result<(), &'static str> {
        if env.chain != self.chain {
            return Err("the statement is of another chain");
        }
        let (at, last) = (env.flow_seq.checked_sub(self.from), self.upto - self.from);
        let Some(at) = at.filter(|at| *at <= last && last < MAX_SEGMENT_ENTRIES) else {
            return Err("the statement does not cover the entry's position");
        };
        let leaf = Sha256::new()
            .chain_update(b"\x00seam.raft.archive.leaf.v1")
            .chain_update(Sha256::digest(entry))
            .finalize()
            .into();
        let root = crate::merkle::root_from_path(&leaf, at, last + 1, path)
            .ok_or("the path has not the length that the statement asks for")?;
        let digest: [u8; 32] = Sha256::new()
            .chain_update(b"seam.raft.archive.batch.v1")
            .chain_update(root)
            .chain_update((last + 1).to_be_bytes())
            .finalize()
            .into();
        if digest != self.batch_digest {
            return Err("the entry and its path do not lead to the signed digest");
        }
        Ok(())
    }
}

// ----- the checks ------------------------------------------------------------------------------------

fn check_parts(
    f: &DecisionFile,
    pins: &Pins,
    evidence: Option<&Evidence>,
    now_secs: u64,
    r: &mut Report,
) {
    let st = Statement::signed_by(&f.statement, &pins.archive_keys)
        .map_err(|why| r.fail("statement", why))
        .ok();
    let env = match EntryEnvelope::decode(&f.entry) {
        Ok(e) if e.kind == EntryKind::Record => e,
        Ok(_) => return r.fail("entry", "not a record of a decision"),
        Err(e) => return r.fail("entry", e),
    };
    // `None`: the statement itself failed.
    let placed = st.as_ref().map(|st| st.covers(&f.entry, &env, &f.path));
    let misplaced = placed.and_then(Result::err);
    let record = match open(f, pins, &env, now_secs) {
        Ok(v) => Some(v),
        // An entry that does not open and is not covered either is the wrong entry: said once, below.
        Err(Refusal::Key) if misplaced.is_some() => None,
        Err(Refusal::Key) => {
            r.fail("record_key", "the entry does not open under it");
            None
        }
        Err(Refusal::Part(part, why)) => {
            r.fail(part, why);
            None
        }
    };
    if let Some(why) = misplaced {
        // An entry that opens and verifies is whole, so what is wrong is how it is led to the statement.
        r.fail(if record.is_some() { "path" } else { "entry" }, why);
    }
    if let Some(v) = &record {
        check_contents(v, pins.attachments.as_deref(), r);
    }
    if let (Some(st), Some(Ok(()))) = (&st, placed) {
        r.lines.push(format!(
            "archive: OK, entry {} of {} in cell {}, in a signed statement over entries {}..={}",
            env.flow_seq,
            st.chain_name(),
            st.cell,
            st.from,
            st.upto
        ));
    }
    // Without its statement there is nothing that a stamp could be the stamp of.
    if let Some(st) = &st {
        check_stamp(f, st, placed == Some(Ok(())), pins, r);
    }
    let of_evidence = match (evidence, &record) {
        (Some(e), Some(v)) if r.failures.is_empty() => evidence::check(v, e, r),
        (Some(_), _) => {
            r.unchecked
                .push("evidence: not looked at, because the decision itself does not hold".into());
            Vec::new()
        }
        (None, _) => Vec::new(),
    };
    if let Some(v) = record.filter(|_| r.failures.is_empty()) {
        show(&v, r);
        r.lines
            .push(format!("record: OK, signed for issuer {}", pins.issuer));
        r.lines.extend(of_evidence);
    }
    r.lines.extend(NOT_PROVED.map(|n| format!("note: {n}")));
}

/// `placed`: the entry is under the statement, so a stamp of the statement is one of the decision.
fn check_stamp(f: &DecisionFile, st: &Statement, placed: bool, pins: &Pins, r: &mut Report) {
    let stamp = match &f.stamp {
        Stamp::None(why) => {
            r.lines
                .push(format!("time stamp: none; the file's writer says: {why}"));
            if pins.tsa_roots.is_some() {
                r.unchecked
                    .push("time stamp: --tsa-ca asks for one, and the file has none".into());
            }
            return;
        }
        Stamp::Unknown => {
            return r
                .unchecked
                .push("time stamp: of a form that this version does not read".into())
        }
        Stamp::Path(p) => p,
    };
    let digest = match stamp.digest(st, &f.statement, &pins.archive_keys) {
        Ok(d) => d,
        Err(why) => return r.fail("stamp", why),
    };
    let Some(roots) = &pins.tsa_roots else {
        return r.unchecked.push(
            "time stamp: its token was not checked, so the time is not proved (give the roots of the time stamp \
             authority with --tsa-ca)"
                .into(),
        );
    };
    match crate::tsa::verify_token(&stamp.token, &digest, roots) {
        Ok(at) if placed => r.lines.push(format!(
            "time stamp: OK, the decision was in the archive by {} (revocation not checked)",
            utc(at)
        )),
        Ok(_) => r.lines.push(
            "time stamp: its token holds, but the entry is not under the stamped statement, so it says nothing of this \
             decision"
                .into(),
        ),
        Err(why) => r.fail(
            "stamp",
            format!("the token does not verify over what the line and its path lead to: {why}"),
        ),
    }
}

enum Refusal {
    /// The record key does not open the entry.
    Key,
    Part(&'static str, String),
}

fn entry(why: impl std::fmt::Display) -> Refusal {
    Refusal::Part("entry", why.to_string())
}

/// Opens the record and verifies what it says: all that the `commitment` command asks of a record.
fn open(
    f: &DecisionFile,
    pins: &Pins,
    env: &EntryEnvelope,
    now_secs: u64,
) -> Result<VerifiedRecordEntryV7, Refusal> {
    let bad_cert = |why: &str| Refusal::Part("seal_key_cert", why.to_owned());
    let issued = |c: &SealKeyCertBody| {
        crate::commitment::verify_seal_key_cert(&pins.issuer, &c.cert, &c.sig).is_ok()
    };
    let cert = match &f.seal_key_cert {
        None => None,
        Some(b) => Some(SealKeyCertBody::decode(b).filter(issued).ok_or_else(|| {
            bad_cert("not a certificate that the pinned issuer signed (--issuer)")
        })?),
    };
    let sealed = RecordV1::decode_for_chain(&env.payload, &env.chain).map_err(entry)?;
    // The payload is the header, then the framed body.
    let header = &env.payload[..env.payload.len() - 4 - sealed.body.len()];
    let plain = record_body::open(&f.record_key, header, &sealed.body).map_err(|e| match e {
        OpenError::Key => Refusal::Key,
        OpenError::Form(why) => entry(why),
    })?;
    let asked = std::cell::Cell::new(None);
    let record = RecordV7::decode(&plain, &|want| {
        asked.set(Some(*want));
        cert.clone().filter(|c| c.cert_ref() == *want)
    });
    match (&cert, asked.get()) {
        (Some(c), Some(want)) if c.cert_ref() != want => {
            return Err(bad_cert("not the certificate that the record names"))
        }
        (None, Some(_)) => return Err(bad_cert("the record names one, and the file has none")),
        (Some(_), None) if record.is_ok() => return Err(bad_cert("the record names none")),
        _ => {}
    }
    let record = record.map_err(entry)?;
    let v = verify_opened_record_entry_v7(&pins.issuer, sealed.header, record, now_secs)
        .map_err(|e| entry(format!("the record does not verify: {e}")))?;
    if v.record.gate_v1.is_some() {
        return Err(entry(
            "a Gate block version 1, which this program does not read",
        ));
    }
    check_record(
        &v.record.commitment,
        v.record.gate_v2.as_ref().map(|(g, _)| g),
        &pins.issuer,
        Some(&v.decision_id.to_string()),
        None,
        v.record.selection.as_ref(),
    )
    .map_err(entry)?;
    Ok(v)
}

// ----- the contents ----------------------------------------------------------------------------------

/// The attachments of a verified record are never in the file: they come from the caller's folder, or are not checked.
fn check_contents(v: &VerifiedRecordEntryV7, dir: Option<&Path>, r: &mut Report) {
    let id = v.decision_id.to_string();
    let record = format!("record {id}");
    let folder = dir.map(|d| d.join(&id));
    let mut looked_at = BTreeSet::new();
    let (mut matched, mut absent) = (0usize, Vec::new());
    match content_state(Some(&v.record), ReadAs::Entry, |_, _| PartOutcome::NotTried) {
        ContentState::Complete => {}
        ContentState::NotAvailableNow => {
            // In this state every held item has its secret, in the same order.
            let held = v.record.items.iter().flat_map(|i| i.held());
            for ((n, item), secret) in held.zip(v.record.secrets.iter().flatten()) {
                let path = folder.as_ref().map(|f| f.join(n.to_string()));
                looked_at.extend(path.clone());
                match path.map_or(Attachment::Absent, |p| attachment(&p, item, secret)) {
                    Attachment::Matches => matched += 1,
                    Attachment::Absent => absent.push(n.to_string()),
                    Attachment::Differs => r.fail(
                        &record,
                        format!(
                            "attachment {n}: the file given is not the content the signed record names"
                        ),
                    ),
                    Attachment::Unreadable(why) => r.unchecked.push(format!(
                        "{record}: attachment {n}: could not be read, not checked: {why}"
                    )),
                }
            }
        }
        state => r.fail(
            &record,
            format!(
                "contents {}: the signature verifies, but content the record names is not there",
                state.as_str()
            ),
        ),
    }
    if !absent.is_empty() {
        let hint = match dir {
            None => " (give them with --attachments <DIR>)",
            Some(_) => "",
        };
        r.unchecked.push(format!(
            "{record}: the signature verifies; attachments not given, not checked: item {} of {id}{hint}",
            absent.join(", ")
        ));
    }
    if let (Some(dir), Some(folder)) = (dir, folder) {
        not_named(dir, &folder, &looked_at, r);
        r.lines.push(format!(
            "attachments: {matched} checked, each the content the record names"
        ));
    }
}

#[derive(Debug, PartialEq)]
enum Attachment {
    Matches,
    Differs,
    Absent,
    /// It may not be read, or is a link or a folder: that says nothing about the record.
    Unreadable(String),
}

/// One file of the caller against the length and the keyed proof in the signed record. Never reads more than one byte
/// past that length, which is at most 16 MiB (a record over the limits has its content missing).
fn attachment(path: &Path, item: &HeldItem, secret: &Secret) -> Attachment {
    use std::io::Read as _;
    if path.parent().is_some_and(Path::is_symlink) {
        return Attachment::Unreadable("its folder is a link".into());
    }
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.is_file() => {}
        Ok(_) => return Attachment::Unreadable("not a plain file".into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Attachment::Absent,
        Err(e) => return Attachment::Unreadable(e.to_string()),
    }
    let mut bytes = Vec::new();
    let most = u64::from(item.plain_length) + 1;
    let read = std::fs::File::open(path).and_then(|f| f.take(most).read_to_end(&mut bytes));
    if let Err(e) = read {
        return Attachment::Unreadable(e.to_string());
    }
    let proof = part_proof(&secret.salt, item.role, item.media, &bytes);
    if u32::try_from(bytes.len()) == Ok(item.plain_length) && proof == Ok(item.proof) {
        Attachment::Matches
    } else {
        Attachment::Differs
    }
}

/// Every file of the folder that the record does not name, `<decision id>/<item>` or anything else but a hidden one: the
/// caller gave it, and nothing here speaks for it.
fn not_named(dir: &Path, folder: &Path, looked_at: &BTreeSet<PathBuf>, r: &mut Report) {
    let mut left = Vec::new();
    let mut list = |d: &Path| -> Vec<PathBuf> {
        let entries = std::fs::read_dir(d)
            .and_then(|es| es.map(|e| e.map(|e| e.path())).collect::<Result<_, _>>());
        let mut paths: Vec<PathBuf> = entries.unwrap_or_else(|e| {
            let d = d.display();
            r.unchecked
                .push(format!("{d}: could not be listed, not checked: {e}"));
            Vec::new()
        });
        paths.retain(|p| {
            let name = p.file_name().unwrap_or_default();
            !name.as_encoded_bytes().starts_with(b".")
        });
        paths
    };
    for p in list(dir) {
        if p.is_dir() && !p.is_symlink() {
            left.extend(list(&p).into_iter().filter(|p| !looked_at.contains(p)));
        } else if p != folder || looked_at.is_empty() {
            left.push(p);
        } // else: this decision's folder is a link, which each of its attachments has said.
    }
    left.sort();
    for p in left.iter().take(NOT_NAMED_SHOWN) {
        let p = p.strip_prefix(dir).unwrap_or(p).display();
        r.unchecked.push(format!(
            "given, but the record does not name it, not checked: {p}"
        ));
    }
    if left.len() > NOT_NAMED_SHOWN {
        let more = left.len() - NOT_NAMED_SHOWN;
        r.unchecked
            .push(format!("and {more} more files given and not checked"));
    }
}

// ----- what the decision says ------------------------------------------------------------------------

/// What was decided, by whom and why, from the verified record.
fn show(v: &VerifiedRecordEntryV7, r: &mut Report) {
    let (rec, c) = (&v.record, &v.record.commitment);
    let mut line = |name: &str, text: String| r.lines.push(format!("  {name:<12}: {text}"));
    line("decision", v.decision_id.to_string());
    line("decided", c.action.clone());
    if let Some(d) = rec.items.as_ref().and_then(|i| i.decided_amount()) {
        let amount = d.amount.as_ref().map(ToString::to_string);
        let amount = amount.unwrap_or_else(|| "no amount is stated (that is not 0)".into());
        line(
            "amount",
            format!(
                "{amount}, for the action {:?} (as the caller stated)",
                d.action
            ),
        );
    }
    line("sealed at", utc(v.sealed_at_ms / 1000));
    line("authority", c.authority.clone());
    line("committer", c.committer.clone());
    if let Some(s) = &c.supersedes {
        line("supersedes", s.clone());
    }
    if let Some(q) = &rec.requester {
        line("requester", format!("{} (kind {})", q.id, q.kind));
    }
    if let Some(t) = &rec.took_part {
        line(
            "took part",
            format!("{} (not signed by the record)", t.participants.join(", ")),
        );
    }
    for e in &c.explanation {
        let mut text = format!("{}: {}", e.participant, e.value);
        if let Some(x) = e.confidence {
            let _ = write!(text, ", confidence {x}");
        }
        let _ = write!(text, ": {}", e.reason);
        if let Some(who) = e.stated_by() {
            let _ = write!(text, " (stated by the {who})");
        }
        line(&e.kind, text);
    }
    let hash =
        |h: &Option<[u8; 32]>| h.map_or_else(String::new, |h| format!(", sha256 {}", hex(&h)));
    for (n, i) in rec.items.iter().flat_map(|i| i.list()).enumerate() {
        let text = match i.value() {
            // Shown above.
            ItemValue::DecidedAmount(_) => continue,
            ItemValue::Reference {
                system,
                id,
                hash: h,
            } => format!("{id} in {system}{}", hash(h)),
            ItemValue::Decision {
                relation,
                id,
                hash: h,
            } => format!("decision {id}, relation {relation}{}", hash(h)),
            ItemValue::CustomerBox(b) => format!("the customer's own bytes: {}", hex(b)),
            ItemValue::Held(h) => format!("an attachment of {} bytes", h.plain_length),
            ItemValue::Unknown(_) | ItemValue::MustRefuse(_) => format!(
                "of type {:#06x}, which this version does not know",
                i.item_type()
            ),
        };
        line(&format!("item {n}"), text);
    }
    let gate = rec.gate_v2.as_ref().map(|(g, _)| g);
    if crate::gate_answer::gate_answer_word(gate) == Some("not_read") {
        line(
            "answer",
            "not read, so the seal kind was not checked against it".into(),
        );
    }
    if let Some(o) = gate.and_then(|g| g.v4()) {
        line(
            "outage",
            format!(
                "the server states that the model was out ({}); this is not checked",
                o.reason_words()
            ),
        );
    }
    if let Some((role, tag)) = &v.event {
        line(
            "event",
            format!(
                "{} {tag} (the tag can be checked only with the customer's key)",
                role.as_str()
            ),
        );
    }
    if let Some(case) = &v.waiting_case_id {
        line(
            "case",
            format!("{case} (named by the header, not signed by the record)"),
        );
    }
}

/// `2027-01-02 12:00:00 UTC`.
pub(crate) fn utc(secs: u64) -> String {
    // Days to a civil date, with years that begin in March (so a leap day is a year's last).
    let day = secs / 86_400 + 719_468;
    let (era, doe) = (day / 146_097, day % 146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = era * 400 + yoe + u64::from(m <= 2);
    let (h, min, s) = (secs / 3600 % 24, secs / 60 % 60, secs % 60);
    format!("{y:04}-{m:02}-{d:02} {h:02}:{min:02}:{s:02} UTC")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_attachment_is_the_bytes_the_record_names_or_differs() {
        let secret = Secret {
            position: 0,
            key: [1; 32],
            salt: std::array::from_fn(|i| i as u8),
        };
        let item = HeldItem {
            role: 1,
            media: 1,
            message_number: 0,
            plain_length: 5,
            stored_length: 50,
            proof: part_proof(&secret.salt, 1, 1, b"hello").unwrap(),
            stored_hash: [0; 32],
        };
        let path = std::env::temp_dir().join(format!("seam-attachment-{}", std::process::id()));
        for (bytes, want) in [
            (&b"hello"[..], Attachment::Matches),
            (b"hellO", Attachment::Differs),
            (b"hello!", Attachment::Differs),
        ] {
            std::fs::write(&path, bytes).unwrap();
            assert_eq!(attachment(&path, &item, &secret), want);
        }
        std::fs::remove_file(&path).unwrap();
        assert_eq!(attachment(&path, &item, &secret), Attachment::Absent);
    }

    #[test]
    fn a_stamp_reaches_the_entry_only_over_linked_statements_of_pinned_keys() {
        use ed25519_dalek::{Signer, SigningKey};
        let key = SigningKey::from_bytes(&std::array::from_fn(|i| i as u8));
        let statement = |tenant: &str, from: u64, prev: u8, head: u8| {
            let mut b = vec![1];
            for text in ["cell-a", tenant, "_default"] {
                b.extend((text.len() as u32).to_le_bytes());
                b.extend(text.as_bytes());
            }
            b.extend([&[2][..], &[0; 8]].concat()); // live, version 0, stripe 0
            b.extend([from.to_be_bytes(), (from + 1).to_be_bytes()].concat());
            b.extend([[prev; 32], [head; 32], [0; 32], [0; 32]].concat());
            b.extend(key.verifying_key().as_bytes());
            let signed = [&b"seam.raft.archive.statement.v1\n"[..], &b].concat();
            b.extend(key.sign(&signed).to_bytes());
            b
        };
        let pinned = BTreeSet::from([key.verifying_key().to_bytes()]);
        let first_bytes = statement("acme", 0, 0, 1);
        let first = Statement::signed_by(&first_bytes, &pinned).unwrap();
        let stamp = |later| StampPath {
            salt: [3; 32],
            at_line: 0,
            lines: 1,
            path: Vec::new(),
            later,
            token: Vec::new(),
        };
        let check = |later: Vec<Vec<u8>>, keys: &BTreeSet<[u8; 32]>| {
            stamp(later).digest(&first, &first_bytes, keys)
        };
        let next = statement("acme", 2, 1, 2);
        let after = statement("acme", 4, 2, 3);
        // The token is over the last statement alone, whatever leads to it.
        let last = Statement::signed_by(&after, &pinned).unwrap();
        let alone = stamp(vec![]).digest(&last, &after, &pinned);
        assert!(alone.is_ok());
        assert_eq!(check(vec![next.clone(), after.clone()], &pinned), alone);
        for wrong in [
            after,                       // one is left out
            statement("acme", 2, 9, 2),  // another link
            statement("other", 2, 1, 2), // another chain
        ] {
            let why = check(vec![wrong], &pinned).unwrap_err();
            assert!(why.contains("does not follow"), "{why}");
        }
        assert!(check(vec![next], &BTreeSet::new())
            .unwrap_err()
            .contains("not pinned"));
    }

    #[test]
    fn a_time_is_shown_as_its_date() {
        assert_eq!(utc(951_827_696), "2000-02-29 12:34:56 UTC");
        assert_eq!(utc(1_798_761_600), "2027-01-01 00:00:00 UTC");
    }
}
