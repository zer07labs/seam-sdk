//! Read format v8, what digest v8 adds to a record: the items (`0x08`), the secrets of its parts
//! (`0x09`), the requester (`0x0A`), the digest over them, and what state the content is in
//! ([`ContentState`]). The record itself is still read by [`crate::record_v7`]; the parts by
//! [`crate::parts`]. Written from the format's page and checked against `conformance/v8/`.
//!
//! The secrets are in the sealed record only: never in a digest, a public form or a bundle.

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::commitment::{Commitment, CommitmentRefusal, COMMITMENT_DIGEST_DOMAIN_V8};
use crate::parts::HeldItem;
use crate::record_v7::{be64_frame, digest_slots, RecordV7};

pub const ITEMS_TRAILER: u8 = 0x08;
pub const SECRETS_TRAILER: u8 = 0x09;
pub const REQUESTER_TRAILER: u8 = 0x0a;
pub const TOOK_PART_TRAILER: u8 = 0x0b;

/// The one critical item type this version knows: a held part.
pub const HELD_PART: u16 = 0x8001;
/// An item type with this bit set must be understood, or the record is refused.
const CRITICAL: u16 = 0x8000;

pub const ITEMS_MAX: usize = 16;
pub const ITEMS_BODY_MAX: usize = 4096;
/// The most bytes of an unpacked record a reader takes: 16 MiB.
pub const RECORD_BYTES_MAX: usize = 16 * 1024 * 1024;

const BODY_VERSION: u8 = 1;

fn refuse<T>(rule: &'static str, detail: impl Into<String>) -> Result<T, CommitmentRefusal> {
    Err(CommitmentRefusal::new(rule, detail))
}

fn framed_hash(domain: &[u8], body: &[u8]) -> [u8; 32] {
    let mut m = Vec::with_capacity(16 + domain.len() + body.len());
    be64_frame(&mut m, domain);
    m.extend_from_slice(body);
    Sha256::digest(&m).into()
}

/// The digest of an items body; an empty body stands for "no items".
pub fn items_hash(body: &[u8]) -> [u8; 32] {
    framed_hash(b"seam-items:v1", body)
}

/// The digest of a requester body; an empty body stands for "no requester".
pub fn requester_hash(body: &[u8]) -> [u8; 32] {
    framed_hash(b"seam-requester:v1", body)
}

struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(head)
    }

    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.bytes(N)?.try_into().ok()
    }

    fn byte(&mut self) -> Option<u8> {
        self.array::<1>().map(|[b]| b)
    }

    /// `u8(len) ‖ text`, not empty.
    fn text(&mut self) -> Option<String> {
        let n = self.byte()?;
        let s = std::str::from_utf8(self.bytes(n.into())?).ok()?;
        (!s.is_empty()).then(|| s.to_owned())
    }

    /// `0x00`, or `0x01 ‖ 32 bytes`; then nothing.
    fn last_hash(&mut self) -> Option<Option<[u8; 32]>> {
        let hash = match self.byte()? {
            0 => None,
            1 => Some(self.array()?),
            _ => return None,
        };
        self.0.is_empty().then_some(hash)
    }

    /// `0x00`, or `0x01 ‖ be64 number ‖ u8 decimals ‖ u8 b ‖ unit[b]`; then nothing.
    fn last_amount(&mut self) -> Option<Option<Amount>> {
        let amount = match self.byte()? {
            0 => None,
            1 => Some(Amount {
                number: u64::from_be_bytes(self.array()?),
                decimals: self.byte()?,
                unit: self.text()?,
            }),
            _ => return None,
        };
        (self.0.is_empty() && amount.as_ref().is_none_or(Amount::well_formed)).then_some(amount)
    }
}

// ----- the decided amount ---------------------------------------------------------------------------

/// The item type of a decided amount.
const DECIDED_AMOUNT: u16 = 0x0003;
/// The one refusal that says nothing against the record: the currency may be younger than this reader.
pub(crate) const AMOUNT_CURRENCY_UNKNOWN: &str = "amount_currency_unknown";

/// The decimals of each currency (ISO 4217 list one, published 2026-09-17). The table only grows, and the
/// decimals of a code never change.
const CURRENCIES: [(u8, &str); 4] = [
    (
        0,
        "BIF CLP DJF GNF ISK JPY KMF KRW PYG RWF UGX UYI VND VUV XAF XOF XPF",
    ),
    (
        2,
        "AED AFN ALL AMD AOA ARS AUD AWG AZN BAM BBD BDT BMD BND BOB BOV BRL BSD BTN BWP BYN BZD  \
         CAD CDF CHE CHF CHW CNY COP COU CRC CUP CVE CZK DKK DOP DZD EGP ERN ETB EUR FJD FKP GBP  \
         GEL GHS GIP GMD GTQ GYD HKD HNL HTG HUF IDR ILS INR IRR JMD KES KGS KHR KPW KYD KZT LAK  \
         LBP LKR LRD LSL MAD MDL MGA MKD MMK MNT MOP MRU MUR MVR MWK MXN MXV MYR MZN NAD NGN NIO  \
         NOK NPR NZD PAB PEN PGK PHP PKR PLN QAR RON RSD RUB SAR SBD SCR SDG SEK SGD SHP SLE SOS  \
         SRD SSP STN SVC SYP SZL THB TJS TMT TOP TRY TTD TWD TZS UAH USD USN UYU UZS VED VES WST  \
         XAD XCD XCG YER ZAR ZMW ZWG",
    ),
    (3, "BHD IQD JOD KWD LYD OMR TND"),
    (4, "CLF UYW"),
];

/// The decimals of a currency, `None` for a code that is not in this reader's table.
pub fn currency_decimals(code: &str) -> Option<u8> {
    CURRENCIES
        .iter()
        .find(|(_, codes)| codes.split(' ').any(|c| c == code))
        .map(|(decimals, _)| *decimals)
}

/// What the caller stated the amount to be. The action here says what the amount is of; it is not compared
/// with the action of the record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecidedAmount {
    pub action: String,
    /// `None` is "no amount", which is not 0.
    pub amount: Option<Amount>,
}

/// `number / 10^decimals` of `unit`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Amount {
    /// At most 2^63 - 1. Never negative: a direction is part of the action.
    pub number: u64,
    pub decimals: u8,
    /// Three capitals are a currency; every other unit is small letters, digits and `_`.
    pub unit: String,
}

impl Amount {
    /// Whether the unit is a currency.
    pub fn money(&self) -> bool {
        self.unit.len() == 3 && self.unit.bytes().all(|b| b.is_ascii_uppercase())
    }

    /// The one form of each value. A currency that is not in the table passes here and is refused by
    /// [`Items::parse`], after every other fault of the body.
    fn well_formed(&self) -> bool {
        if self.number > i64::MAX as u64 || self.decimals > 18 {
            return false;
        }
        if self.money() {
            return currency_decimals(&self.unit).is_none_or(|d| d == self.decimals);
        }
        (1..=32).contains(&self.unit.len())
            && self.unit.as_bytes()[0].is_ascii_lowercase()
            && self
                .unit
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_'))
            && (self.decimals == 0 || self.number % 10 != 0)
    }
}

impl std::fmt::Display for Amount {
    /// The value with all its decimals, then the unit: `1250.00 EUR`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (n, d) = (self.number, usize::from(self.decimals));
        if d == 0 {
            return write!(f, "{n} {}", self.unit);
        }
        let digits = format!("{n:0>width$}", width = d + 1);
        let (whole, rest) = digits.split_at(digits.len() - d);
        write!(f, "{whole}.{rest} {}", self.unit)
    }
}

// ----- items ----------------------------------------------------------------------------------------

/// What an item says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ItemValue {
    /// `0x0001`: a thing in another system.
    Reference {
        system: String,
        id: String,
        hash: Option<[u8; 32]>,
    },
    /// `0x0002`: another decision.
    Decision {
        relation: u8,
        id: String,
        hash: Option<[u8; 32]>,
    },
    /// `0x0003`: the action that was decided and its amount.
    DecidedAmount(DecidedAmount),
    /// `0x4000`-`0x4fff`: the customer's own bytes.
    CustomerBox(Vec<u8>),
    /// `0x8001`: a part held in the content store.
    Held(HeldItem),
    /// Another type below `0x8000`: shown as unknown, and no reason to refuse.
    Unknown(Vec<u8>),
    /// Another type from `0x8000` up: the record is refused.
    MustRefuse(Vec<u8>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    item_type: u16,
    value: ItemValue,
}

impl Item {
    pub fn item_type(&self) -> u16 {
        self.item_type
    }

    pub fn value(&self) -> &ItemValue {
        &self.value
    }

    fn parse(item_type: u16, v: &[u8]) -> Option<Self> {
        let mut c = Cursor(v);
        let value = match item_type {
            0x0001 => ItemValue::Reference {
                system: c.text()?,
                id: c.text()?,
                hash: c.last_hash()?,
            },
            0x0002 => ItemValue::Decision {
                relation: c.byte().filter(|r| *r != 0)?,
                id: c.text()?,
                hash: c.last_hash()?,
            },
            DECIDED_AMOUNT => ItemValue::DecidedAmount(DecidedAmount {
                action: c.text()?,
                amount: c.last_amount()?,
            }),
            HELD_PART => ItemValue::Held(HeldItem::parse(v).ok()?),
            0x4000..=0x4fff => ItemValue::CustomerBox(v.to_vec()),
            t if t & CRITICAL != 0 => ItemValue::MustRefuse(v.to_vec()),
            _ => ItemValue::Unknown(v.to_vec()),
        };
        Some(Self { item_type, value })
    }
}

/// A decoded items body (`0x08`), with the exact bytes its digest covers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Items {
    list: Vec<Item>,
    body: Vec<u8>,
}

impl Items {
    /// Strict: `0x01 ‖ salt(32) ‖ count(1..=16) ‖ (be16 type ‖ be16 len ‖ value)*`, strictly rising by
    /// type and value.
    pub fn parse(body: &[u8]) -> Result<Self, CommitmentRefusal> {
        if body.len() > ITEMS_BODY_MAX {
            return refuse("items_too_long", "the items body is over 4096 bytes");
        }
        let cut = || CommitmentRefusal::new("items_truncated", "the items body is cut short");
        let mut c = Cursor(body);
        if c.byte().ok_or_else(cut)? != BODY_VERSION {
            return refuse("items_version", "the items body is not version 1");
        }
        c.array::<32>().ok_or_else(cut)?;
        let count = usize::from(c.byte().ok_or_else(cut)?);
        if !(1..=ITEMS_MAX).contains(&count) {
            return refuse("items_count", "an items body holds 1 to 16 items");
        }
        let mut list = Vec::with_capacity(count);
        let mut last: Option<(u16, &[u8])> = None;
        for _ in 0..count {
            let item_type = u16::from_be_bytes(c.array().ok_or_else(cut)?);
            let len = u16::from_be_bytes(c.array().ok_or_else(cut)?);
            let value = c.bytes(len.into()).ok_or_else(cut)?;
            let Some(item) = Item::parse(item_type, value) else {
                return refuse(
                    "item_value",
                    format!("the value of an item of type {item_type:#06x} is not its form"),
                );
            };
            if last.is_some_and(|l| l >= (item_type, value)) {
                return refuse("items_order", "the items are not strictly rising");
            }
            last = Some((item_type, value));
            list.push(item);
        }
        if !c.0.is_empty() {
            return refuse("items_trailing", "bytes after the last item");
        }
        if list
            .iter()
            .filter(|i| i.item_type == DECIDED_AMOUNT)
            .count()
            > 1
        {
            return refuse("amount_twice", "a record states at most one amount");
        }
        let items = Self {
            list,
            body: body.to_vec(),
        };
        // Last, so that it is only said of a body without any other fault.
        match items.decided_amount().and_then(|d| d.amount.as_ref()) {
            Some(a) if a.money() && currency_decimals(&a.unit).is_none() => refuse(
                AMOUNT_CURRENCY_UNKNOWN,
                format!("this reader's table has no currency {}", a.unit),
            ),
            _ => Ok(items),
        }
    }

    /// The decided amount, when the record states one.
    pub fn decided_amount(&self) -> Option<&DecidedAmount> {
        self.list.iter().find_map(|i| match &i.value {
            ItemValue::DecidedAmount(d) => Some(d),
            _ => None,
        })
    }

    pub fn list(&self) -> &[Item] {
        &self.list
    }

    pub fn hash(&self) -> [u8; 32] {
        items_hash(&self.body)
    }

    /// The types from `0x8000` up, each once, rising.
    pub fn critical_types(&self) -> Vec<u32> {
        let mut out: Vec<u32> = self
            .list
            .iter()
            .filter(|i| i.item_type & CRITICAL != 0)
            .map(|i| i.item_type.into())
            .collect();
        out.dedup();
        out
    }

    /// There is a critical item this version does not know.
    pub fn unknown_item(&self) -> bool {
        has_unknown_type(&self.critical_types())
    }

    /// The held parts, each with its place in the list.
    pub fn held(&self) -> impl Iterator<Item = (u8, &HeldItem)> {
        (0u8..)
            .zip(&self.list)
            .filter_map(|(at, i)| match &i.value {
                ItemValue::Held(h) => Some((at, h)),
                _ => None,
            })
    }
}

fn has_unknown_type(critical_types: &[u32]) -> bool {
    critical_types.iter().any(|t| *t != u32::from(HELD_PART))
}

// ----- secrets --------------------------------------------------------------------------------------

/// The key and salt of one held part. Its `Debug` shows neither.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret {
    /// The place of the held item in the items list, from 0.
    pub position: u8,
    pub key: [u8; 32],
    pub salt: [u8; 32],
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Secret")
            .field("position", &self.position)
            .finish_non_exhaustive()
    }
}

/// A secrets body (`0x09`): `0x01 ‖ count(1..=16) ‖ (position ‖ key(32) ‖ salt(32))*`. Whether the
/// positions are the held items' is [`check_secret_positions`].
pub fn parse_secrets(body: &[u8]) -> Result<Vec<Secret>, CommitmentRefusal> {
    let cut = || CommitmentRefusal::new("secrets_truncated", "the secrets body is cut short");
    let mut c = Cursor(body);
    if c.byte().ok_or_else(cut)? != BODY_VERSION {
        return refuse("secrets_version", "the secrets body is not version 1");
    }
    let count = usize::from(c.byte().ok_or_else(cut)?);
    if !(1..=ITEMS_MAX).contains(&count) {
        return refuse("secrets_count", "a secrets body holds 1 to 16 secrets");
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(Secret {
            position: c.byte().ok_or_else(cut)?,
            key: c.array().ok_or_else(cut)?,
            salt: c.array().ok_or_else(cut)?,
        });
    }
    if !c.0.is_empty() {
        return refuse("secrets_trailing", "bytes after the last secret");
    }
    Ok(out)
}

/// The secrets are exactly one for each held item, in the same order.
pub fn check_secret_positions(
    secrets: &[Secret],
    items: Option<&Items>,
) -> Result<(), CommitmentRefusal> {
    let held = items.into_iter().flat_map(|i| i.held().map(|(at, _)| at));
    if !secrets.iter().map(|s| s.position).eq(held) {
        return refuse(
            "secrets_positions",
            "the secrets are not one for each held item, in order",
        );
    }
    Ok(())
}

// ----- the requester --------------------------------------------------------------------------------

/// A decoded requester body (`0x0A`): `0x01 ‖ salt(32) ‖ kind ‖ id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Requester {
    pub kind: u8,
    pub id: String,
    body: Vec<u8>,
}

impl Requester {
    pub fn parse(body: &[u8]) -> Result<Self, CommitmentRefusal> {
        let bad = || {
            CommitmentRefusal::new(
                "requester_value",
                "the requester is not a salt, a kind and an id",
            )
        };
        let mut c = Cursor(body);
        if c.byte().ok_or_else(bad)? != BODY_VERSION {
            return refuse("requester_version", "the requester body is not version 1");
        }
        c.array::<32>().ok_or_else(bad)?;
        let kind = c.byte().filter(|k| *k != 0).ok_or_else(bad)?;
        let id = std::str::from_utf8(c.0).map_err(|_| bad())?;
        if id.is_empty() {
            return Err(bad());
        }
        Ok(Self {
            kind,
            id: id.to_owned(),
            body: body.to_vec(),
        })
    }

    pub fn hash(&self) -> [u8; 32] {
        requester_hash(&self.body)
    }
}

// ----- the digest -----------------------------------------------------------------------------------

/// The items as digest v8 binds them: their digest, and the critical types in clear, so a reader who is
/// not shown the items still knows it must refuse.
#[derive(Debug, Clone, Copy)]
pub struct SealedDigest<'a> {
    pub hash: &'a [u8],
    pub critical_types: &'a [u32],
}

/// The inputs of `seam-commitment-digest:v8`. The selection digest and the governing document are the
/// commitment's own fields.
#[derive(Debug, Clone, Copy)]
pub struct DigestV8<'a> {
    pub commitment: &'a Commitment,
    pub explanation_digest: &'a [u8],
    pub gate_body: Option<&'a [u8]>,
    pub env: Option<&'a str>,
    pub items: SealedDigest<'a>,
    pub requester_hash: &'a [u8],
}

/// A v8 digest and the 16 framed slots it hashes, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DigestV8Out {
    pub slots: Vec<Vec<u8>>,
    pub digest: [u8; 32],
}

fn present_digest(
    name: &str,
    missing: &'static str,
    d: &[u8],
) -> Result<[u8; 32], CommitmentRefusal> {
    if d.is_empty() {
        return refuse(missing, format!("digest v8 always binds the {name}"));
    }
    d.try_into().map_err(|_| {
        CommitmentRefusal::new(
            "digest_length",
            format!("the {name} is {} bytes, not 32", d.len()),
        )
    })
}

fn items_digest(d: &[u8]) -> Result<[u8; 32], CommitmentRefusal> {
    present_digest("items digest", "items_hash_missing", d)
}

fn requester_digest(d: &[u8]) -> Result<[u8; 32], CommitmentRefusal> {
    present_digest("requester digest", "requester_hash_missing", d)
}

/// The critical types as digest v8 frames them: each `0x8000..=0xffff`, strictly rising.
fn critical_types_body(types: &[u32]) -> Result<Vec<u8>, CommitmentRefusal> {
    let rising = types.windows(2).all(|w| w[0] < w[1]);
    let mut out = Vec::with_capacity(2 * types.len());
    for t in types {
        match u16::try_from(*t) {
            Ok(t) if rising && t & CRITICAL != 0 => out.extend_from_slice(&t.to_be_bytes()),
            _ => {
                return refuse(
                    "critical_types_form",
                    "the critical types are not strictly rising from 0x8000 to 0xffff",
                )
            }
        }
    }
    Ok(out)
}

/// `seam-commitment-digest:v8`: the thirteen slots of v7 under its own domain (a Gate body is optional),
/// then `F(items digest) ‖ F(critical types) ‖ F(requester digest)`.
pub fn commitment_digest_v8(d: &DigestV8) -> Result<DigestV8Out, CommitmentRefusal> {
    let bindable = |body: &[u8]| match body.first() {
        Some(2 | 3) => true,
        // An older body with the new number in front is no body v4.
        Some(4) => crate::gate_v4::decode_gate_body_v4(body).is_ok(),
        _ => false,
    };
    if !d.gate_body.is_none_or(bindable) {
        return refuse(
            "gate_body_version",
            "digest v8 binds a Gate body v2, v3 or v4 only",
        );
    }
    let gate = d.gate_body.map(crate::gate::gate_digest_v2);
    let mut slots = digest_slots(
        COMMITMENT_DIGEST_DOMAIN_V8,
        d.commitment,
        d.explanation_digest,
        d.commitment.selection_digest.as_deref(),
        gate.as_ref().map(<[u8; 32]>::as_slice),
        d.env,
    )?;
    for x in [
        &items_digest(d.items.hash)?[..],
        &critical_types_body(d.items.critical_types)?,
        &requester_digest(d.requester_hash)?,
    ] {
        let mut slot = Vec::new();
        be64_frame(&mut slot, x);
        slots.push(slot);
    }
    let digest = Sha256::digest(slots.concat()).into();
    Ok(DigestV8Out { slots, digest })
}

// ----- the two objects of a public form ---------------------------------------------------------------

/// How a public form writes bytes in JSON.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonBytes {
    /// The REST proof: a list of the numbers 0 to 255.
    Rest,
    /// An evidence bundle: lowercase hex.
    Bundle,
}

/// The items of a public form as written: nothing is checked yet but the JSON types.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShownItems {
    pub digest: Vec<u8>,
    pub critical_types: Vec<u32>,
    /// `None` when the items are not shown.
    pub raw: Option<Vec<u8>>,
}

/// The requester of a public form as written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShownRequester {
    pub digest: Vec<u8>,
    /// `None` when the requester is not shown.
    pub raw: Option<Vec<u8>>,
}

fn json_bytes(v: &Value, form: JsonBytes) -> Option<Vec<u8>> {
    match form {
        JsonBytes::Rest => v
            .as_array()?
            .iter()
            .map(|b| u8::try_from(b.as_u64()?).ok())
            .collect(),
        JsonBytes::Bundle => crate::proof::hex_decode(v.as_str()?),
    }
}

/// Reads the members `items` and `requester` of a public form. Absent means there is none; `null`
/// anywhere is refused, a member this reader does not know is ignored.
pub fn json_items_and_requester(
    c: &Value,
    form: JsonBytes,
) -> Result<(Option<ShownItems>, Option<ShownRequester>), CommitmentRefusal> {
    let bad = |what: &str| {
        CommitmentRefusal::new("json_field", format!("`{what}` is not what its form says"))
    };
    let digest = |o: &Value, what: &str| {
        o.get("digest")
            .and_then(|d| json_bytes(d, form))
            .ok_or_else(|| bad(what))
    };
    let raw = |o: &Value, what: &str| match o.get("raw") {
        None => Ok(None),
        Some(r) => json_bytes(r, form).map(Some).ok_or_else(|| bad(what)),
    };
    let object = |key: &str| match c.get(key) {
        None => Ok(None),
        Some(o) if o.is_object() => Ok(Some(o)),
        Some(_) => Err(bad(key)),
    };
    let items = match object("items")? {
        None => None,
        Some(o) => Some(ShownItems {
            digest: digest(o, "items.digest")?,
            critical_types: o
                .get("critical_types")
                .and_then(Value::as_array)
                .and_then(|a| {
                    a.iter()
                        .map(|t| u32::try_from(t.as_u64()?).ok())
                        .collect::<Option<_>>()
                })
                .ok_or_else(|| bad("items.critical_types"))?,
            raw: raw(o, "items.raw")?,
        }),
    };
    let requester = match object("requester")? {
        None => None,
        Some(o) => Some(ShownRequester {
            digest: digest(o, "requester.digest")?,
            raw: raw(o, "requester.raw")?,
        }),
    };
    Ok((items, requester))
}

/// What digest v8 binds beside the v7 fields, and as much of it as the reader was shown.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Bound {
    pub items_hash: [u8; 32],
    pub critical_types: Vec<u32>,
    pub requester_hash: [u8; 32],
}

impl Bound {
    /// Of a sealed record, which always holds the bodies themselves.
    pub fn of_record(items: Option<&Items>, requester: Option<&Requester>) -> Self {
        Self {
            items_hash: items.map_or_else(|| items_hash(&[]), Items::hash),
            critical_types: items.map(Items::critical_types).unwrap_or_default(),
            requester_hash: requester.map_or_else(|| requester_hash(&[]), Requester::hash),
        }
    }

    pub fn unknown_item(&self) -> bool {
        has_unknown_type(&self.critical_types)
    }
}

/// The two objects of a public form once checked: what they bind, and what they show.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Shown {
    pub bound: Bound,
    pub items: Option<Items>,
    pub requester: Option<Requester>,
}

impl Shown {
    /// A form with neither object.
    pub fn none() -> Self {
        Self {
            bound: Bound::of_record(None, None),
            items: None,
            requester: None,
        }
    }

    /// An object is there only when there is something to bind, and what it shows is what it binds.
    pub fn check(
        shown_items: Option<&ShownItems>,
        shown_requester: Option<&ShownRequester>,
    ) -> Result<Self, CommitmentRefusal> {
        let empty = |what: &str| {
            refuse(
                "public_empty_field",
                format!("there is no {what}, so the field must not be there"),
            )
        };
        let mut out = Self::none();
        if let Some(i) = shown_items {
            let digest = items_digest(&i.digest)?;
            if digest == out.bound.items_hash {
                return empty("item");
            }
            critical_types_body(&i.critical_types)?;
            if let Some(raw) = &i.raw {
                let items = Items::parse(raw)?;
                if items.hash() != digest {
                    return refuse("items_hash_mismatch", "the items are not the bound ones");
                }
                if items.critical_types() != i.critical_types {
                    return refuse(
                        "critical_types_mismatch",
                        "the critical types are not those of the items",
                    );
                }
                out.items = Some(items);
            }
            out.bound.items_hash = digest;
            out.bound.critical_types.clone_from(&i.critical_types);
        }
        if let Some(r) = shown_requester {
            let digest = requester_digest(&r.digest)?;
            if digest == out.bound.requester_hash {
                return empty("requester");
            }
            if let Some(raw) = &r.raw {
                let requester = Requester::parse(raw)?;
                if requester.hash() != digest {
                    return refuse(
                        "requester_hash_mismatch",
                        "the requester is not the bound one",
                    );
                }
                out.requester = Some(requester);
            }
            out.bound.requester_hash = digest;
        }
        Ok(out)
    }
}

/// `items` / `requester` beside a statement older than v8, whose digest does not cover them.
pub(crate) fn public_field_needs_v8(
    items: Option<&ShownItems>,
    requester: Option<&ShownRequester>,
) -> Result<(), CommitmentRefusal> {
    if items.is_some() || requester.is_some() {
        return refuse(
            "public_field_needs_v8",
            "`items` and `requester` are bound by a v8 statement only",
        );
    }
    Ok(())
}

// ----- the state of the content ---------------------------------------------------------------------

/// What a reader has of the content behind a record. Only [`ContentState::Complete`] lets a verified
/// record answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentState {
    /// The record itself is gone.
    Erased,
    /// A critical item this version does not know.
    UnknownItem,
    /// This form of the record does not show the content.
    NotShown,
    /// A part, or the secrets to read it, is lost or damaged.
    Missing,
    /// A part could not be fetched now; ask again later.
    NotAvailableNow,
    Complete,
}

impl ContentState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Erased => "erased",
            Self::UnknownItem => "unknown_item",
            Self::NotShown => "not_shown",
            Self::Missing => "missing",
            Self::NotAvailableNow => "not_available_now",
            Self::Complete => "complete",
        }
    }

    /// The words a reader shows for this state (v8 SPEC §10).
    pub fn text(self) -> &'static str {
        match self {
            Self::Erased => "erased",
            Self::UnknownItem => "not verified: unknown item",
            Self::NotShown => "items present, not shown",
            Self::Missing => "content missing",
            Self::NotAvailableNow => "content not available now",
            Self::Complete => "complete",
        }
    }

    /// The state another reader reported. `None` for a word from a later version, which is never
    /// complete.
    pub fn from_word(word: &str) -> Option<Self> {
        [
            Self::Erased,
            Self::UnknownItem,
            Self::NotShown,
            Self::Missing,
            Self::NotAvailableNow,
            Self::Complete,
        ]
        .into_iter()
        .find(|s| s.as_str() == word)
    }

    /// Whether the record is an answer: it verified, and nothing of it is hidden or lost.
    pub fn answer(self, verified: bool) -> bool {
        verified && self == Self::Complete
    }
}

/// Which form of the sealed record is read. Only the caller knows it: the same bytes without secrets are
/// a normal exported record, or a chain entry that lost them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadAs {
    Entry,
    Exported,
}

/// What came of fetching and opening one held part ([`crate::parts::open_part`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PartOutcome {
    Opened,
    /// The store does not have it, or its bytes failed a check.
    Missing,
    Unreachable,
    NotTried,
}

/// The state of the content of a decoded record (`None`: it is erased). `outcome` is asked once for each
/// held part, except for one over the size limits: that one is missing without a fetch.
pub fn content_state(
    rec: Option<&RecordV7>,
    read_as: ReadAs,
    mut outcome: impl FnMut(&HeldItem, &Secret) -> PartOutcome,
) -> ContentState {
    let Some(rec) = rec else {
        return ContentState::Erased;
    };
    let Some(items) = &rec.items else {
        return ContentState::Complete;
    };
    if items.unknown_item() {
        return ContentState::UnknownItem;
    }
    if items.held().next().is_none() {
        return ContentState::Complete;
    }
    let Some(secrets) = &rec.secrets else {
        return match read_as {
            ReadAs::Entry => ContentState::Missing,
            ReadAs::Exported => ContentState::NotShown,
        };
    };
    if check_secret_positions(secrets, Some(items)).is_err() {
        return ContentState::Missing;
    }
    let mut state = ContentState::Complete;
    for ((_, item), secret) in items.held().zip(secrets) {
        let part = if item.check_sizes().is_err() {
            PartOutcome::Missing
        } else {
            outcome(item, secret)
        };
        match part {
            PartOutcome::Opened => {}
            PartOutcome::Missing => state = ContentState::Missing,
            PartOutcome::Unreachable | PartOutcome::NotTried => {
                if state == ContentState::Complete {
                    state = ContentState::NotAvailableNow;
                }
            }
        }
    }
    state
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_does_not_show_itself() {
        let s = Secret {
            position: 3,
            key: [0xaa; 32],
            salt: [0xbb; 32],
        };
        assert_eq!(format!("{s:?}"), "Secret { position: 3, .. }");
    }

    #[test]
    fn only_a_complete_and_verified_record_answers() {
        for s in [
            "erased",
            "unknown_item",
            "not_shown",
            "missing",
            "not_available_now",
        ] {
            assert!(!ContentState::from_word(s).unwrap().answer(true), "{s}");
        }
        assert!(ContentState::Complete.answer(true));
        assert!(!ContentState::Complete.answer(false));
        assert_eq!(ContentState::from_word("later"), None);
    }

    #[test]
    fn a_record_that_is_gone_is_erased() {
        let s = content_state(None, ReadAs::Entry, |_, _| PartOutcome::Opened);
        assert_eq!(s, ContentState::Erased);
    }
}
