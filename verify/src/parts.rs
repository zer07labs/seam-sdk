//! Read format v8, the parts of a record: the item that holds a part ([`HeldItem`]), the proof of a part
//! ([`part_proof`]) and the stored part ([`open_part`]). Written from the format's page and checked against
//! `conformance/v8/`.
//!
//! A part whose stored bytes fail any check is **missing**: none of its bytes are shown. [`PartError`] says
//! which check it was, for a log or a test, never for a different answer.

use std::fmt;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use zstd::stream::raw::{Decoder, InBuffer, Operation, OutBuffer};
use zstd::zstd_safe::DParameter;

/// The most plain bytes one part holds: 16 MiB.
pub const PART_PLAIN_MAX: u32 = 16_777_216;
/// The most stored bytes one part has: 17 MiB, room for a frame that does not get smaller.
pub const PART_STORED_MAX: u32 = 17_825_792;

const ITEM_VALUE_LEN: usize = 79;
/// The version byte, the nonce, the tag, and one byte of ciphertext.
const STORED_MIN: u32 = 42;
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];
const WINDOW_LOG_MAX: u32 = 24;
const BLOCK_MAX: u64 = 1 << 17;

/// Why a part is missing; [`PartError::code`] is the vectors' word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PartError {
    /// The value of the item is not the 79 bytes of a held part.
    ItemValue,
    /// The plain length is not 1..=[`PART_PLAIN_MAX`]: an empty part, or one larger than the limit.
    PlainLimit,
    /// The part says it is stored in more than [`PART_STORED_MAX`] bytes.
    StoredLimit,
    /// The number of stored bytes is not the item's.
    StoredLength,
    /// The SHA-256 of the stored bytes is not the item's.
    StoredHash,
    /// The first stored byte is not 1.
    Version,
    /// The decryption fails: another key, customer, decision or part, or changed bytes.
    Decrypt,
    /// Not exactly one well-formed zstd frame, or a block over its limit.
    Frame,
    /// The frame has a checksum.
    FrameChecksum,
    /// The frame names a dictionary.
    FrameDictionary,
    /// The frame does not declare the item's plain length, or decodes to another one.
    FrameSize,
    /// The frame's window is over 16 MiB.
    FrameWindow,
    /// The proof is not the item's: another salt or other content.
    Proof,
}

impl PartError {
    /// The stable snake-case code the vectors name.
    pub fn code(self) -> &'static str {
        match self {
            Self::ItemValue => "item_value",
            Self::PlainLimit => "part_plain_limit",
            Self::StoredLimit => "part_stored_limit",
            Self::StoredLength => "part_stored_length",
            Self::StoredHash => "part_stored_hash",
            Self::Version => "part_version",
            Self::Decrypt => "part_decrypt",
            Self::Frame => "part_frame",
            Self::FrameChecksum => "part_frame_checksum",
            Self::FrameDictionary => "part_frame_dictionary",
            Self::FrameSize => "part_frame_size",
            Self::FrameWindow => "part_frame_window",
            Self::Proof => "part_proof",
        }
    }
}

impl fmt::Display for PartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "part refused: {}", self.code())
    }
}
impl std::error::Error for PartError {}

/// The value of a held item: what the record says of one stored part.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeldItem {
    /// What the part is in the decision; any number but 0.
    pub role: u8,
    /// The kind of content; any number but 0.
    pub media: u16,
    /// The message the part belongs to.
    pub message_number: u32,
    /// The length of the plain bytes, at least 1.
    pub plain_length: u32,
    /// The length of the stored bytes.
    pub stored_length: u32,
    /// The proof ([`part_proof`]).
    pub proof: [u8; 32],
    /// The SHA-256 of the stored bytes.
    pub stored_hash: [u8; 32],
}

impl HeldItem {
    /// Reads the 79 bytes. It does not check the size limits: a part over them is missing, but its record is
    /// still good ([`HeldItem::check_sizes`]).
    pub fn parse(value: &[u8]) -> Result<Self, PartError> {
        let v: &[u8; ITEM_VALUE_LEN] = value.try_into().map_err(|_| PartError::ItemValue)?;
        let be32 = |i: usize| u32::from_be_bytes([v[i], v[i + 1], v[i + 2], v[i + 3]]);
        let hash = |i: usize| -> [u8; 32] { std::array::from_fn(|k| v[i + k]) };
        let item = Self {
            role: v[0],
            media: u16::from_be_bytes([v[1], v[2]]),
            message_number: be32(3),
            plain_length: be32(7),
            stored_length: be32(11),
            proof: hash(15),
            stored_hash: hash(47),
        };
        if item.role == 0
            || item.media == 0
            || item.plain_length == 0
            || item.stored_length < STORED_MIN
        {
            return Err(PartError::ItemValue);
        }
        Ok(item)
    }

    /// The two size limits. Call this **before** any fetch, and never read more than `stored_length` + 1
    /// bytes. [`open_part`] checks them again.
    pub fn check_sizes(&self) -> Result<(), PartError> {
        if !(1..=PART_PLAIN_MAX).contains(&self.plain_length) {
            return Err(PartError::PlainLimit);
        }
        if self.stored_length > PART_STORED_MAX {
            return Err(PartError::StoredLimit);
        }
        Ok(())
    }
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> Hmac<Sha256> {
    let mut mac =
        <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC takes a key of any length");
    for p in parts {
        mac.update(p);
    }
    mac
}

pub(crate) fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    hmac(key, parts).finalize().into_bytes().into()
}

fn proof_mac(
    salt: &[u8; 32],
    role: u8,
    media: u16,
    plain: &[u8],
) -> Result<Hmac<Sha256>, PartError> {
    let len = u32::try_from(plain.len())
        .ok()
        .filter(|n| (1..=PART_PLAIN_MAX).contains(n))
        .ok_or(PartError::PlainLimit)?;
    Ok(hmac(
        salt,
        &[
            b"seam.part.v1",
            &[role],
            &media.to_be_bytes(),
            &len.to_be_bytes(),
            plain,
        ],
    ))
}

/// The proof of a part. With the plain bytes and the salt anyone can compute it and compare it with
/// [`HeldItem::proof`]; neither the part's key nor its store is needed.
pub fn part_proof(
    salt: &[u8; 32],
    role: u8,
    media: u16,
    plain: &[u8],
) -> Result<[u8; 32], PartError> {
    Ok(proof_mac(salt, role, media, plain)?
        .finalize()
        .into_bytes()
        .into())
}

/// Opens the stored bytes of a part and gives its plain bytes, or the first check that fails. `key` and
/// `salt` are the part's secrets; `decision_id` is the id in the clear header (`dec:…`), not the `cmt:…` id
/// inside the record.
pub fn open_part(
    item: &HeldItem,
    key: &[u8],
    salt: &[u8],
    tenant: &str,
    decision_id: &str,
    stored: &[u8],
) -> Result<Vec<u8>, PartError> {
    item.check_sizes()?;
    if stored.len() as u64 != u64::from(item.stored_length) {
        return Err(PartError::StoredLength);
    }
    if Sha256::digest(stored)[..] != item.stored_hash {
        return Err(PartError::StoredHash);
    }
    if stored.first() != Some(&1) {
        return Err(PartError::Version);
    }
    let frame = decrypt(item, key, tenant, decision_id, &stored[1..])?;
    let plain = decompress(&frame, item.plain_length)?;
    let salt: &[u8; 32] = salt.try_into().map_err(|_| PartError::Proof)?;
    proof_mac(salt, item.role, item.media, &plain)?
        .verify_slice(&item.proof)
        .map_err(|_| PartError::Proof)?;
    Ok(plain)
}

/// `sealed` is `nonce[24] ‖ ciphertext ‖ tag[16]`.
fn decrypt(
    item: &HeldItem,
    key: &[u8],
    tenant: &str,
    decision_id: &str,
    sealed: &[u8],
) -> Result<Vec<u8>, PartError> {
    let (nonce, msg) = sealed.split_at_checked(24).ok_or(PartError::Decrypt)?;
    let mut aad = b"seam.part-body.v1\x01".to_vec();
    for x in [tenant, decision_id] {
        aad.extend_from_slice(&(x.len() as u64).to_be_bytes());
        aad.extend_from_slice(x.as_bytes());
    }
    aad.extend_from_slice(&item.proof);
    XChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| PartError::Decrypt)?
        .decrypt(XNonce::from_slice(nonce), Payload { msg, aad: &aad })
        .map_err(|_| PartError::Decrypt)
}

/// Where the blocks of a frame start, and the most bytes one of them may have, stored and decoded.
struct FrameHeader {
    blocks: usize,
    block_max: u64,
}

fn take<'a>(b: &'a [u8], at: &mut usize, n: usize) -> Result<&'a [u8], PartError> {
    let end = at.checked_add(n).ok_or(PartError::Frame)?;
    let out = b.get(*at..end).ok_or(PartError::Frame)?;
    *at = end;
    Ok(out)
}

fn le(b: &[u8]) -> u64 {
    b.iter().rev().fold(0, |n, x| n << 8 | u64::from(*x))
}

/// RFC 8878, section 3.1.1.1.
fn frame_header(b: &[u8], plain_length: u32) -> Result<FrameHeader, PartError> {
    let mut at = 0;
    if take(b, &mut at, 4)? != ZSTD_MAGIC {
        return Err(PartError::Frame);
    }
    let descriptor = take(b, &mut at, 1)?[0];
    if descriptor & 0x08 != 0 {
        return Err(PartError::Frame); // the reserved bit
    }
    if descriptor & 0x04 != 0 {
        return Err(PartError::FrameChecksum);
    }
    if descriptor & 0x03 != 0 {
        return Err(PartError::FrameDictionary);
    }
    let single_segment = descriptor & 0x20 != 0;
    let window = if single_segment {
        None
    } else {
        let w = u64::from(take(b, &mut at, 1)?[0]);
        let base = 1u64 << (10 + (w >> 3));
        Some(base + base / 8 * (w & 7))
    };
    let size = match (descriptor >> 6, single_segment) {
        (0, false) => return Err(PartError::FrameSize), // no declared size
        (0, true) => le(take(b, &mut at, 1)?),
        (1, _) => le(take(b, &mut at, 2)?) + 256,
        (2, _) => le(take(b, &mut at, 4)?),
        _ => le(take(b, &mut at, 8)?),
    };
    if size != u64::from(plain_length) {
        return Err(PartError::FrameSize);
    }
    let window = window.unwrap_or(size);
    if window > 1 << WINDOW_LOG_MAX {
        return Err(PartError::FrameWindow);
    }
    Ok(FrameHeader {
        blocks: at,
        block_max: window.min(BLOCK_MAX),
    })
}

/// Moves `at` over one block; true when it is the last one.
fn skip_block(b: &[u8], at: &mut usize, block_max: u64) -> Result<bool, PartError> {
    let header = le(take(b, at, 3)?);
    let (kind, size) = (header >> 1 & 3, header >> 3);
    // The size of a raw or run-length block is its decoded size, that of a compressed one its stored size.
    if kind == 3 || size > block_max {
        return Err(PartError::Frame);
    }
    take(b, at, if kind == 1 { 1 } else { size as usize })?;
    Ok(header & 1 == 1)
}

/// Decompresses exactly one frame. Every rule that the frame's own bytes show is checked before any memory for
/// the content is taken.
fn decompress(frame: &[u8], plain_length: u32) -> Result<Vec<u8>, PartError> {
    let header = frame_header(frame, plain_length)?;
    let mut at = header.blocks;
    while !skip_block(frame, &mut at, header.block_max)? {}
    if at != frame.len() {
        return Err(PartError::Frame);
    }

    let mut decoder = Decoder::new().map_err(|_| PartError::Frame)?;
    decoder
        .set_parameter(DParameter::WindowLogMax(WINDOW_LOG_MAX))
        .map_err(|_| PartError::Frame)?;
    let mut plain = vec![0; plain_length as usize];
    let mut out = OutBuffer::around(&mut plain[..]);
    feed(&mut decoder, &frame[..header.blocks], &mut out)?;
    // Block by block: the decoded size of a compressed block is written nowhere, and the library does not
    // promise to hold it to the block limit.
    let mut at = header.blocks;
    loop {
        let (start, before) = (at, out.pos());
        let last = skip_block(frame, &mut at, header.block_max)?;
        let finished = feed(&mut decoder, &frame[start..at], &mut out)?;
        if (out.pos() - before) as u64 > header.block_max || finished != last {
            return Err(PartError::Frame);
        }
        if last {
            break;
        }
    }
    let length = out.pos();
    if length != plain.len() {
        return Err(PartError::FrameSize);
    }
    Ok(plain)
}

/// Gives all of `input` to the decoder; true when the frame is finished and all of it is written to `out`.
fn feed(
    decoder: &mut Decoder<'_>,
    input: &[u8],
    out: &mut OutBuffer<'_, [u8]>,
) -> Result<bool, PartError> {
    let mut input = InBuffer::around(input);
    loop {
        let before = (input.pos(), out.pos());
        let hint = decoder.run(&mut input, out).map_err(|_| PartError::Frame)?;
        if input.pos() == input.src.len() {
            return Ok(hint == 0);
        }
        if (input.pos(), out.pos()) == before {
            return Err(PartError::Frame); // more content than the item says
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A secret drawn for this run (std's per-process random hasher keys), never a value in the source.
    fn secret(label: &str) -> [u8; 32] {
        use std::hash::BuildHasher;
        let seed = std::collections::hash_map::RandomState::new().hash_one(label);
        Sha256::digest([label.as_bytes(), &seed.to_le_bytes()].concat()).into()
    }

    const ID: &str = "dec:acme:flow_1:l:019b0c4e-8f00-7abc-8def-0123456789ab";

    fn block(last: bool, kind: u32, size: usize, body: &[u8]) -> Vec<u8> {
        let h = u32::from(last) | kind << 1 | (size as u32) << 3;
        [&h.to_le_bytes()[..3], body].concat()
    }

    /// A compressed block that is one run of `n` letters `a` and no sequences.
    fn run_block(last: bool, n: u16) -> Vec<u8> {
        let [a, b] = (5 | n << 4).to_le_bytes();
        block(last, 2, 4, &[a, b, b'a', 0])
    }

    /// A frame with a window of 1 KiB and a declared size of 4 bytes.
    fn frame(size: u32, blocks: &[Vec<u8>]) -> Vec<u8> {
        let head = [&ZSTD_MAGIC[..], &[0x80, 0x00], &size.to_le_bytes()].concat();
        [head, blocks.concat()].concat()
    }

    fn seal(frame: &[u8], plain: &[u8], key: &[u8; 32], salt: &[u8; 32]) -> (HeldItem, Vec<u8>) {
        let proof = part_proof(salt, 1, 1, plain).unwrap();
        let mut aad = b"seam.part-body.v1\x01".to_vec();
        for x in ["acme", ID] {
            aad.extend_from_slice(&(x.len() as u64).to_be_bytes());
            aad.extend_from_slice(x.as_bytes());
        }
        aad.extend_from_slice(&proof);
        let nonce: [u8; 24] = secret("nonce")[..24].try_into().unwrap();
        let msg = XChaCha20Poly1305::new(key.into())
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: frame,
                    aad: &aad,
                },
            )
            .unwrap();
        let stored = [&[1][..], &nonce, &msg].concat();
        let item = HeldItem {
            role: 1,
            media: 1,
            message_number: 0,
            plain_length: plain.len() as u32,
            stored_length: stored.len() as u32,
            proof,
            stored_hash: Sha256::digest(&stored).into(),
        };
        (item, stored)
    }

    #[test]
    fn a_sealed_part_opens_and_every_secret_and_name_is_needed() {
        let plain = b"Please approve";
        let (key, salt, other) = (secret("key"), secret("salt"), secret("other"));
        let (item, stored) = seal(&frame(14, &[block(true, 0, 14, plain)]), plain, &key, &salt);
        let open =
            |key: &[u8], salt: &[u8], tenant, id| open_part(&item, key, salt, tenant, id, &stored);
        assert_eq!(open(&key, &salt, "acme", ID).unwrap(), plain);
        assert_eq!(open(&other, &salt, "acme", ID), Err(PartError::Decrypt));
        assert_eq!(open(&key[1..], &salt, "acme", ID), Err(PartError::Decrypt));
        assert_eq!(open(&key, &other, "acme", ID), Err(PartError::Proof));
        assert_eq!(open(&key, &salt[1..], "acme", ID), Err(PartError::Proof));
        assert_eq!(open(&key, &salt, "acmf", ID), Err(PartError::Decrypt));
        assert_eq!(open(&key, &salt, "acme", "dec:x"), Err(PartError::Decrypt));
    }

    #[test]
    fn the_item_value_is_79_bytes_with_no_zero_role_media_or_length() {
        let mut v = [0u8; 79];
        v[0] = 200;
        v[2] = 9;
        v[10] = 1;
        v[14] = 42;
        let item = HeldItem::parse(&v).unwrap();
        assert_eq!(
            (item.role, item.media, item.plain_length, item.stored_length),
            (200, 9, 1, 42)
        );
        for (at, byte) in [(0, 0), (2, 0), (10, 0), (14, 41)] {
            let mut bad = v;
            bad[at] = byte;
            assert_eq!(HeldItem::parse(&bad), Err(PartError::ItemValue), "{at}");
        }
        assert_eq!(HeldItem::parse(&v[..78]), Err(PartError::ItemValue));
        assert_eq!(
            HeldItem::parse(&[&v[..], &[0]].concat()),
            Err(PartError::ItemValue)
        );
    }

    #[test]
    fn the_size_limits_need_only_the_item() {
        let (item, _) = seal(b"-", b"-", &secret("key"), &secret("salt"));
        let sizes = |plain_length, stored_length| {
            HeldItem {
                plain_length,
                stored_length,
                ..item
            }
            .check_sizes()
        };
        assert_eq!(sizes(PART_PLAIN_MAX, PART_STORED_MAX), Ok(()));
        assert_eq!(sizes(PART_PLAIN_MAX + 1, 42), Err(PartError::PlainLimit));
        assert_eq!(sizes(1, PART_STORED_MAX + 1), Err(PartError::StoredLimit));
    }

    /// F8 (audit 188): a plain length is 1..=16,777,216 everywhere a reader meets one, and a salt
    /// of the wrong length is a refusal, never a panic.
    #[test]
    fn a_plain_length_is_one_to_the_limit_and_a_wrong_salt_is_refused() {
        let (key, salt) = (secret("key"), secret("salt"));
        assert_eq!(part_proof(&salt, 1, 1, b""), Err(PartError::PlainLimit));
        assert!(part_proof(&salt, 1, 1, b"-").is_ok());
        let over = vec![0u8; PART_PLAIN_MAX as usize + 1];
        assert_eq!(part_proof(&salt, 1, 1, &over), Err(PartError::PlainLimit));
        let plain = b"a part of seam";
        let frame = frame(14, &[block(true, 0, 14, plain)]);
        let (item, stored) = seal(&frame, plain, &key, &salt);
        assert_eq!(
            open_part(&item, &key, &salt, "acme", ID, &stored).unwrap(),
            plain
        );
        for plain_length in [0, PART_PLAIN_MAX + 1] {
            let bad = HeldItem {
                plain_length,
                ..item
            };
            assert_eq!(bad.check_sizes(), Err(PartError::PlainLimit));
            let got = open_part(&bad, &key, &salt, "acme", ID, &stored);
            assert_eq!(got, Err(PartError::PlainLimit), "{plain_length}");
        }
        for n in [0, 31, 33, 64] {
            // The test's own salt, cut or repeated to n bytes: no hard-coded value (CodeQL).
            let s: Vec<u8> = salt.iter().copied().cycle().take(n).collect();
            let got = open_part(&item, &key, &s, "acme", ID, &stored);
            assert_eq!(got, Err(PartError::Proof), "salt of {n}");
        }
    }

    #[test]
    fn a_block_may_not_decode_to_more_than_the_window() {
        let ok = frame(2000, &[run_block(false, 1024), run_block(true, 976)]);
        assert_eq!(decompress(&ok, 2000).unwrap(), [b'a'; 2000]);
        for sizes in [[1025, 975], [975, 1025]] {
            let bad = frame(
                2000,
                &[run_block(false, sizes[0]), run_block(true, sizes[1])],
            );
            assert_eq!(decompress(&bad, 2000), Err(PartError::Frame), "{sizes:?}");
        }
    }

    #[test]
    fn a_frame_decodes_to_its_declared_size_only() {
        let more = frame(100, &[run_block(false, 101), run_block(true, 1)]);
        let fewer = frame(100, &[run_block(true, 99)]);
        assert_eq!(decompress(&more, 100), Err(PartError::Frame));
        assert_eq!(decompress(&fewer, 100), Err(PartError::Frame));
        // An empty last block is legal.
        let empty = frame(100, &[run_block(false, 100), block(true, 0, 0, b"")]);
        assert_eq!(decompress(&empty, 100).unwrap(), [b'a'; 100]);
    }

    #[test]
    fn no_cut_or_changed_frame_panics() {
        let whole = frame(2000, &[run_block(false, 1024), run_block(true, 976)]);
        for n in 0..whole.len() {
            assert!(decompress(&whole[..n], 2000).is_err(), "{n}");
        }
        for i in 0..whole.len() {
            for bit in 0..8 {
                let mut changed = whole.clone();
                changed[i] ^= 1 << bit;
                if let Ok(plain) = decompress(&changed, 2000) {
                    assert_eq!(plain.len(), 2000);
                }
            }
        }
    }
}
