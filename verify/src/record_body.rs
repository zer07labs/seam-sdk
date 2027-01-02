//! Opens the sealed body of a record under that record's own key: `0x01 ‖ nonce(24) ‖ XChaCha20-Poly1305 ciphertext and
//! tag`, bound to the clear header by [`crate::stage_b::record_body_aad`]. Inside is exactly one zstd frame, whose header
//! must name its size before anything is decompressed.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zstd::zstd_safe::{self, DCtx, DParameter};

use crate::stage_b::record_body_aad;

const BODY_V1: u8 = 0x01;
/// The version byte, the nonce and the tag: a body is never shorter.
const BODY_MIN: usize = 1 + 24 + 16;
/// The most plain bytes of a record, and the largest window its frame may ask for: 16 MiB, 2^24.
const PLAIN_MAX: u64 = 1 << WINDOW_LOG_MAX;
const WINDOW_LOG_MAX: u32 = 24;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OpenError {
    /// The key does not open the body behind this header.
    Key,
    /// It is not a sealed body, or what the key opened is not in its one form.
    Form(&'static str),
}

/// The plain record bytes. `header` is the clear header as it stands in the entry.
pub(crate) fn open(key: &[u8; 32], header: &[u8], body: &[u8]) -> Result<Vec<u8>, OpenError> {
    if body.first() != Some(&BODY_V1) || body.len() < BODY_MIN {
        return Err(OpenError::Form("the body is not a sealed body version 1"));
    }
    let aad =
        record_body_aad(header).ok_or(OpenError::Form("the header is not one of a sealed body"))?;
    let (nonce, sealed) = body[1..].split_at(24);
    let frame = XChaCha20Poly1305::new(key.into())
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: sealed,
                aad: &aad,
            },
        )
        .map_err(|_| OpenError::Key)?;
    decompress(&frame).map_err(OpenError::Form)
}

fn decompress(frame: &[u8]) -> Result<Vec<u8>, &'static str> {
    const NOT_A_FRAME: &str = "the body is not one zstd frame";
    if frame.get(..4) != Some(&[0x28, 0xb5, 0x2f, 0xfd]) {
        return Err(NOT_A_FRAME);
    }
    let (&descriptor, &window) = frame.get(4).zip(frame.get(5)).ok_or(NOT_A_FRAME)?;
    if descriptor & 0x03 != 0 {
        return Err("the body's frame asks for a dictionary");
    }
    let size = match zstd_safe::get_frame_content_size(frame) {
        Ok(Some(n)) => n,
        Ok(None) => return Err("the body's frame does not state its size"),
        Err(_) => return Err(NOT_A_FRAME),
    };
    // RFC 8878 §3.1.1.1: a single-segment frame has no window byte, and its window is its content.
    let window = if descriptor & 0x20 != 0 {
        size
    } else {
        let base = 1u64 << (10 + u32::from(window >> 3));
        base + base / 8 * u64::from(window & 0x07)
    };
    if size > PLAIN_MAX || window > PLAIN_MAX {
        return Err("the body's frame is over the 16 MiB limit");
    }
    if zstd_safe::find_frame_compressed_size(frame) != Ok(frame.len()) {
        return Err("the body has bytes after its frame");
    }
    let size = usize::try_from(size).map_err(|_| NOT_A_FRAME)?;
    let mut out = Vec::with_capacity(size);
    let mut reader = DCtx::create();
    let read = reader
        .set_parameter(DParameter::WindowLogMax(WINDOW_LOG_MAX))
        .and_then(|_| reader.decompress(&mut out, frame));
    if read != Ok(size) || out.len() != size {
        return Err("the body's frame does not decompress to its stated size");
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_one_bounded_frame_is_decompressed() {
        let good = zstd::bulk::compress(b"a record", 3).unwrap();
        assert_eq!(decompress(&good).unwrap(), b"a record");
        // Single segment, an 8-byte size: 16 MiB + 1, refused before anything is allocated.
        let mut large = vec![0x28, 0xb5, 0x2f, 0xfd, 0xe0];
        large.extend((PLAIN_MAX + 1).to_le_bytes());
        assert!(decompress(&large).unwrap_err().contains("limit"));
        for end in 0..good.len() {
            assert!(decompress(&good[..end]).is_err(), "cut at {end}");
        }
        assert!(decompress(&[&good[..], &good].concat()).is_err());
    }
}
