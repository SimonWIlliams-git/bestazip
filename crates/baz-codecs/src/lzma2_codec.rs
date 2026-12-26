//! 100% Pure-Rust (`#![forbid(unsafe_code)]`, WASM-ready) LZMA2 codec (`CodecId::Lzma2`)
//! powered by `lzma-rust2` (with `optimization` disabled -> zero `unsafe` in dependency too!),
//! paired with reversible binary pre-filters (`BCJ x86-64`, `BCJ ARM64`, `Delta16+Shuffle2`).

#![forbid(unsafe_code)]

use crate::{transforms, CodecError, Result};
use baz_format::MAX_CHUNK_RAW_SIZE;
use lzma_rust2::Lzma2Reader;
use std::io::Read;

pub const LZMA2_MODE_RAW: u8 = 0;
pub const LZMA2_MODE_BCJ_X86: u8 = 1;
pub const LZMA2_MODE_BCJ_ARM64: u8 = 2;
pub const LZMA2_MODE_DELTA16_CH2: u8 = 3;
pub const LZMA2_MODE_DELTA16_CH1: u8 = 4;

const MIN_DICT_SIZE: u32 = 4096;
#[cfg(feature = "lzma-encode")]
const MAX_ENCODE_DICT_SIZE: u32 = 8 * 1024 * 1024;

/// Compress a raw chunk using Pure-Rust `lzma-rust2` with optional reversible pre-filter (`mode`).
/// Wire format: `[dict_size: u32 LE][raw LZMA2 stream]`.
#[cfg(feature = "lzma-encode")]
pub fn compress_lzma2(raw: &[u8], mode: u8, preset: u32) -> Result<Vec<u8>> {
    use lzma_rust2::{Lzma2Options, Lzma2Writer};
    use std::io::Write;

    if raw.len() > MAX_CHUNK_RAW_SIZE as usize {
        return Err(CodecError::NotApplicable);
    }

    let prepared: std::borrow::Cow<'_, [u8]> = match mode {
        LZMA2_MODE_RAW => std::borrow::Cow::Borrowed(raw),
        LZMA2_MODE_BCJ_X86 => {
            let mut buf = raw.to_vec();
            transforms::bcj_x86_encode(&mut buf);
            std::borrow::Cow::Owned(buf)
        }
        LZMA2_MODE_BCJ_ARM64 => {
            let mut buf = raw.to_vec();
            transforms::bcj_arm64_encode(&mut buf);
            std::borrow::Cow::Owned(buf)
        }
        LZMA2_MODE_DELTA16_CH2 => {
            std::borrow::Cow::Owned(transforms::delta16_shuffle2_encode(raw, 2))
        }
        LZMA2_MODE_DELTA16_CH1 => {
            std::borrow::Cow::Owned(transforms::delta16_shuffle2_encode(raw, 1))
        }
        _ => return Err(CodecError::Encode(format!("unknown LZMA2 mode: {mode}"))),
    };

    // Tight-fit dictionary size to chunk length so 128 KiB chunks never allocate an 8 MiB dict!
    let mut opts = Lzma2Options::with_preset(preset.min(9));
    let tight_dict = (prepared.len().next_power_of_two() as u32).clamp(
        MIN_DICT_SIZE,
        opts.lzma_options.dict_size.min(MAX_ENCODE_DICT_SIZE),
    );
    opts.lzma_options.dict_size = tight_dict;

    let mut out = Vec::with_capacity(4 + prepared.len() / 3);
    out.extend_from_slice(&tight_dict.to_le_bytes());

    let mut writer = Lzma2Writer::new(&mut out, opts);
    writer
        .write_all(&prepared)
        .map_err(|e| CodecError::Encode(format!("LZMA2 write failed: {e}")))?;
    writer
        .finish()
        .map_err(|e| CodecError::Encode(format!("LZMA2 finish failed: {e}")))?;

    Ok(out)
}

#[cfg(not(feature = "lzma-encode"))]
pub fn compress_lzma2(_raw: &[u8], _mode: u8, _preset: u32) -> Result<Vec<u8>> {
    Err(CodecError::NotApplicable)
}

/// Decompress a `CodecId::Lzma2` payload with strict output bounding (100% Pure Rust, WASM-ready).
pub fn decompress_lzma2(comp: &[u8], mode: u8, expected_len: usize) -> Result<Vec<u8>> {
    if comp.len() < 4 {
        return Err(CodecError::Decode("truncated LZMA2 header".into()));
    }
    let dict_size = u32::from_le_bytes(comp[0..4].try_into().unwrap());
    if !(MIN_DICT_SIZE..=MAX_CHUNK_RAW_SIZE).contains(&dict_size) {
        return Err(CodecError::Decode(format!(
            "LZMA2 dict_size {dict_size} outside safe bounds"
        )));
    }

    let reader = Lzma2Reader::new(&comp[4..], dict_size, None);
    let mut decoded = Vec::with_capacity(expected_len.min(1024 * 1024));
    let mut limited = reader.take((expected_len as u64).saturating_add(1));
    limited
        .read_to_end(&mut decoded)
        .map_err(|e| CodecError::Decode(format!("LZMA2 decode failed: {e}")))?;

    if decoded.len() != expected_len {
        return Err(CodecError::LengthMismatch {
            expected: expected_len,
            actual: decoded.len(),
        });
    }

    match mode {
        LZMA2_MODE_RAW => Ok(decoded),
        LZMA2_MODE_BCJ_X86 => {
            transforms::bcj_x86_decode(&mut decoded);
            Ok(decoded)
        }
        LZMA2_MODE_BCJ_ARM64 => {
            transforms::bcj_arm64_decode(&mut decoded);
            Ok(decoded)
        }
        LZMA2_MODE_DELTA16_CH2 => Ok(transforms::delta16_shuffle2_decode(&decoded, 2)),
        LZMA2_MODE_DELTA16_CH1 => Ok(transforms::delta16_shuffle2_decode(&decoded, 1)),
        other => Err(CodecError::Decode(format!("unknown LZMA2 mode: {other}"))),
    }
}

#[cfg(all(test, feature = "lzma-encode"))]
mod tests {
    use super::*;

    #[test]
    fn lzma2_raw_and_bcj_roundtrip_and_rejects_oversized_dict() {
        let mut raw = vec![0x90u8; 32_768];
        for i in (0..32_000).step_by(32) {
            raw[i] = 0xE8;
            let rel = 0x0010_0000i32.wrapping_sub(i as i32);
            raw[i + 1..i + 5].copy_from_slice(&rel.to_le_bytes());
        }
        let comp = compress_lzma2(&raw, LZMA2_MODE_BCJ_X86, 6).unwrap();
        let dec = decompress_lzma2(&comp, LZMA2_MODE_BCJ_X86, raw.len()).unwrap();
        assert_eq!(dec, raw);
        assert!(comp.len() * 10 < raw.len());

        // Security: reject dict_size > MAX_CHUNK_RAW_SIZE
        let mut bad = Vec::from((MAX_CHUNK_RAW_SIZE + 1).to_le_bytes());
        bad.extend_from_slice(&[0u8; 8]);
        assert!(decompress_lzma2(&bad, LZMA2_MODE_RAW, 64).is_err());
    }
}
