//! Native desktop high-speed encoders for BESTAZIP (`.baz`).
//!
//! Strictly isolated from `baz-codecs` (Pure Rust / WASM) so `baz-wasm` stays
//! 100% free of C/C++ toolchains:
//! - `libzstd` fast encoding & decoding
//! - Automatic Zstd dictionary training (`zstd::dict::from_samples`) for small homogeneous files
//! - Optional `feature = "jxl-encode"`: `jpegxl-rs` (`libjxl`) bit-exact JPEG -> JXL (`jbrd`) transcoding

#![forbid(unsafe_code)]

use baz_codecs::{
    bwt_rans, columnar, decompress_chunk_pure_rust, jpeg, lzma2_codec, ndjson, png_codec,
    rans_graph, transforms, CodecError, CompressionProfile, Result, BCJ_ARCH_ARM64, BCJ_ARCH_X86,
    DELTA16_CH1_SHUFFLE2, DELTA16_CH2_SHUFFLE2, DELTA16_CH3_SHUFFLE2, DELTA8_CH3_SHUFFLE3,
    DELTA8_CH4_SHUFFLE4, SHUFFLE_BIT_16, SHUFFLE_BIT_32, SHUFFLE_BIT_64, SHUFFLE_BYTE_2,
    SHUFFLE_BYTE_4, SHUFFLE_BYTE_8,
};
use baz_format::{CodecId, MAX_CHUNK_RAW_SIZE};
use std::cell::RefCell;
use std::collections::HashMap;
use xxhash_rust::xxh3::xxh3_64;

thread_local! {
    /// Reusable per-thread `libzstd` compressors keyed by compression level (avoids 1-8 MiB `ZSTD_CCtx` churn).
    static TLS_COMPRESSORS: RefCell<HashMap<i32, zstd::bulk::Compressor<'static>>> =
        RefCell::new(HashMap::new());
    /// Reusable per-thread `libzstd` decompressor.
    static TLS_DECOMPRESSOR: RefCell<Option<zstd::bulk::Decompressor<'static>>> =
        const { RefCell::new(None) };
    /// Reusable per-thread dictionary compressors keyed by `(dict_xxh3, level)`.
    static TLS_DICT_COMPRESSORS: RefCell<HashMap<(u64, i32), zstd::bulk::Compressor<'static>>> =
        RefCell::new(HashMap::new());
    /// Reusable per-thread dictionary decompressors keyed by `dict_xxh3`.
    static TLS_DICT_DECOMPRESSORS: RefCell<HashMap<u64, zstd::bulk::Decompressor<'static>>> =
        RefCell::new(HashMap::new());
}

/// Compress bytes using a reusable thread-local native `libzstd` context.
pub fn zstd_compress(data: &[u8], level: i32) -> Result<Vec<u8>> {
    TLS_COMPRESSORS.with(|cell| {
        let mut map = cell.borrow_mut();
        if let std::collections::hash_map::Entry::Vacant(e) = map.entry(level) {
            let comp = zstd::bulk::Compressor::new(level)
                .map_err(|err| CodecError::Encode(err.to_string()))?;
            e.insert(comp);
        }
        map.get_mut(&level)
            .unwrap()
            .compress(data)
            .map_err(|e| CodecError::Encode(e.to_string()))
    })
}

/// Decompress a Zstandard frame using a reusable thread-local native `libzstd` context
/// with strict upper bound enforcement.
pub fn zstd_decompress(data: &[u8], max_len: usize) -> Result<Vec<u8>> {
    TLS_DECOMPRESSOR.with(|cell| {
        let mut slot = cell.borrow_mut();
        if slot.is_none() {
            let dec = zstd::bulk::Decompressor::new()
                .map_err(|err| CodecError::Decode(err.to_string()))?;
            *slot = Some(dec);
        }
        slot.as_mut()
            .unwrap()
            .decompress(data, max_len)
            .map_err(|e| CodecError::Decode(e.to_string()))
    })
}

/// Train a Zstandard dictionary from a set of homogeneous small file samples.
pub fn train_zstd_dict<T: AsRef<[u8]>>(samples: &[T], max_dict_bytes: usize) -> Result<Vec<u8>> {
    zstd::dict::from_samples(samples, max_dict_bytes)
        .map_err(|e| CodecError::Encode(format!("zstd dict training failed: {e}")))
}

/// Compress bytes with a trained Zstandard dictionary using a cached thread-local `CDict`.
pub fn zstd_compress_with_dict(data: &[u8], dict: &[u8], level: i32) -> Result<Vec<u8>> {
    let key = (xxh3_64(dict), level);
    TLS_DICT_COMPRESSORS.with(|cell| {
        let mut map = cell.borrow_mut();
        if map.len() >= 16 && !map.contains_key(&key) {
            map.clear();
        }
        if let std::collections::hash_map::Entry::Vacant(e) = map.entry(key) {
            let comp = zstd::bulk::Compressor::with_dictionary(level, dict).map_err(|err| {
                CodecError::Encode(format!("zstd dict compressor init failed: {err}"))
            })?;
            e.insert(comp);
        }
        map.get_mut(&key)
            .unwrap()
            .compress(data)
            .map_err(|e| CodecError::Encode(e.to_string()))
    })
}

/// Decompress bytes with a trained Zstandard dictionary using a cached thread-local `DDict`.
pub fn zstd_decompress_with_dict(data: &[u8], dict: &[u8], max_len: usize) -> Result<Vec<u8>> {
    let key = xxh3_64(dict);
    TLS_DICT_DECOMPRESSORS.with(|cell| {
        let mut map = cell.borrow_mut();
        if map.len() >= 16 && !map.contains_key(&key) {
            map.clear();
        }
        if let std::collections::hash_map::Entry::Vacant(e) = map.entry(key) {
            let dec = zstd::bulk::Decompressor::with_dictionary(dict).map_err(|err| {
                CodecError::Decode(format!("zstd dict decompressor init failed: {err}"))
            })?;
            e.insert(dec);
        }
        map.get_mut(&key)
            .unwrap()
            .decompress(data, max_len)
            .map_err(|e| CodecError::Decode(e.to_string()))
    })
}

/// Optional native `libjxl` JPEG -> JXL lossless `jbrd` transcoder (enabled via `--features jxl-encode`).
#[cfg(feature = "jxl-encode")]
pub fn compress_jpeg_jxl_jbrd(raw_jpeg: &[u8]) -> Result<Vec<u8>> {
    use jpegxl_rs::encoder_builder;
    let mut encoder = encoder_builder()
        .lossless(true)
        .build()
        .map_err(|e| CodecError::Encode(format!("libjxl init: {e}")))?;
    let res = encoder
        .encode_jpeg(raw_jpeg)
        .map_err(|e| CodecError::Encode(format!("libjxl jpeg transcode: {e}")))?;
    Ok(res.to_vec())
}

#[cfg(not(feature = "jxl-encode"))]
pub fn compress_jpeg_jxl_jbrd(_raw_jpeg: &[u8]) -> Result<Vec<u8>> {
    Err(CodecError::NotApplicable)
}

#[cfg(feature = "jxl-encode")]
pub fn decompress_jpeg_jxl_jbrd(comp: &[u8], expected_len: usize) -> Result<Vec<u8>> {
    use jpegxl_rs::decode::Data;
    use jpegxl_rs::decoder_builder;
    let decoder = decoder_builder()
        .build()
        .map_err(|e| CodecError::Decode(format!("libjxl decoder init: {e}")))?;
    let (_meta, data) = decoder
        .reconstruct(comp)
        .map_err(|e| CodecError::Decode(format!("libjxl reconstruct: {e}")))?;
    match data {
        Data::Jpeg(bytes) => {
            if bytes.len() != expected_len {
                return Err(CodecError::LengthMismatch {
                    expected: expected_len,
                    actual: bytes.len(),
                });
            }
            Ok(bytes)
        }
        _ => Err(CodecError::Decode(
            "libjxl payload did not contain jbrd JPEG reconstruction data".into(),
        )),
    }
}

#[cfg(not(feature = "jxl-encode"))]
pub fn decompress_jpeg_jxl_jbrd(_comp: &[u8], _expected_len: usize) -> Result<Vec<u8>> {
    Err(CodecError::Decode(
        "archive requires `jxl-encode` feature to decode JXL jbrd payload".into(),
    ))
}

/// Compress a raw chunk using the requested codec pipeline with fast native encoders.
pub fn compress_chunk(
    raw: &[u8],
    codec: CodecId,
    codec_param: u8,
    profile: CompressionProfile,
    dicts: &[Vec<u8>],
) -> Result<Vec<u8>> {
    let zstd_lvl = profile.zstd_level();
    match codec {
        CodecId::Store => Ok(raw.to_vec()),
        CodecId::Zstd => zstd_compress(raw, zstd_lvl),
        CodecId::ZstdDict => {
            let dict = dicts.get(codec_param as usize).ok_or_else(|| {
                CodecError::Encode(format!("missing Zstd dictionary index {}", codec_param))
            })?;
            zstd_compress_with_dict(raw, dict, zstd_lvl)
        }
        CodecId::ByteShuffleZstd => {
            let shuffled = match codec_param {
                SHUFFLE_BYTE_2 | SHUFFLE_BYTE_4 | SHUFFLE_BYTE_8 => {
                    transforms::byte_shuffle(raw, codec_param as usize)
                }
                SHUFFLE_BIT_16 => transforms::bit_shuffle(raw, 2),
                SHUFFLE_BIT_32 => transforms::bit_shuffle(raw, 4),
                SHUFFLE_BIT_64 => transforms::bit_shuffle(raw, 8),
                DELTA16_CH1_SHUFFLE2 => transforms::delta16_shuffle2_encode(raw, 1),
                DELTA16_CH2_SHUFFLE2 => transforms::delta16_shuffle2_encode(raw, 2),
                DELTA16_CH3_SHUFFLE2 => transforms::delta16_shuffle2_encode(raw, 3),
                DELTA8_CH3_SHUFFLE3 => transforms::delta8_shuffle_encode(raw, 3),
                DELTA8_CH4_SHUFFLE4 => transforms::delta8_shuffle_encode(raw, 4),
                _ => return Err(CodecError::Encode("invalid shuffle parameter".into())),
            };
            zstd_compress(&shuffled, zstd_lvl)
        }
        CodecId::BcjX86Zstd => {
            let mut filtered = raw.to_vec();
            match codec_param {
                BCJ_ARCH_X86 => transforms::bcj_x86_encode(&mut filtered),
                BCJ_ARCH_ARM64 => transforms::bcj_arm64_encode(&mut filtered),
                _ => return Err(CodecError::Encode("unknown BCJ arch tag".into())),
            }
            zstd_compress(&filtered, zstd_lvl)
        }
        CodecId::ColumnarCsv => columnar::compress_csv_columnar_with(raw, profile, zstd_compress),
        CodecId::PcoNumeric => {
            baz_codecs::compress_pco_numeric(raw, codec_param, profile.pco_level())
        }
        CodecId::ColumnarNdjson => {
            ndjson::compress_ndjson_columnar_with(raw, profile, zstd_compress)
        }
        CodecId::JpegLossless => match codec_param {
            jpeg::JPEG_MODE_LEPTON => jpeg::compress_jpeg_lepton(raw),
            jpeg::JPEG_MODE_JXL_JBRD => compress_jpeg_jxl_jbrd(raw),
            _ => Err(CodecError::NotApplicable),
        },
        CodecId::RansGraph => rans_graph::compress_rans_graph(raw),
        CodecId::NeuralInt8 => {
            baz_neural::compress_neural(raw).map_err(|e| CodecError::Encode(e.to_string()))
        }
        CodecId::EmbeddedJpegZstd => {
            jpeg::compress_embedded_jpeg_zstd_with(raw, zstd_lvl, zstd_compress)
        }
        CodecId::PngPixelLossless => {
            png_codec::compress_png_pixel_lossless_with(raw, zstd_lvl, zstd_compress)
        }
        CodecId::BwtRans => bwt_rans::compress_bwt_rans(raw),
        CodecId::Lzma2 => {
            let preset = match profile {
                CompressionProfile::Fast => 3,
                CompressionProfile::Balanced => 5,
                CompressionProfile::Max => 6,
            };
            lzma2_codec::compress_lzma2(raw, codec_param, preset)
        }
    }
}

/// Fast native desktop decompressor supporting all `.baz` v1 codecs (using `libzstd` for Zstd
/// paths and pure-Rust decoders for all format-aware / neural / rANS / Lepton paths).
pub fn decompress_chunk(
    comp: &[u8],
    expected_raw_len: u32,
    codec: CodecId,
    codec_param: u8,
    dicts: &[Vec<u8>],
) -> Result<Vec<u8>> {
    if expected_raw_len > MAX_CHUNK_RAW_SIZE {
        return Err(CodecError::Decode(
            "chunk raw length exceeds safety cap".into(),
        ));
    }
    let expected = expected_raw_len as usize;
    let out = match codec {
        CodecId::Zstd => zstd_decompress(comp, expected)?,
        CodecId::ZstdDict => {
            let dict = dicts.get(codec_param as usize).ok_or_else(|| {
                CodecError::Decode(format!("missing Zstd dictionary index {}", codec_param))
            })?;
            zstd_decompress_with_dict(comp, dict, expected)?
        }
        CodecId::ByteShuffleZstd => {
            let shuffled = zstd_decompress(comp, expected)?;
            if shuffled.len() != expected {
                return Err(CodecError::LengthMismatch {
                    expected,
                    actual: shuffled.len(),
                });
            }
            match codec_param {
                SHUFFLE_BYTE_2 | SHUFFLE_BYTE_4 | SHUFFLE_BYTE_8 => {
                    transforms::byte_unshuffle(&shuffled, codec_param as usize)
                }
                SHUFFLE_BIT_16 => transforms::bit_unshuffle(&shuffled, 2),
                SHUFFLE_BIT_32 => transforms::bit_unshuffle(&shuffled, 4),
                SHUFFLE_BIT_64 => transforms::bit_unshuffle(&shuffled, 8),
                DELTA16_CH1_SHUFFLE2 => transforms::delta16_shuffle2_decode(&shuffled, 1),
                DELTA16_CH2_SHUFFLE2 => transforms::delta16_shuffle2_decode(&shuffled, 2),
                DELTA16_CH3_SHUFFLE2 => transforms::delta16_shuffle2_decode(&shuffled, 3),
                DELTA8_CH3_SHUFFLE3 => transforms::delta8_shuffle_decode(&shuffled, 3),
                DELTA8_CH4_SHUFFLE4 => transforms::delta8_shuffle_decode(&shuffled, 4),
                _ => return Err(CodecError::Decode("invalid shuffle parameter".into())),
            }
        }
        CodecId::BcjX86Zstd => {
            let mut filtered = zstd_decompress(comp, expected)?;
            if filtered.len() != expected {
                return Err(CodecError::LengthMismatch {
                    expected,
                    actual: filtered.len(),
                });
            }
            match codec_param {
                BCJ_ARCH_X86 => transforms::bcj_x86_decode(&mut filtered),
                BCJ_ARCH_ARM64 => transforms::bcj_arm64_decode(&mut filtered),
                _ => return Err(CodecError::Decode("unknown BCJ arch tag".into())),
            }
            filtered
        }
        CodecId::ColumnarCsv => {
            columnar::decompress_csv_columnar_with(comp, expected, zstd_decompress)?
        }
        CodecId::ColumnarNdjson => {
            ndjson::decompress_ndjson_columnar_with(comp, expected, zstd_decompress)?
        }
        CodecId::EmbeddedJpegZstd => {
            jpeg::decompress_embedded_jpeg_zstd_with(comp, expected, zstd_decompress)?
        }
        CodecId::PngPixelLossless => {
            png_codec::decompress_png_pixel_lossless_with(comp, zstd_decompress)?
        }
        CodecId::JpegLossless if codec_param == jpeg::JPEG_MODE_JXL_JBRD => {
            decompress_jpeg_jxl_jbrd(comp, expected)?
        }
        _ => {
            return decompress_chunk_pure_rust(comp, expected_raw_len, codec, codec_param, dicts);
        }
    };

    if out.len() != expected {
        return Err(CodecError::LengthMismatch {
            expected,
            actual: out.len(),
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_and_pure_rust_decode_agree_on_all_core_codecs() {
        let data = b"BESTAZIP cross-decoder parity test payload! 0123456789\n".repeat(300);
        let zstd_comp =
            compress_chunk(&data, CodecId::Zstd, 0, CompressionProfile::Balanced, &[]).unwrap();
        let dec_native =
            decompress_chunk(&zstd_comp, data.len() as u32, CodecId::Zstd, 0, &[]).unwrap();
        let dec_pure =
            decompress_chunk_pure_rust(&zstd_comp, data.len() as u32, CodecId::Zstd, 0, &[])
                .unwrap();
        assert_eq!(dec_native, data);
        assert_eq!(dec_pure, data);
    }
}
