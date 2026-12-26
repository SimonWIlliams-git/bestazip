//! 100% Pure-Rust, WASM-ready lossless codecs, transforms, and AEAD cryptography for BESTAZIP (`.baz`).
//!
//! Zero C/C++ dependencies live in this crate:
//! - Zstd decoding via `ruzstd` (including shared trained dictionaries!)
//! - Numeric compression via `pco`
//! - Columnar string compression via `fsst-rs`
//! - Lossless JPEG compression/reconstruction via `lepton_jpeg`
//! - Universal rANS mini-graph via `ryg-rans-rs`
//! - Optional `--ultra-neural` via `baz-neural` (integer-only `i8`/`i32` + rANS)
//! - AEAD encryption/decryption via `chacha20poly1305` + `argon2`
//!
//! Fast native desktop encoders (`libzstd` encode, dictionary training, optional `libjxl` `jbrd`)
//! live cleanly isolated in `baz-codecs-native`.

#![forbid(unsafe_code)]

pub mod bwt_rans;
pub mod columnar;
pub mod crypto;
pub mod fsst_codec;
pub mod jpeg;
pub mod lzma2_codec;
pub mod ndjson;
pub mod png_codec;
pub mod rans_graph;
pub mod transforms;

use baz_format::{CodecId, MAX_CHUNK_RAW_SIZE};
use pco::data_types::Number;
use pco::standalone::{simple_compress, DecompressorItem, FileDecompressor};
use pco::{ChunkConfig, FULL_BATCH_N};
use std::io::Read;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CodecError {
    #[error("codec I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("codec not applicable for this input")]
    NotApplicable,
    #[error("encoding failed: {0}")]
    Encode(String),
    #[error("decoding failed: {0}")]
    Decode(String),
    #[error("decompressed length mismatch: expected {expected}, got {actual}")]
    LengthMismatch { expected: usize, actual: usize },
}

pub type Result<T> = std::result::Result<T, CodecError>;

/// User-facing compression speed vs ratio profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompressionProfile {
    Fast,
    Balanced,
    Max,
}

impl CompressionProfile {
    pub fn zstd_level(self) -> i32 {
        match self {
            Self::Fast => 1,
            Self::Balanced => 6,
            Self::Max => 19,
        }
    }

    pub fn pco_level(self) -> usize {
        match self {
            Self::Fast => 4,
            Self::Balanced => 8,
            Self::Max => 10,
        }
    }
}

/// Binary numeric Pcodec type tags (`codec_param`).
pub const PCO_TYPE_F64: u8 = 1;
pub const PCO_TYPE_F32: u8 = 2;
pub const PCO_TYPE_I64: u8 = 3;
pub const PCO_TYPE_I32: u8 = 4;
pub const PCO_TYPE_U16: u8 = 5;
pub const PCO_TYPE_I16: u8 = 6;

/// BCJ architecture tags (`codec_param`).
pub const BCJ_ARCH_X86: u8 = 0;
pub const BCJ_ARCH_ARM64: u8 = 1;

/// Shuffle / Delta+Shuffle parameter tags (`codec_param`):
/// - `2/4/8`: Byte-Shuffle
/// - `16/32/64`: Bit-Shuffle (element bit width)
/// - `101..=103`: 16-bit multi-channel Delta (ch=1/2/3) + Byte-Shuffle 2 (Bayer RAW DNG / RGB16 / WAV)
/// - `104..=105`: 8-bit multi-channel Delta (ch=3/4) + Channel-Shuffle (RGB/RGBA BMP/TIFF)
pub const SHUFFLE_BYTE_2: u8 = 2;
pub const SHUFFLE_BYTE_4: u8 = 4;
pub const SHUFFLE_BYTE_8: u8 = 8;
pub const SHUFFLE_BIT_16: u8 = 16;
pub const SHUFFLE_BIT_32: u8 = 32;
pub const SHUFFLE_BIT_64: u8 = 64;
pub const DELTA16_CH1_SHUFFLE2: u8 = 101;
pub const DELTA16_CH2_SHUFFLE2: u8 = 102;
pub const DELTA16_CH3_SHUFFLE2: u8 = 103;
pub const DELTA8_CH3_SHUFFLE3: u8 = 104;
pub const DELTA8_CH4_SHUFFLE4: u8 = 105;

/// Pure-Rust Zstd frame decompression via `ruzstd` with strict upper bound enforcement.
pub fn zstd_decompress_pure_rust(data: &[u8], max_len: usize) -> Result<Vec<u8>> {
    let mut decoder = ruzstd::decoding::StreamingDecoder::new(data)
        .map_err(|e| CodecError::Decode(e.to_string()))?;
    let mut out = Vec::with_capacity(max_len.min(1024 * 1024));
    let mut limited = (&mut decoder).take((max_len as u64).saturating_add(1));
    limited.read_to_end(&mut out)?;
    if out.len() > max_len {
        return Err(CodecError::Decode("decompressed zstd exceeds cap".into()));
    }
    Ok(out)
}

/// Pure-Rust Zstd frame decompression with a trained Zstd dictionary via `ruzstd::decoding::FrameDecoder`.
pub fn zstd_decompress_with_dict_pure_rust(
    data: &[u8],
    dict_bytes: &[u8],
    max_len: usize,
) -> Result<Vec<u8>> {
    let dict = ruzstd::decoding::Dictionary::decode_dict(dict_bytes)
        .map_err(|e| CodecError::Decode(format!("invalid zstd dict: {e}")))?;
    let mut decoder = ruzstd::decoding::FrameDecoder::new();
    decoder
        .add_dict(dict)
        .map_err(|e| CodecError::Decode(format!("add zstd dict failed: {e}")))?;
    let mut cursor = data;
    decoder
        .reset(&mut cursor)
        .map_err(|e| CodecError::Decode(format!("init zstd dict frame failed: {e}")))?;

    let mut out = Vec::with_capacity(max_len.min(1024 * 1024));
    while !decoder.is_finished() {
        decoder
            .decode_blocks(
                &mut cursor,
                ruzstd::decoding::BlockDecodingStrategy::UptoBytes(64 * 1024),
            )
            .map_err(|e| CodecError::Decode(format!("decode zstd dict block failed: {e}")))?;
        if let Some(chunk) = decoder.collect() {
            if out.len().saturating_add(chunk.len()) > max_len {
                return Err(CodecError::Decode(
                    "decompressed zstd-dict exceeds cap".into(),
                ));
            }
            out.extend_from_slice(&chunk);
        }
    }
    if let Some(chunk) = decoder.collect() {
        if out.len().saturating_add(chunk.len()) > max_len {
            return Err(CodecError::Decode(
                "decompressed zstd-dict exceeds cap".into(),
            ));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/// Compress a binary numeric array directly with `pco` (100% Pure Rust).
pub fn compress_pco_numeric(raw: &[u8], type_tag: u8, level: usize) -> Result<Vec<u8>> {
    let cfg = ChunkConfig::default().with_compression_level(level);
    match type_tag {
        PCO_TYPE_F64 => {
            if !raw.len().is_multiple_of(8) || raw.len() < 64 {
                return Err(CodecError::NotApplicable);
            }
            let nums: Vec<f64> = raw
                .as_chunks::<8>()
                .0
                .iter()
                .map(|c| f64::from_le_bytes(*c))
                .collect();
            simple_compress(&nums, &cfg).map_err(|e| CodecError::Encode(e.to_string()))
        }
        PCO_TYPE_F32 => {
            if !raw.len().is_multiple_of(4) || raw.len() < 64 {
                return Err(CodecError::NotApplicable);
            }
            let nums: Vec<f32> = raw
                .as_chunks::<4>()
                .0
                .iter()
                .map(|c| f32::from_le_bytes(*c))
                .collect();
            simple_compress(&nums, &cfg).map_err(|e| CodecError::Encode(e.to_string()))
        }
        PCO_TYPE_I64 => {
            if !raw.len().is_multiple_of(8) || raw.len() < 64 {
                return Err(CodecError::NotApplicable);
            }
            let nums: Vec<i64> = raw
                .as_chunks::<8>()
                .0
                .iter()
                .map(|c| i64::from_le_bytes(*c))
                .collect();
            simple_compress(&nums, &cfg).map_err(|e| CodecError::Encode(e.to_string()))
        }
        PCO_TYPE_I32 => {
            if !raw.len().is_multiple_of(4) || raw.len() < 64 {
                return Err(CodecError::NotApplicable);
            }
            let nums: Vec<i32> = raw
                .as_chunks::<4>()
                .0
                .iter()
                .map(|c| i32::from_le_bytes(*c))
                .collect();
            simple_compress(&nums, &cfg).map_err(|e| CodecError::Encode(e.to_string()))
        }
        PCO_TYPE_U16 => {
            if !raw.len().is_multiple_of(2) || raw.len() < 64 {
                return Err(CodecError::NotApplicable);
            }
            let nums: Vec<u16> = raw
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .collect();
            simple_compress(&nums, &cfg).map_err(|e| CodecError::Encode(e.to_string()))
        }
        PCO_TYPE_I16 => {
            if !raw.len().is_multiple_of(2) || raw.len() < 64 {
                return Err(CodecError::NotApplicable);
            }
            let nums: Vec<i16> = raw
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| i16::from_le_bytes(*c))
                .collect();
            simple_compress(&nums, &cfg).map_err(|e| CodecError::Encode(e.to_string()))
        }
        _ => Err(CodecError::NotApplicable),
    }
}

/// Bounded streaming `pco` decompression rejecting payloads that expand beyond `max_elements`
/// BEFORE allocating unbounded RAM (defeats crafted `pco` OOM bombs).
pub(crate) fn decompress_pco_bounded<T: Number + Default>(
    comp: &[u8],
    max_elements: usize,
) -> Result<Vec<T>> {
    let (file_dec, mut src) =
        FileDecompressor::new(comp).map_err(|e| CodecError::Decode(e.to_string()))?;
    let mut out = Vec::with_capacity(max_elements.min(65_536));
    let mut batch = vec![T::default(); FULL_BATCH_N];
    loop {
        match file_dec
            .chunk_decompressor::<T, _>(src)
            .map_err(|e| CodecError::Decode(e.to_string()))?
        {
            DecompressorItem::EndOfData(_) => break,
            DecompressorItem::Chunk(mut chunk_dec) => {
                loop {
                    let progress = chunk_dec
                        .read(&mut batch)
                        .map_err(|e| CodecError::Decode(e.to_string()))?;
                    if out.len().saturating_add(progress.n_processed) > max_elements {
                        return Err(CodecError::Decode(format!(
                            "pco output exceeds safety bound ({max_elements} elements)"
                        )));
                    }
                    out.extend_from_slice(&batch[..progress.n_processed]);
                    if progress.finished {
                        break;
                    }
                }
                src = chunk_dec.into_src();
            }
        }
    }
    Ok(out)
}

/// Decompress a `PcoNumeric` payload with strict output-length bounding (100% Pure Rust).
pub fn decompress_pco_numeric(comp: &[u8], type_tag: u8, expected: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(expected.min(1024 * 1024));
    match type_tag {
        PCO_TYPE_F64 => {
            let nums: Vec<f64> = decompress_pco_bounded(comp, expected / 8)?;
            for n in nums {
                out.extend_from_slice(&n.to_le_bytes());
            }
        }
        PCO_TYPE_F32 => {
            let nums: Vec<f32> = decompress_pco_bounded(comp, expected / 4)?;
            for n in nums {
                out.extend_from_slice(&n.to_le_bytes());
            }
        }
        PCO_TYPE_I64 => {
            let nums: Vec<i64> = decompress_pco_bounded(comp, expected / 8)?;
            for n in nums {
                out.extend_from_slice(&n.to_le_bytes());
            }
        }
        PCO_TYPE_I32 => {
            let nums: Vec<i32> = decompress_pco_bounded(comp, expected / 4)?;
            for n in nums {
                out.extend_from_slice(&n.to_le_bytes());
            }
        }
        PCO_TYPE_U16 => {
            let nums: Vec<u16> = decompress_pco_bounded(comp, expected / 2)?;
            for n in nums {
                out.extend_from_slice(&n.to_le_bytes());
            }
        }
        PCO_TYPE_I16 => {
            let nums: Vec<i16> = decompress_pco_bounded(comp, expected / 2)?;
            for n in nums {
                out.extend_from_slice(&n.to_le_bytes());
            }
        }
        _ => return Err(CodecError::Decode("unknown pco type tag".into())),
    }
    Ok(out)
}

/// 100% Pure-Rust chunk decompressor supporting ALL `.baz` v1 codecs (WASM-ready!).
/// `dicts` provides the archive's shared Zstd dictionaries table when decoding `CodecId::ZstdDict`.
pub fn decompress_chunk_pure_rust(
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
        CodecId::Store => comp.to_vec(),
        CodecId::Zstd => zstd_decompress_pure_rust(comp, expected)?,
        CodecId::ZstdDict => {
            let dict = dicts.get(codec_param as usize).ok_or_else(|| {
                CodecError::Decode(format!("missing Zstd dictionary index {}", codec_param))
            })?;
            zstd_decompress_with_dict_pure_rust(comp, dict, expected)?
        }
        CodecId::ByteShuffleZstd => {
            let shuffled = zstd_decompress_pure_rust(comp, expected)?;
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
            let mut filtered = zstd_decompress_pure_rust(comp, expected)?;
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
        CodecId::ColumnarCsv => columnar::decompress_csv_columnar(comp, expected)?,
        CodecId::PcoNumeric => decompress_pco_numeric(comp, codec_param, expected)?,
        CodecId::ColumnarNdjson => ndjson::decompress_ndjson_columnar(comp, expected)?,
        CodecId::JpegLossless => match codec_param {
            jpeg::JPEG_MODE_LEPTON => jpeg::decompress_jpeg_lepton(comp, expected)?,
            jpeg::JPEG_MODE_JXL_JBRD => {
                return Err(CodecError::Decode(
                    "JXL jbrd payload requires native jxl decoder".into(),
                ));
            }
            other => {
                return Err(CodecError::Decode(format!(
                    "unknown JPEG lossless mode: {other}"
                )));
            }
        },
        CodecId::RansGraph => rans_graph::decompress_rans_graph(comp, expected)?,
        CodecId::NeuralInt8 => baz_neural::decompress_neural(comp, expected)
            .map_err(|e| CodecError::Decode(e.to_string()))?,
        CodecId::EmbeddedJpegZstd => jpeg::decompress_embedded_jpeg_zstd(comp, expected)?,
        CodecId::PngPixelLossless => png_codec::decompress_png_pixel_lossless(comp)?,
        CodecId::BwtRans => bwt_rans::decompress_bwt_rans(comp, expected)?,
        CodecId::Lzma2 => lzma2_codec::decompress_lzma2(comp, codec_param, expected)?,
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
    use proptest::prelude::*;

    #[test]
    fn pco_numeric_roundtrip() {
        let mut raw = Vec::with_capacity(80_000);
        for i in 0..10_000u64 {
            let v: f64 = 1000.0 + (i as f64) * 0.25 + ((i % 7) as f64) * 0.01;
            raw.extend_from_slice(&v.to_le_bytes());
        }
        let pco_comp = compress_pco_numeric(&raw, PCO_TYPE_F64, 8).unwrap();
        let dec = decompress_chunk_pure_rust(
            &pco_comp,
            raw.len() as u32,
            CodecId::PcoNumeric,
            PCO_TYPE_F64,
            &[],
        )
        .unwrap();
        assert_eq!(dec, raw);
    }

    #[test]
    fn bayer_raw_dng_delta16_ch2_shuffle_beats_zstd_bit_exact() {
        // Synthetic 12-bit Bayer RGGB sensor row (R and G interleaved, smooth gradient + sensor noise)
        let mut raw = Vec::with_capacity(65_536);
        let mut rng: u32 = 0xCAFE_1234;
        for i in 0..16_384u32 {
            rng = rng.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let noise_r = ((rng >> 29) as i32) - 4;
            let noise_g = (((rng >> 25) & 7) as i32) - 4;
            let r_val = (1200 + ((i % 256) as i32) * 4 + noise_r).clamp(0, 4095) as u16;
            let g_val = (2600 + ((i % 256) as i32) * 3 + noise_g).clamp(0, 4095) as u16;
            raw.extend_from_slice(&r_val.to_le_bytes());
            raw.extend_from_slice(&g_val.to_le_bytes());
        }

        let transformed = transforms::delta16_shuffle2_encode(&raw, 2);
        let comp_delta = zstd::bulk::compress(&transformed, 6).unwrap();
        let comp_zstd = zstd::bulk::compress(&raw, 6).unwrap();

        let dec = decompress_chunk_pure_rust(
            &comp_delta,
            raw.len() as u32,
            CodecId::ByteShuffleZstd,
            DELTA16_CH2_SHUFFLE2,
            &[],
        )
        .unwrap();
        assert_eq!(dec, raw);
        assert!(
            comp_delta.len() * 2 < comp_zstd.len(),
            "Bayer Delta16-ch2+Shuffle ({}) should beat raw Zstd ({}) by >2x",
            comp_delta.len(),
            comp_zstd.len()
        );
    }

    #[test]
    fn zstd_trained_dict_decodes_in_pure_rust_ruzstd() {
        let samples: Vec<Vec<u8>> = (0..64)
            .map(|i| {
                format!(
                    "{{\"event\":\"sensor_ping\",\"cluster\":\"eu-west-1\",\"node\":\"worker-{:03}\",\"uptime\":{}}}",
                    i,
                    100_000 + i * 7
                )
                .into_bytes()
            })
            .collect();
        let dict = zstd::dict::from_samples(&samples, 8192).unwrap();

        let target = b"{\"event\":\"sensor_ping\",\"cluster\":\"eu-west-1\",\"node\":\"worker-042\",\"uptime\":100294}";
        let mut encoder = zstd::bulk::Compressor::with_dictionary(6, &dict).unwrap();
        let comp = encoder.compress(target).unwrap();

        let dec =
            decompress_chunk_pure_rust(&comp, target.len() as u32, CodecId::ZstdDict, 0, &[dict])
                .unwrap();
        assert_eq!(dec, target);
    }

    #[test]
    fn rejects_codec_allocation_bombs_and_overflows() {
        // 1. ColumnarCsv num_rows = u32::MAX
        let mut csv_bomb = vec![0u8, b',', 2, 0];
        csv_bomb.extend_from_slice(&u32::MAX.to_le_bytes());
        csv_bomb.extend_from_slice(&0u32.to_le_bytes());
        assert!(columnar::decompress_csv_columnar(&csv_bomb, 1024).is_err());

        // 2. ColumnarNdjson num_rows = u32::MAX
        let mut ndj_bomb = vec![0u8, 2, 0];
        ndj_bomb.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(ndjson::decompress_ndjson_columnar(&ndj_bomb, 1024).is_err());

        // 3. FSST row_count = u32::MAX
        let mut fsst_bomb = vec![0u8];
        fsst_bomb.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(fsst_codec::decompress_string_column_fsst(&fsst_bomb, u32::MAX as usize).is_err());

        // 4. EmbeddedJpegZstd orig_len = u32::MAX
        let empty_zstd = zstd::bulk::compress(b"", 1).unwrap();
        let mut jpg_bomb = Vec::new();
        jpg_bomb.extend_from_slice(&1u32.to_le_bytes()); // num_jpegs
        jpg_bomb.extend_from_slice(&0u32.to_le_bytes()); // shell_raw_len
        jpg_bomb.extend_from_slice(&(empty_zstd.len() as u32).to_le_bytes());
        jpg_bomb.extend_from_slice(&empty_zstd);
        jpg_bomb.extend_from_slice(&0u32.to_le_bytes()); // orig_offset
        jpg_bomb.extend_from_slice(&u32::MAX.to_le_bytes()); // orig_len = 4 GiB!
        jpg_bomb.extend_from_slice(&0u32.to_le_bytes()); // lep_len
        assert!(jpeg::decompress_embedded_jpeg_zstd(&jpg_bomb, 1024).is_err());

        // 5. PNG width overflow + payload_len = u32::MAX
        let mut png_bomb = Vec::new();
        png_bomb.extend_from_slice(&0x1000_0001u32.to_le_bytes());
        png_bomb.extend_from_slice(&1u32.to_le_bytes());
        png_bomb.extend_from_slice(&[6, 16, 0, 0, 0, 0, 0]);
        png_bomb.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(png_codec::decompress_png_pixel_lossless(&png_bomb).is_err());

        // 6. rANS rans_len = u32::MAX
        let mut rans_bomb = vec![0x80, 0, 0];
        rans_bomb.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(rans_graph::decompress_rans_graph(&rans_bomb, 1024).is_err());

        // 7. Bounded pco rejects payload expanding past expected length
        let big_zeros = vec![0u8; 80_000];
        let pco_comp = compress_pco_numeric(&big_zeros, PCO_TYPE_I64, 4).unwrap();
        assert!(decompress_pco_numeric(&pco_comp, PCO_TYPE_I64, 64).is_err());
    }

    proptest! {
        #[test]
        fn proptest_rans_graph_roundtrip(data in proptest::collection::vec(any::<u8>(), 0..2048)) {
            let comp = rans_graph::compress_rans_graph(&data).unwrap();
            let dec = decompress_chunk_pure_rust(&comp, data.len() as u32, CodecId::RansGraph, 0, &[]).unwrap();
            prop_assert_eq!(dec, data);
        }
    }
}
