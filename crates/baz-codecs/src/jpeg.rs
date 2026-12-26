//! Bit-exact lossless JPEG recompression (`CodecId::JpegLossless`).
//!
//! - `JPEG_MODE_LEPTON = 0`: 100% Pure-Rust Microsoft `lepton_jpeg` (~20-23% savings on real JPEGs,
//!   bit-for-bit lossless, zero C++ dependencies, works on desktop & WASM).
//! - `JPEG_MODE_JXL_JBRD = 1`: Reserved for `libjxl` JPEG XL `jbrd` lossless transcoding
//!   provided by `baz-codecs-native` behind the optional `jxl-encode` feature flag.

#![forbid(unsafe_code)]

use crate::{CodecError, Result};

pub const JPEG_MODE_LEPTON: u8 = 0;
pub const JPEG_MODE_JXL_JBRD: u8 = 1;

/// Losslessly compress a JPEG bitstream in 100% pure Rust using `lepton_jpeg`
/// with built-in round-trip verification (`encode_lepton_verify`).
#[cfg(feature = "lepton")]
pub fn compress_jpeg_lepton(raw_jpeg: &[u8]) -> Result<Vec<u8>> {
    use lepton_jpeg::{encode_lepton_verify, EnabledFeatures, SingleThreadPool};

    if raw_jpeg.len() < 128 || raw_jpeg[0..3] != [0xFF, 0xD8, 0xFF] {
        return Err(CodecError::NotApplicable);
    }
    let features = EnabledFeatures::compat_lepton_vector_write();
    let pool = SingleThreadPool::default();
    let (compressed, _metrics) = encode_lepton_verify(raw_jpeg, &features, &pool)
        .map_err(|e| CodecError::Encode(format!("lepton jpeg encode: {e}")))?;
    Ok(compressed)
}

#[cfg(not(feature = "lepton"))]
pub fn compress_jpeg_lepton(_raw_jpeg: &[u8]) -> Result<Vec<u8>> {
    Err(CodecError::NotApplicable)
}

/// Bit-exact reconstruction of a `lepton_jpeg` payload back to the exact original JPEG bytes.
#[cfg(feature = "lepton")]
pub fn decompress_jpeg_lepton(comp: &[u8], expected_len: usize) -> Result<Vec<u8>> {
    use lepton_jpeg::{decode_lepton, EnabledFeatures, SingleThreadPool};
    use std::io::Cursor;

    let features = EnabledFeatures::compat_lepton_vector_read();
    let pool = SingleThreadPool::default();
    let mut reader = Cursor::new(comp);
    let mut out = Vec::with_capacity(expected_len);
    decode_lepton(&mut reader, &mut out, &features, &pool)
        .map_err(|e| CodecError::Decode(format!("lepton jpeg decode: {e}")))?;
    if out.len() != expected_len {
        return Err(CodecError::LengthMismatch {
            expected: expected_len,
            actual: out.len(),
        });
    }
    Ok(out)
}

#[cfg(not(feature = "lepton"))]
pub fn decompress_jpeg_lepton(_comp: &[u8], _expected_len: usize) -> Result<Vec<u8>> {
    Err(CodecError::Decode(
        "lepton JPEG decoder feature not enabled".into(),
    ))
}

/// Locate valid embedded JPEG byte ranges `[start..end)` inside a container (e.g. PDF, DOCX, PPTX, ZIP)
/// by walking JPEG marker segments properly so embedded EXIF thumbnails never truncate a stream early.
pub fn find_embedded_jpegs(data: &[u8]) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    let n = data.len();
    let mut i = 0usize;
    while i + 4 < n {
        if data[i] == 0xFF
            && data[i + 1] == 0xD8
            && data[i + 2] == 0xFF
            && matches!(
                data[i + 3],
                0xE0..=0xEF | 0xDB | 0xC0 | 0xC1 | 0xC2 | 0xC4 | 0xFE
            )
        {
            if let Some(end) = scan_jpeg_end(data, i) {
                if end - i >= 4096 {
                    ranges.push((i, end));
                    i = end;
                    continue;
                }
            }
        }
        i += 1;
    }
    ranges
}

fn scan_jpeg_end(data: &[u8], start: usize) -> Option<usize> {
    let n = data.len();
    let mut pos = start + 2; // after SOI FF D8
    let mut saw_sos = false;

    while pos + 1 < n {
        if data[pos] != 0xFF {
            return None;
        }
        while pos < n && data[pos] == 0xFF {
            pos += 1;
        }
        if pos >= n {
            return None;
        }
        let marker = data[pos];
        pos += 1;

        match marker {
            0xD9 => {
                // EOI
                return if saw_sos { Some(pos) } else { None };
            }
            0x01 | 0xD0..=0xD7 => {
                // Standalone markers (TEM, RST0..RST7)
                continue;
            }
            0x00 | 0xD8 => return None,
            0xDA => {
                // SOS: read header length, then scan entropy-coded data until next non-RST marker
                if pos + 2 > n {
                    return None;
                }
                let seg_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
                if seg_len < 2 || pos + seg_len > n {
                    return None;
                }
                pos += seg_len;
                saw_sos = true;

                while pos + 1 < n {
                    if data[pos] == 0xFF {
                        let next = data[pos + 1];
                        if next == 0x00 || (0xD0..=0xD7).contains(&next) {
                            pos += 2;
                            continue;
                        }
                        if next == 0xFF {
                            pos += 1;
                            continue;
                        }
                        break;
                    }
                    pos += 1;
                }
            }
            _ => {
                if pos + 2 > n {
                    return None;
                }
                let seg_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
                if seg_len < 2 || pos + seg_len > n {
                    return None;
                }
                pos += seg_len;
            }
        }
    }
    None
}

/// Bit-exact container-aware compressor: extracts embedded JPEG streams (e.g. inside PDF/DOCX/PPTX),
/// recompresses each JPEG losslessly via `lepton_jpeg`, and compresses the remaining container shell with Zstd.
pub fn compress_embedded_jpeg_zstd_with<F>(raw: &[u8], zstd_lvl: i32, zstd_fn: F) -> Result<Vec<u8>>
where
    F: Fn(&[u8], i32) -> Result<Vec<u8>>,
{
    let candidates = find_embedded_jpegs(raw);
    if candidates.is_empty() {
        return Err(CodecError::NotApplicable);
    }

    let mut kept: Vec<(usize, usize, Vec<u8>)> = Vec::new();
    for (start, end) in candidates {
        let slice = &raw[start..end];
        if let Ok(lep) = compress_jpeg_lepton(slice) {
            if lep.len() + 16 < slice.len() {
                kept.push((start, end - start, lep));
            }
        }
    }
    if kept.is_empty() {
        return Err(CodecError::NotApplicable);
    }

    // Build remaining container shell (all bytes outside kept JPEGs)
    let mut shell = Vec::with_capacity(raw.len() / 2);
    let mut cursor = 0usize;
    for &(start, orig_len, _) in &kept {
        shell.extend_from_slice(&raw[cursor..start]);
        cursor = start + orig_len;
    }
    shell.extend_from_slice(&raw[cursor..]);
    let shell_comp = zstd_fn(&shell, zstd_lvl)?;

    // Wire format:
    // [num_jpegs: u32][shell_raw_len: u32][shell_comp_len: u32][shell_comp]
    // then num_jpegs * ([orig_offset: u32][orig_len: u32][lep_len: u32][lep_bytes])
    let total_lep: usize = kept.iter().map(|(_, _, l)| 12 + l.len()).sum();
    let mut out = Vec::with_capacity(12 + shell_comp.len() + total_lep);
    out.extend_from_slice(&(kept.len() as u32).to_le_bytes());
    out.extend_from_slice(&(shell.len() as u32).to_le_bytes());
    out.extend_from_slice(&(shell_comp.len() as u32).to_le_bytes());
    out.extend_from_slice(&shell_comp);

    for (start, orig_len, lep) in kept {
        out.extend_from_slice(&(start as u32).to_le_bytes());
        out.extend_from_slice(&(orig_len as u32).to_le_bytes());
        out.extend_from_slice(&(lep.len() as u32).to_le_bytes());
        out.extend_from_slice(&lep);
    }
    Ok(out)
}

/// Pure-Rust bit-exact decoder for `CodecId::EmbeddedJpegZstd` (WASM-ready!).
pub fn decompress_embedded_jpeg_zstd(comp: &[u8], expected_len: usize) -> Result<Vec<u8>> {
    decompress_embedded_jpeg_zstd_with(comp, expected_len, crate::zstd_decompress_pure_rust)
}

/// Bit-exact decoder for `CodecId::EmbeddedJpegZstd` using a caller-supplied Zstd decompressor
/// (`libzstd` on desktop, `ruzstd` on WASM).
pub fn decompress_embedded_jpeg_zstd_with<F>(
    comp: &[u8],
    expected_len: usize,
    zstd_dec_fn: F,
) -> Result<Vec<u8>>
where
    F: Fn(&[u8], usize) -> Result<Vec<u8>>,
{
    if comp.len() < 12 {
        return Err(CodecError::Decode("truncated embedded-jpeg header".into()));
    }
    let num_jpegs = u32::from_le_bytes(comp[0..4].try_into().unwrap()) as usize;
    let shell_raw_len = u32::from_le_bytes(comp[4..8].try_into().unwrap()) as usize;
    let shell_comp_len = u32::from_le_bytes(comp[8..12].try_into().unwrap()) as usize;
    let mut pos = 12usize;
    if pos
        .checked_add(shell_comp_len)
        .is_none_or(|e| e > comp.len())
    {
        return Err(CodecError::Decode("truncated embedded-jpeg shell".into()));
    }
    if shell_raw_len > expected_len {
        return Err(CodecError::Decode(
            "embedded-jpeg shell exceeds raw size".into(),
        ));
    }
    let shell = zstd_dec_fn(&comp[pos..pos + shell_comp_len], shell_raw_len)?;
    pos += shell_comp_len;

    let mut out = Vec::with_capacity(expected_len);
    let mut shell_pos = 0usize;

    for _ in 0..num_jpegs {
        if pos.checked_add(12).is_none_or(|e| e > comp.len()) {
            return Err(CodecError::Decode("truncated embedded-jpeg entry".into()));
        }
        let orig_offset = u32::from_le_bytes(comp[pos..pos + 4].try_into().unwrap()) as usize;
        let orig_len = u32::from_le_bytes(comp[pos + 4..pos + 8].try_into().unwrap()) as usize;
        let lep_len = u32::from_le_bytes(comp[pos + 8..pos + 12].try_into().unwrap()) as usize;
        pos += 12;
        if pos.checked_add(lep_len).is_none_or(|e| e > comp.len()) {
            return Err(CodecError::Decode("truncated embedded-jpeg payload".into()));
        }
        if orig_offset < out.len() || orig_offset > expected_len {
            return Err(CodecError::Decode("invalid embedded-jpeg offset".into()));
        }
        if orig_offset
            .checked_add(orig_len)
            .is_none_or(|end| end > expected_len)
        {
            return Err(CodecError::Decode(
                "embedded-jpeg length exceeds raw chunk size".into(),
            ));
        }
        let gap = orig_offset - out.len();
        let shell_end = shell_pos
            .checked_add(gap)
            .ok_or_else(|| CodecError::Decode("embedded-jpeg shell gap overflow".into()))?;
        if shell_end > shell.len() {
            return Err(CodecError::Decode(
                "embedded-jpeg shell gap out of bounds".into(),
            ));
        }
        out.extend_from_slice(&shell[shell_pos..shell_end]);
        shell_pos = shell_end;

        let jpeg_bytes = decompress_jpeg_lepton(&comp[pos..pos + lep_len], orig_len)?;
        pos += lep_len;
        out.extend_from_slice(&jpeg_bytes);
    }

    if shell_pos <= shell.len() {
        out.extend_from_slice(&shell[shell_pos..]);
    }
    if out.len() != expected_len {
        return Err(CodecError::LengthMismatch {
            expected: expected_len,
            actual: out.len(),
        });
    }
    Ok(out)
}

#[cfg(all(test, feature = "lepton"))]
mod tests {
    use super::*;
    use jpeg_encoder::{ColorType, Encoder};

    #[test]
    fn lepton_lossless_jpeg_recompresses_bit_exact() {
        let w = 256u16;
        let h = 256u16;
        let mut rgb = Vec::with_capacity((w as usize) * (h as usize) * 3);
        for y in 0..h {
            for x in 0..w {
                let r = ((x.wrapping_mul(3) ^ y.wrapping_mul(5)) & 0xFF) as u8;
                let g = (((x + y) * 2) & 0xFF) as u8;
                let b = ((y.wrapping_mul(7) + (x / 2)) & 0xFF) as u8;
                rgb.extend_from_slice(&[r, g, b]);
            }
        }
        let mut jpeg_bytes = Vec::new();
        let encoder = Encoder::new(&mut jpeg_bytes, 90);
        encoder.encode(&rgb, w, h, ColorType::Rgb).unwrap();

        let comp = compress_jpeg_lepton(&jpeg_bytes).unwrap();
        let dec = decompress_jpeg_lepton(&comp, jpeg_bytes.len()).unwrap();
        assert_eq!(
            dec, jpeg_bytes,
            "JPEG reconstruction must be 100% bit-exact"
        );
        assert!(
            comp.len() < jpeg_bytes.len(),
            "Lepton ({}) should shrink real JPEG ({})",
            comp.len(),
            jpeg_bytes.len()
        );
    }

    #[test]
    fn embedded_jpeg_inside_pdf_recompresses_bit_exact() {
        let make_jpg = |seed: u32| {
            let mut rgb = Vec::with_capacity(256 * 256 * 3);
            let mut rng = seed;
            for y in 0..256u16 {
                for x in 0..256u16 {
                    rng = rng.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    let grain = ((rng >> 26) as i32) - 32;
                    rgb.push((((x as i32 + y as i32) / 2 + grain).clamp(0, 255)) as u8);
                    rgb.push((((y as i32 * 2) / 3 + grain).clamp(0, 255)) as u8);
                    rgb.push((((255 - x as i32 / 2) + grain).clamp(0, 255)) as u8);
                }
            }
            let mut jpg = Vec::new();
            Encoder::new(&mut jpg, 90)
                .encode(&rgb, 256, 256, ColorType::Rgb)
                .unwrap();
            jpg
        };

        let jpg1 = make_jpg(0x1111_2222);
        let jpg2 = make_jpg(0x9999_AAAA);

        // Build a synthetic PDF wrapping 2 distinct embedded JPEG /DCTDecode image streams
        let mut pdf = Vec::new();
        pdf.extend_from_slice(b"%PDF-1.7\n1 0 obj << /Filter /DCTDecode >>\nstream\n");
        pdf.extend_from_slice(&jpg1);
        pdf.extend_from_slice(b"\nendstream\nendobj\n2 0 obj << /Filter /DCTDecode >>\nstream\n");
        pdf.extend_from_slice(&jpg2);
        pdf.extend_from_slice(b"\nendstream\nendobj\n%%EOF\n");

        let comp = compress_embedded_jpeg_zstd_with(&pdf, 6, |d, l| {
            zstd::bulk::compress(d, l).map_err(|e| CodecError::Encode(e.to_string()))
        })
        .unwrap();
        let dec = decompress_embedded_jpeg_zstd(&comp, pdf.len()).unwrap();
        assert_eq!(
            dec, pdf,
            "PDF with embedded JPEGs must reconstruct bit-identically"
        );
        let zstd_only = zstd::bulk::compress(&pdf, 6).unwrap();
        assert!(
            comp.len() < zstd_only.len(),
            "EmbeddedJpegZstd ({}) should beat raw Zstd ({}) on JPEG-heavy PDF",
            comp.len(),
            zstd_only.len()
        );
    }
}
