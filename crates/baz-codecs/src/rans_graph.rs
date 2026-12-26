//! Pure-Rust Universal rANS Mini-Graph Codec (`CodecId::RansGraph`) powered by `ryg-rans-rs` + `wide` SIMD.
//!
//! Evaluates lightweight reversible pre-transforms (raw, byte-delta, shuffle2+delta,
//! shuffle4+delta) paired with an **8-way interleaved 12-bit rANS engine** (`wide::u32x8`
//! AVX2/NEON/WASM SIMD128 state advance + 16 KiB L1-resident single-LUT decoder)
//! while remaining 100% `#![forbid(unsafe_code)]` and backward-compatible with legacy 1-way streams.

#![forbid(unsafe_code)]

use crate::{transforms, CodecError, Result};
use ryg_rans_rs::byte::{
    rans_byte_dec_advance_symbol, rans_byte_dec_get, rans_byte_dec_init, rans_byte_dec_renorm,
    rans_byte_enc_flush, rans_byte_enc_put_symbol, BackwardByteWriter, ByteReader,
    RansByteDecSymbol, RansByteEncSymbol, RansByteState, RANS_BYTE_L,
};
use wide::u32x8;

const SCALE_BITS: u32 = 12;
const SCALE_TOTAL: u32 = 1 << SCALE_BITS; // 4096
const SCALE_MASK: u32 = SCALE_TOTAL - 1;

const GRAPH_RAW: u8 = 0;
const GRAPH_DELTA: u8 = 1;
const GRAPH_SHUFFLE2_DELTA: u8 = 2;
const GRAPH_SHUFFLE4_DELTA: u8 = 3;
/// High bit on `graph_id` marks an 8-way SIMD interleaved rANS bitstream (backward-compatible with 1-way).
const FLAG_INTERLEAVED_8WAY: u8 = 0x80;
const INTERLEAVE_LANES: usize = 8;

fn delta_encode(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut prev = 0u8;
    for &b in data {
        out.push(b.wrapping_sub(prev));
        prev = b;
    }
    out
}

fn delta_decode(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut prev = 0u8;
    for &d in data {
        let b = prev.wrapping_add(d);
        out.push(b);
        prev = b;
    }
    out
}

/// Normalize 256 raw symbol counts into exact `SCALE_TOTAL = 4096` frequencies,
/// ensuring every symbol with count > 0 gets frequency >= 1.
fn normalize_frequencies(data: &[u8]) -> [u16; 256] {
    let mut raw_counts = [0u64; 256];
    for &b in data {
        raw_counts[b as usize] += 1;
    }
    let total_len = data.len() as u64;
    let mut freqs = [0u16; 256];
    if total_len == 0 {
        return freqs;
    }

    let mut sum: u32 = 0;
    let mut max_sym = 0usize;
    let mut max_count = 0u64;
    for i in 0..256 {
        let c = raw_counts[i];
        if c > 0 {
            if c > max_count {
                max_count = c;
                max_sym = i;
            }
            let scaled = ((c * SCALE_TOTAL as u64) / total_len).max(1) as u32;
            freqs[i] = scaled as u16;
            sum += scaled;
        }
    }

    // Adjust sum to equal exactly SCALE_TOTAL
    while sum < SCALE_TOTAL {
        freqs[max_sym] += 1;
        sum += 1;
    }
    while sum > SCALE_TOTAL {
        // Reduce from the largest frequency > 1
        let mut best_idx = max_sym;
        let mut best_val = 0u16;
        for (i, &f) in freqs.iter().enumerate() {
            if f > 1 && f > best_val {
                best_val = f;
                best_idx = i;
            }
        }
        freqs[best_idx] -= 1;
        sum -= 1;
    }

    freqs
}

/// Encode `symbols` using 8 independent interleaved `RansByteState` lanes (breaks serial dependency
/// chain for superscalar CPU execution and feeds the `wide::u32x8` SIMD decoder).
fn encode_rans_8way(symbols: &[u8], esyms: &[RansByteEncSymbol; 256]) -> Result<Vec<u8>> {
    let max_size = symbols.len() * 2 + INTERLEAVE_LANES * 8 + 64;
    let mut buf = vec![0u8; max_size];
    let mut writer = BackwardByteWriter::new(&mut buf);

    let mut states = [RansByteState::new(); INTERLEAVE_LANES];
    let mut i = symbols.len();

    // Handle tail symbols so main loop runs full 8-symbol groups cleanly
    let rem = i % INTERLEAVE_LANES;
    for lane in (0..rem).rev() {
        i -= 1;
        rans_byte_enc_put_symbol(&mut states[lane], &mut writer, &esyms[symbols[i] as usize])
            .map_err(|e| CodecError::Encode(format!("rANS 8-way tail enc: {e:?}")))?;
    }

    // Main unrolled 8-way interleaved loop (encodes in reverse order: lane 7 down to 0)
    while i >= INTERLEAVE_LANES {
        i -= INTERLEAVE_LANES;
        let grp = &symbols[i..i + INTERLEAVE_LANES];
        for lane in (0..INTERLEAVE_LANES).rev() {
            rans_byte_enc_put_symbol(&mut states[lane], &mut writer, &esyms[grp[lane] as usize])
                .map_err(|e| CodecError::Encode(format!("rANS 8-way enc: {e:?}")))?;
        }
    }

    // Flush lanes in reverse order (7 down to 0) so forward decoder initializes lanes 0..7 in order
    for lane in (0..INTERLEAVE_LANES).rev() {
        rans_byte_enc_flush(&states[lane], &mut writer)
            .map_err(|e| CodecError::Encode(format!("rANS 8-way flush: {e:?}")))?;
    }

    Ok(writer.encoded().to_vec())
}

/// Decode an 8-way interleaved rANS stream using `wide::u32x8` SIMD state advance
/// and a single 16 KiB L1-cache-resident packed LUT (`[sym:8 | start:12 | freq:12]`).
fn decode_rans_8way(rans_bytes: &[u8], freqs: &[u16; 256], expected_len: usize) -> Result<Vec<u8>> {
    // Build single 16 KiB L1-resident LUT: packed u32 = (sym << 24) | (start << 12) | freq
    // Note: a single-symbol stream has freq == SCALE_TOTAL (4096 = 13 bits), which cannot fit in
    // the 12-bit packed field; handle it directly after validating the frequency total.
    let mut lut = [0u32; SCALE_TOTAL as usize];
    let mut cum = 0u32;
    let mut single_sym: Option<u8> = None;
    for (i, &f) in freqs.iter().enumerate() {
        let f_u32 = f as u32;
        if f_u32 > 0 {
            let end = cum + f_u32;
            if end > SCALE_TOTAL {
                return Err(CodecError::Decode("rANS frequency sum overflow".into()));
            }
            if f_u32 == SCALE_TOTAL {
                single_sym = Some(i as u8);
            } else {
                let packed = ((i as u32) << 24) | (cum << 12) | f_u32;
                lut[cum as usize..end as usize].fill(packed);
            }
            cum = end;
        }
    }
    if cum != SCALE_TOTAL {
        return Err(CodecError::Decode(format!(
            "rANS frequency total {} != {}",
            cum, SCALE_TOTAL
        )));
    }
    if let Some(sym) = single_sym {
        return Ok(vec![sym; expected_len]);
    }

    let mut reader = ByteReader::new(rans_bytes);
    let mut state_arr = [0u32; INTERLEAVE_LANES];
    for slot in &mut state_arr {
        *slot = rans_byte_dec_init(&mut reader)
            .map_err(|e| CodecError::Decode(format!("rANS 8-way init: {e:?}")))?
            .0;
    }

    let mut out = vec![0u8; expected_len];
    let full_groups = expected_len / INTERLEAVE_LANES;
    let mask_v = u32x8::splat(SCALE_MASK);

    for g in 0..full_groups {
        let st_v = u32x8::from_array(state_arr);
        let cf_v = st_v & mask_v;
        let cf_arr = cf_v.to_array();

        let p0 = lut[cf_arr[0] as usize];
        let p1 = lut[cf_arr[1] as usize];
        let p2 = lut[cf_arr[2] as usize];
        let p3 = lut[cf_arr[3] as usize];
        let p4 = lut[cf_arr[4] as usize];
        let p5 = lut[cf_arr[5] as usize];
        let p6 = lut[cf_arr[6] as usize];
        let p7 = lut[cf_arr[7] as usize];

        let base = g * INTERLEAVE_LANES;
        out[base] = (p0 >> 24) as u8;
        out[base + 1] = (p1 >> 24) as u8;
        out[base + 2] = (p2 >> 24) as u8;
        out[base + 3] = (p3 >> 24) as u8;
        out[base + 4] = (p4 >> 24) as u8;
        out[base + 5] = (p5 >> 24) as u8;
        out[base + 6] = (p6 >> 24) as u8;
        out[base + 7] = (p7 >> 24) as u8;

        let packed_v = u32x8::from_array([p0, p1, p2, p3, p4, p5, p6, p7]);
        let freq_v = packed_v & mask_v;
        let start_v = (packed_v >> 12u32) & mask_v;

        // Advance all 8 rANS states simultaneously in SIMD: freq * (state >> 12) + cf - start
        let next_v: u32x8 = freq_v * (st_v >> 12u32) + cf_v - start_v;
        state_arr = next_v.to_array();

        // Renormalize any lane below RANS_BYTE_L
        for slot in &mut state_arr {
            if *slot < RANS_BYTE_L {
                let mut rs = RansByteState(*slot);
                rans_byte_dec_renorm(&mut rs, &mut reader)
                    .map_err(|e| CodecError::Decode(format!("rANS 8-way renorm: {e:?}")))?;
                *slot = rs.0;
            }
        }
    }

    // Remaining 0..7 symbols
    let rem_start = full_groups * INTERLEAVE_LANES;
    for (lane, dst) in out[rem_start..].iter_mut().enumerate() {
        let st = state_arr[lane];
        let cf = st & SCALE_MASK;
        let p = lut[cf as usize];
        *dst = (p >> 24) as u8;
        let freq = p & SCALE_MASK;
        let start = (p >> 12) & SCALE_MASK;
        let mut rs = RansByteState(freq * (st >> SCALE_BITS) + cf - start);
        if rs.0 < RANS_BYTE_L {
            rans_byte_dec_renorm(&mut rs, &mut reader)
                .map_err(|e| CodecError::Decode(format!("rANS 8-way tail renorm: {e:?}")))?;
        }
        state_arr[lane] = rs.0;
    }

    Ok(out)
}

/// Legacy 1-way scalar rANS decoder (preserves 100% backward compatibility with pre-v0.9 archives).
fn decode_rans_1way(rans_bytes: &[u8], freqs: &[u16; 256], expected_len: usize) -> Result<Vec<u8>> {
    let mut cum2sym = vec![0u8; SCALE_TOTAL as usize];
    let mut dsyms = Vec::with_capacity(256);
    let mut cum = 0u32;
    for (i, &f) in freqs.iter().enumerate() {
        let f_u32 = f as u32;
        if f_u32 > 0 {
            let end = cum + f_u32;
            if end > SCALE_TOTAL {
                return Err(CodecError::Decode("rANS frequency sum overflow".into()));
            }
            cum2sym[cum as usize..end as usize].fill(i as u8);
            dsyms.push(
                RansByteDecSymbol::new(cum, f_u32)
                    .map_err(|e| CodecError::Decode(format!("rANS dec sym: {e:?}")))?,
            );
            cum = end;
        } else {
            dsyms.push(
                RansByteDecSymbol::new(0, 1)
                    .map_err(|e| CodecError::Decode(format!("rANS dummy dec: {e:?}")))?,
            );
        }
    }
    if cum != SCALE_TOTAL {
        return Err(CodecError::Decode(format!(
            "rANS frequency total {} != {}",
            cum, SCALE_TOTAL
        )));
    }

    let mut reader = ByteReader::new(rans_bytes);
    let mut state = rans_byte_dec_init(&mut reader)
        .map_err(|e| CodecError::Decode(format!("rANS 1-way init: {e:?}")))?;
    let mut out = vec![0u8; expected_len];
    for slot in &mut out {
        let cf = rans_byte_dec_get(&state, SCALE_BITS);
        let s = cum2sym[cf as usize] as usize;
        *slot = s as u8;
        rans_byte_dec_advance_symbol(&mut state, &mut reader, &dsyms[s], SCALE_BITS)
            .map_err(|e| CodecError::Decode(format!("rANS 1-way step: {e:?}")))?;
    }
    Ok(out)
}

fn rans_encode_stream(graph_id: u8, transformed: &[u8]) -> Result<Vec<u8>> {
    let freqs = normalize_frequencies(transformed);
    let dummy = RansByteEncSymbol::new(0, 1, SCALE_BITS)
        .map_err(|e| CodecError::Encode(format!("rANS dummy sym: {e:?}")))?;
    let mut esyms = [dummy; 256];
    let mut cum = 0u32;
    let mut active_syms: Vec<(u8, u16)> = Vec::new();
    for (i, &f) in freqs.iter().enumerate() {
        let f_u32 = f as u32;
        if f_u32 > 0 {
            active_syms.push((i as u8, f));
            esyms[i] = RansByteEncSymbol::new(cum, f_u32, SCALE_BITS)
                .map_err(|e| CodecError::Encode(format!("rANS enc sym: {e:?}")))?;
            cum += f_u32;
        }
    }

    // Use 8-way SIMD interleaved encoding for >= 64 bytes with >= 2 active symbols
    // (amortizes 32B initial states); tiny or single-symbol slices use compact 1-way encoding.
    let use_8way = transformed.len() >= 64 && active_syms.len() > 1;
    let wire_graph_id = if use_8way {
        graph_id | FLAG_INTERLEAVED_8WAY
    } else {
        graph_id
    };

    let rans_bytes = if transformed.is_empty() {
        Vec::new()
    } else if use_8way {
        encode_rans_8way(transformed, &esyms)?
    } else {
        let mut buf = vec![0u8; transformed.len() * 4 + 20];
        let mut writer = BackwardByteWriter::new(&mut buf);
        let mut state = RansByteState::new();
        for &sym in transformed.iter().rev() {
            rans_byte_enc_put_symbol(&mut state, &mut writer, &esyms[sym as usize])
                .map_err(|e| CodecError::Encode(format!("rANS 1-way enc: {e:?}")))?;
        }
        rans_byte_enc_flush(&state, &mut writer)
            .map_err(|e| CodecError::Encode(format!("rANS 1-way flush: {e:?}")))?;
        writer.encoded().to_vec()
    };

    // Wire format: [wire_graph_id: u8][active_count: u16][(sym: u8, freq: u16)*][rans_len: u32][rans_bytes]
    let mut out = Vec::with_capacity(7 + active_syms.len() * 3 + rans_bytes.len());
    out.push(wire_graph_id);
    out.extend_from_slice(&(active_syms.len() as u16).to_le_bytes());
    for (sym, freq) in active_syms {
        out.push(sym);
        out.extend_from_slice(&freq.to_le_bytes());
    }
    out.extend_from_slice(&(rans_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(&rans_bytes);
    Ok(out)
}

/// Encode a raw byte slice directly with 12-bit static rANS (no pre-transforms).
/// Decodable via [`decompress_rans_graph`].
pub fn rans_encode_raw(raw: &[u8]) -> Result<Vec<u8>> {
    rans_encode_stream(GRAPH_RAW, raw)
}

/// Encode a raw byte slice with compact bitmap+varint 12-bit static rANS
/// (8-way SIMD for >= 256 bytes, 1-way for smaller slices). Decodable via [`rans_decode_compact`].
pub(crate) fn rans_encode_compact(raw: &[u8]) -> Result<Vec<u8>> {
    if raw.is_empty() {
        return Ok(vec![0u8]);
    }
    let freqs = normalize_frequencies(raw);
    let dummy = RansByteEncSymbol::new(0, 1, SCALE_BITS)
        .map_err(|e| CodecError::Encode(format!("rANS dummy sym: {e:?}")))?;
    let mut esyms = [dummy; 256];
    let mut cum = 0u32;
    let mut active_count = 0usize;
    let mut max_sym = 0usize;
    for (i, &f) in freqs.iter().enumerate() {
        let f_u32 = f as u32;
        if f_u32 > 0 {
            active_count += 1;
            max_sym = i;
            esyms[i] = RansByteEncSymbol::new(cum, f_u32, SCALE_BITS)
                .map_err(|e| CodecError::Encode(format!("rANS enc sym: {e:?}")))?;
            cum += f_u32;
        }
    }

    // Single-symbol fast path: 2 bytes total!
    if active_count == 1 {
        return Ok(vec![0x02, max_sym as u8]);
    }

    let use_8way = raw.len() >= 256;
    let rans_bytes = if use_8way {
        encode_rans_8way(raw, &esyms)?
    } else {
        let mut buf = vec![0u8; raw.len() * 4 + 20];
        let mut writer = BackwardByteWriter::new(&mut buf);
        let mut state = RansByteState::new();
        for &sym in raw.iter().rev() {
            rans_byte_enc_put_symbol(&mut state, &mut writer, &esyms[sym as usize])
                .map_err(|e| CodecError::Encode(format!("rANS 1-way enc: {e:?}")))?;
        }
        rans_byte_enc_flush(&state, &mut writer)
            .map_err(|e| CodecError::Encode(format!("rANS 1-way flush: {e:?}")))?;
        writer.encoded().to_vec()
    };

    // Compact table wire format:
    // [flags: u8 (bit0 = 8way)][bitmap_bytes: u8 (1..=32)][bitmap][varint freq per set bit][rans_bytes]
    let bitmap_bytes = (max_sym / 8) + 1;
    let mut out = Vec::with_capacity(2 + bitmap_bytes + active_count * 2 + rans_bytes.len());
    out.push(if use_8way { 1 } else { 0 });
    out.push(bitmap_bytes as u8);
    let bm_start = out.len();
    out.resize(bm_start + bitmap_bytes, 0);
    for (i, &f) in freqs.iter().enumerate().take(bitmap_bytes * 8) {
        if f > 0 {
            out[bm_start + (i >> 3)] |= 1u8 << (i & 7);
        }
    }
    for &f in freqs.iter().take(bitmap_bytes * 8) {
        if f > 0 {
            if f < 128 {
                out.push(f as u8);
            } else {
                out.push(((f & 0x7F) as u8) | 0x80);
                out.push((f >> 7) as u8);
            }
        }
    }
    out.extend_from_slice(&rans_bytes);
    Ok(out)
}

/// Decode a compact bitmap+varint 12-bit rANS payload produced by [`rans_encode_compact`].
pub(crate) fn rans_decode_compact(comp: &[u8], expected_len: usize) -> Result<Vec<u8>> {
    if expected_len == 0 {
        return Ok(Vec::new());
    }
    if comp.is_empty() {
        return Err(CodecError::Decode("truncated compact rANS payload".into()));
    }
    let flags = comp[0];
    if flags == 0x02 {
        if comp.len() < 2 {
            return Err(CodecError::Decode("truncated single-symbol rANS".into()));
        }
        return Ok(vec![comp[1]; expected_len]);
    }
    let is_8way = (flags & 1) != 0;
    if comp.len() < 2 {
        return Err(CodecError::Decode("truncated compact rANS header".into()));
    }
    let bitmap_bytes = comp[1] as usize;
    if bitmap_bytes == 0 || bitmap_bytes > 32 || 2 + bitmap_bytes > comp.len() {
        return Err(CodecError::Decode(
            "invalid compact rANS bitmap length".into(),
        ));
    }
    let bitmap = &comp[2..2 + bitmap_bytes];
    let mut pos = 2 + bitmap_bytes;
    let mut freqs = [0u16; 256];
    for sym in 0..(bitmap_bytes * 8) {
        if (bitmap[sym >> 3] & (1u8 << (sym & 7))) != 0 {
            if pos >= comp.len() {
                return Err(CodecError::Decode("truncated compact rANS varint".into()));
            }
            let lo = comp[pos] as u16;
            pos += 1;
            let freq = if (lo & 0x80) == 0 {
                lo
            } else {
                if pos >= comp.len() {
                    return Err(CodecError::Decode(
                        "truncated compact rANS varint hi".into(),
                    ));
                }
                let hi = comp[pos] as u16;
                pos += 1;
                (lo & 0x7F) | (hi << 7)
            };
            freqs[sym] = freq;
        }
    }
    let rans_bytes = &comp[pos..];
    if is_8way {
        decode_rans_8way(rans_bytes, &freqs, expected_len)
    } else {
        decode_rans_1way(rans_bytes, &freqs, expected_len)
    }
}

/// Compress a chunk using the best mini-graph pipeline over `ryg-rans-rs`.
pub fn compress_rans_graph(raw: &[u8]) -> Result<Vec<u8>> {
    let mut best = rans_encode_stream(GRAPH_RAW, raw)?;

    if raw.len() >= 64 {
        let delta = delta_encode(raw);
        let cand_delta = rans_encode_stream(GRAPH_DELTA, &delta)?;
        if cand_delta.len() < best.len() {
            best = cand_delta;
        }

        let sh2 = delta_encode(&transforms::byte_shuffle(raw, 2));
        let cand_sh2 = rans_encode_stream(GRAPH_SHUFFLE2_DELTA, &sh2)?;
        if cand_sh2.len() < best.len() {
            best = cand_sh2;
        }

        let sh4 = delta_encode(&transforms::byte_shuffle(raw, 4));
        let cand_sh4 = rans_encode_stream(GRAPH_SHUFFLE4_DELTA, &sh4)?;
        if cand_sh4.len() < best.len() {
            best = cand_sh4;
        }
    }

    Ok(best)
}

/// Decompress a `CodecId::RansGraph` payload back into exact original bytes.
pub fn decompress_rans_graph(comp: &[u8], expected_len: usize) -> Result<Vec<u8>> {
    if comp.len() < 7 {
        return Err(CodecError::Decode("truncated rANS graph header".into()));
    }
    let wire_graph_id = comp[0];
    let is_8way = (wire_graph_id & FLAG_INTERLEAVED_8WAY) != 0;
    let graph_id = wire_graph_id & !FLAG_INTERLEAVED_8WAY;
    let active_count = u16::from_le_bytes([comp[1], comp[2]]) as usize;
    if active_count > 256 {
        return Err(CodecError::Decode("invalid rANS symbol count".into()));
    }
    let mut pos = 3usize;
    if pos + active_count * 3 + 4 > comp.len() {
        return Err(CodecError::Decode("truncated rANS frequency table".into()));
    }

    let mut freqs = [0u16; 256];
    for _ in 0..active_count {
        let sym = comp[pos] as usize;
        let freq = u16::from_le_bytes([comp[pos + 1], comp[pos + 2]]);
        freqs[sym] = freq;
        pos += 3;
    }

    let rans_len = u32::from_le_bytes(comp[pos..pos + 4].try_into().unwrap()) as usize;
    pos += 4;
    let rans_end = pos
        .checked_add(rans_len)
        .ok_or_else(|| CodecError::Decode("rANS length overflow".into()))?;
    if rans_end > comp.len() {
        return Err(CodecError::Decode("truncated rANS payload".into()));
    }
    let rans_bytes = &comp[pos..rans_end];

    let decoded_stream = if expected_len == 0 {
        Vec::new()
    } else if is_8way {
        decode_rans_8way(rans_bytes, &freqs, expected_len)?
    } else {
        decode_rans_1way(rans_bytes, &freqs, expected_len)?
    };

    let restored = match graph_id {
        GRAPH_RAW => decoded_stream,
        GRAPH_DELTA => delta_decode(&decoded_stream),
        GRAPH_SHUFFLE2_DELTA => transforms::byte_unshuffle(&delta_decode(&decoded_stream), 2),
        GRAPH_SHUFFLE4_DELTA => transforms::byte_unshuffle(&delta_decode(&decoded_stream), 4),
        other => {
            return Err(CodecError::Decode(format!(
                "unknown rANS graph transform id: {other}"
            )));
        }
    };

    if restored.len() != expected_len {
        return Err(CodecError::LengthMismatch {
            expected: expected_len,
            actual: restored.len(),
        });
    }
    Ok(restored)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rans_graph_roundtrip_and_compresses_ramp() {
        let mut ramp = Vec::with_capacity(8192);
        for i in 0..2048u32 {
            ramp.extend_from_slice(&(10_000u32 + i * 3).to_le_bytes());
        }
        let comp = compress_rans_graph(&ramp).unwrap();
        let dec = decompress_rans_graph(&comp, ramp.len()).unwrap();
        assert_eq!(dec, ramp);
        assert!(
            comp.len() * 4 < ramp.len(),
            "rANS graph ({}) should strongly compress 32-bit ramp ({})",
            comp.len(),
            ramp.len()
        );
    }
}
