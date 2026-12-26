//! Reversible bit-exact columnar compressor for NDJSON (newline-delimited JSON) and structured logs.
//!
//! Extracts the exact JSON key/separator skeleton once and splits flat object field values
//! into homogeneous columns compressed via `pco` (numbers), `DictPco` (enums/low-cardinality),
//! `fsst-rs` (structured strings/URLs/messages), and Zstd.

#![forbid(unsafe_code)]

use crate::columnar::{decode_column_with, encode_column, FlatColumn, SliceReader};
use crate::{zstd_decompress_pure_rust, CodecError, CompressionProfile, Result};
use pco::ChunkConfig;

const MIN_LINES: usize = 16;
const MAX_FIELDS: usize = 128;

/// Tokenize a single flat JSON object line into `(skeleton_parts, field_values)` so that
/// concatenating `skeleton[0] + val[0] + skeleton[1] + val[1] + ... + skeleton[K]`
/// reproduces the EXACT original line byte-for-byte.
fn split_flat_json_line(line: &str) -> Option<(Vec<&str>, Vec<&str>)> {
    let b = line.as_bytes();
    let n = b.len();
    if n < 5 || b[0] != b'{' || b[n - 1] != b'}' {
        return None;
    }

    let mut skeleton: Vec<&str> = Vec::new();
    let mut values: Vec<&str> = Vec::new();

    let mut pos = 1usize;
    let mut skel_start = 0usize;

    loop {
        // Skip whitespace before key
        while pos < n && b[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= n || b[pos] != b'"' {
            return None;
        }
        // Scan key string
        pos += 1;
        while pos < n && b[pos] != b'"' {
            if b[pos] == b'\\' {
                pos += 2;
            } else {
                pos += 1;
            }
        }
        if pos >= n {
            return None;
        }
        pos += 1; // closing quote of key

        // Skip whitespace + colon + whitespace
        while pos < n && b[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= n || b[pos] != b':' {
            return None;
        }
        pos += 1;
        while pos < n && b[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= n {
            return None;
        }

        // Value starts here!
        let (val_start, val_end, next_pos) = if b[pos] == b'"' {
            // Keep quotes inside skeleton so string column stores raw inner content
            let inner_start = pos + 1;
            let mut p = inner_start;
            while p < n && b[p] != b'"' {
                if b[p] == b'\\' {
                    p += 2;
                } else {
                    p += 1;
                }
            }
            if p >= n {
                return None;
            }
            (inner_start, p, p)
        } else if b[pos] == b'{' || b[pos] == b'[' {
            // Scan balanced nested JSON object/array as an opaque raw column token
            let start = pos;
            let mut depth = 0usize;
            let mut in_str = false;
            let mut p = pos;
            while p < n {
                let ch = b[p];
                if in_str {
                    if ch == b'\\' {
                        p += 2;
                        continue;
                    } else if ch == b'"' {
                        in_str = false;
                    }
                } else {
                    match ch {
                        b'"' => in_str = true,
                        b'{' | b'[' => depth += 1,
                        b'}' | b']' => {
                            depth = depth.checked_sub(1)?;
                            if depth == 0 {
                                p += 1;
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                p += 1;
            }
            if depth != 0 || in_str {
                return None;
            }
            (start, p, p)
        } else {
            // Number, bool, or null primitive
            let start = pos;
            let mut p = pos;
            while p < n && b[p] != b',' && b[p] != b'}' && !b[p].is_ascii_whitespace() {
                p += 1;
            }
            if p == start {
                return None;
            }
            (start, p, p)
        };

        skeleton.push(&line[skel_start..val_start]);
        values.push(&line[val_start..val_end]);
        skel_start = next_pos;
        pos = next_pos;

        // If string value, advance past closing quote (now part of next skeleton segment)
        if pos < n && b[pos] == b'"' {
            pos += 1;
        }
        while pos < n && b[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= n {
            return None;
        }
        if b[pos] == b',' {
            pos += 1;
            if values.len() >= MAX_FIELDS {
                return None;
            }
            continue;
        }
        if b[pos] == b'}' && pos == n - 1 {
            skeleton.push(&line[skel_start..n]);
            break;
        }
        return None;
    }

    if values.is_empty() {
        return None;
    }
    Some((skeleton, values))
}

/// Attempt bit-exact columnar compression on an NDJSON / structured JSON log stream.
pub fn compress_ndjson_columnar_with<F>(
    raw: &[u8],
    profile: CompressionProfile,
    zstd_fn: F,
) -> Result<Vec<u8>>
where
    F: Fn(&[u8], i32) -> Result<Vec<u8>>,
{
    let text = std::str::from_utf8(raw).map_err(|_| CodecError::NotApplicable)?;
    if text.len() < 512 {
        return Err(CodecError::NotApplicable);
    }

    let crlf = text.contains("\r\n");
    let line_ending = if crlf { "\r\n" } else { "\n" };
    let trailing_nl = text.ends_with(line_ending);
    let body = if trailing_nl {
        &text[..text.len() - line_ending.len()]
    } else {
        text
    };

    let lines: Vec<&str> = body.split(line_ending).collect();
    if lines.len() < MIN_LINES {
        return Err(CodecError::NotApplicable);
    }
    if crlf && lines.iter().any(|l| l.contains('\n') || l.contains('\r')) {
        return Err(CodecError::NotApplicable);
    }
    if !crlf && lines.iter().any(|l| l.contains('\r')) {
        return Err(CodecError::NotApplicable);
    }

    let (template, first_vals) = split_flat_json_line(lines[0]).ok_or(CodecError::NotApplicable)?;
    let num_cols = first_vals.len();
    let num_rows = lines.len();

    let mut columns: Vec<Vec<&str>> = (0..num_cols)
        .map(|_| Vec::with_capacity(num_rows))
        .collect();
    for (c, v) in first_vals.into_iter().enumerate() {
        columns[c].push(v);
    }

    for &line in &lines[1..] {
        let (skel, vals) = split_flat_json_line(line).ok_or(CodecError::NotApplicable)?;
        if skel != template || vals.len() != num_cols {
            return Err(CodecError::NotApplicable);
        }
        for (c, v) in vals.into_iter().enumerate() {
            columns[c].push(v);
        }
    }

    // Wire format:
    // [flags: u8][num_cols: u16][num_rows: u32][skel_parts (num_cols + 1): (len: u32, bytes)][columns...]
    let mut out = Vec::with_capacity(raw.len() / 4);
    let flags = (u8::from(crlf)) | (u8::from(trailing_nl) << 1);
    out.push(flags);
    out.extend_from_slice(&(num_cols as u16).to_le_bytes());
    out.extend_from_slice(&(num_rows as u32).to_le_bytes());
    for part in &template {
        let pb = part.as_bytes();
        out.extend_from_slice(&(pb.len() as u32).to_le_bytes());
        out.extend_from_slice(pb);
    }

    let pco_cfg = ChunkConfig::default().with_compression_level(profile.pco_level());
    let zstd_lvl = profile.zstd_level();
    for col in &columns {
        encode_column(col, &pco_cfg, zstd_lvl, &zstd_fn, &mut out)?;
    }

    Ok(out)
}

/// Decompress a `ColumnarNdjson` payload back into exact original bytes (100% Pure Rust).
pub fn decompress_ndjson_columnar(comp: &[u8], expected_len: usize) -> Result<Vec<u8>> {
    decompress_ndjson_columnar_with(comp, expected_len, zstd_decompress_pure_rust)
}

/// Decompress a `ColumnarNdjson` payload using a caller-supplied Zstd decompressor (`libzstd` on desktop, `ruzstd` on WASM).
pub fn decompress_ndjson_columnar_with<F>(
    comp: &[u8],
    expected_len: usize,
    zstd_dec_fn: F,
) -> Result<Vec<u8>>
where
    F: Fn(&[u8], usize) -> Result<Vec<u8>>,
{
    let mut cur = SliceReader::new(comp);
    let flags = cur.read_u8()?;
    let crlf = (flags & 1) != 0;
    let trailing_nl = (flags & 2) != 0;
    let num_cols = cur.read_u16()? as usize;
    let num_rows = cur.read_u32()? as usize;
    if num_cols == 0 || num_cols > MAX_FIELDS {
        return Err(CodecError::Decode("invalid NDJSON column count".into()));
    }
    if num_rows > expected_len {
        return Err(CodecError::Decode(
            "NDJSON row count exceeds raw size".into(),
        ));
    }

    let mut skeleton: Vec<&[u8]> = Vec::with_capacity(num_cols + 1);
    for _ in 0..=num_cols {
        let len = cur.read_u32()? as usize;
        skeleton.push(cur.read_slice(len)?);
    }

    let mut decoded_cols: Vec<FlatColumn> = Vec::with_capacity(num_cols);
    for _ in 0..num_cols {
        decoded_cols.push(decode_column_with(&mut cur, num_rows, &zstd_dec_fn)?);
    }

    let line_ending: &[u8] = if crlf { b"\r\n" } else { b"\n" };
    let mut out = Vec::with_capacity(expected_len);
    for r in 0..num_rows {
        if r > 0 {
            out.extend_from_slice(line_ending);
        }
        for (c, col) in decoded_cols.iter().enumerate() {
            out.extend_from_slice(skeleton[c]);
            out.extend_from_slice(col.get(r));
        }
        out.extend_from_slice(skeleton[num_cols]);
    }
    if trailing_nl {
        out.extend_from_slice(line_ending);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_zstd(data: &[u8], lvl: i32) -> Result<Vec<u8>> {
        zstd::bulk::compress(data, lvl).map_err(|e| CodecError::Encode(e.to_string()))
    }

    #[test]
    fn ndjson_columnar_bit_exact_and_beats_zstd() {
        let mut ndjson = String::new();
        let levels = ["INFO", "INFO", "WARN", "INFO", "DEBUG"];
        let services = ["auth-api", "ingest-worker", "billing-svc", "edge-proxy"];
        for i in 0..3_000i64 {
            let ts = 1_740_000_000 + i * 3;
            let lvl = levels[(i as usize) % levels.len()];
            let svc = services[((i / 4) as usize) % services.len()];
            let lat = 12.50 + ((i % 80) as f64) * 0.25;
            let req = format!("req-eu-west-{:06}", i);
            ndjson.push_str(&format!(
                "{{\"ts\":{},\"level\":\"{}\",\"service\":\"{}\",\"latency_ms\":{:.2},\"request_id\":\"{}\"}}\n",
                ts, lvl, svc, lat, req
            ));
        }

        let raw = ndjson.as_bytes();
        let col_comp =
            compress_ndjson_columnar_with(raw, CompressionProfile::Balanced, test_zstd).unwrap();
        let zstd_comp = test_zstd(raw, CompressionProfile::Balanced.zstd_level()).unwrap();
        let dec = decompress_ndjson_columnar(&col_comp, raw.len()).unwrap();
        assert_eq!(dec, raw);
        assert!(
            col_comp.len() < zstd_comp.len(),
            "ColumnarNdjson ({}) should beat raw Zstd ({})",
            col_comp.len(),
            zstd_comp.len()
        );
    }

    #[test]
    fn ndjson_columnar_handles_nested_objects_and_arrays_bit_exact() {
        let mut ndjson = String::new();
        for i in 0..300i64 {
            ndjson.push_str(&format!(
                "{{\"ts\":{},\"tags\":[\"prod\",\"eu-{}\"],\"meta\":{{\"host\":\"node-{}\",\"ok\":true}},\"lat\":{:.2}}}\n",
                1_740_000_000 + i,
                i % 3,
                i % 8,
                3.50 + (i % 20) as f64 * 0.1
            ));
        }
        let raw = ndjson.as_bytes();
        let comp =
            compress_ndjson_columnar_with(raw, CompressionProfile::Balanced, test_zstd).unwrap();
        let dec = decompress_ndjson_columnar(&comp, raw.len()).unwrap();
        assert_eq!(dec, raw);
    }
}
