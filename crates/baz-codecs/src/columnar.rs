//! Reversible bit-exact columnar compressor for CSV / TSV / semicolon-delimited text,
//! plus shared column-encoding primitives used by `ndjson`.
//!
//! Selects the optimal lossless codec per column:
//! - `PcoInt`: exact canonical `i64` column compressed with `pco`.
//! - `PcoFixedDecimal`: exact fixed-decimal numeric column scaled to `i64` and compressed with `pco`.
//! - `DictPco`: low-cardinality string column stored as deduplicated dictionary (Zstd) + `pco` `u32` indices.
//! - `FsstZstd` / `FsstRaw`: high-cardinality structured string column compressed with `fsst-rs` (+ Zstd).
//! - `RawZstd`: fallback string column joined and compressed with Zstd.

#![forbid(unsafe_code)]

use crate::fsst_codec::{compress_string_column_fsst, decompress_string_column_fsst};
use crate::{
    decompress_pco_bounded, zstd_decompress_pure_rust, CodecError, CompressionProfile, Result,
};
use baz_format::MAX_CHUNK_RAW_SIZE;
use pco::standalone::simple_compress;
use pco::ChunkConfig;
use std::collections::HashMap;

const COL_KIND_PCO_INT: u8 = 0;
const COL_KIND_PCO_FIXED_DEC: u8 = 1;
const COL_KIND_DICT_PCO: u8 = 2;
const COL_KIND_RAW_ZSTD: u8 = 3;
const COL_KIND_FSST_ZSTD: u8 = 4;
const COL_KIND_FSST_RAW: u8 = 5;

const MIN_ROWS: usize = 16;
const MAX_COLS: usize = 256;

/// Encode a single homogeneous column of strings using the smallest lossless codec.
pub(crate) fn encode_column<F>(
    col: &[&str],
    pco_cfg: &ChunkConfig,
    zstd_lvl: i32,
    zstd_fn: &F,
    out: &mut Vec<u8>,
) -> Result<()>
where
    F: Fn(&[u8], i32) -> Result<Vec<u8>>,
{
    if let Some(ints) = try_parse_exact_i64_col(col) {
        let comp =
            simple_compress(&ints, pco_cfg).map_err(|e| CodecError::Encode(e.to_string()))?;
        out.push(COL_KIND_PCO_INT);
        out.push(0);
        out.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        out.extend_from_slice(&comp);
        return Ok(());
    }

    if let Some((scale, scaled)) = try_parse_exact_fixed_decimal_col(col) {
        let comp =
            simple_compress(&scaled, pco_cfg).map_err(|e| CodecError::Encode(e.to_string()))?;
        out.push(COL_KIND_PCO_FIXED_DEC);
        out.push(scale);
        out.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        out.extend_from_slice(&comp);
        return Ok(());
    }

    if let Some(dict_payload) = try_encode_dict_pco_col(col, pco_cfg, zstd_lvl, zstd_fn)? {
        out.push(COL_KIND_DICT_PCO);
        out.push(0);
        out.extend_from_slice(&(dict_payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&dict_payload);
        return Ok(());
    }

    // Compete FSST (with & without Zstd) vs RawZstd on higher-cardinality string columns
    let raw_col = encode_length_prefixed_strings(col);
    let raw_zstd = zstd_fn(&raw_col, zstd_lvl)?;

    let mut best_kind = COL_KIND_RAW_ZSTD;
    let mut best_raw_len = raw_col.len() as u32;
    let mut best_payload = raw_zstd;

    if let Ok(fsst_bytes) = compress_string_column_fsst(col) {
        if fsst_bytes.len() + 4 < best_payload.len() + 8 {
            best_kind = COL_KIND_FSST_RAW;
            best_raw_len = fsst_bytes.len() as u32;
            best_payload = fsst_bytes.clone();
        }
        if let Ok(fsst_zstd) = zstd_fn(&fsst_bytes, zstd_lvl) {
            if fsst_zstd.len() < best_payload.len() {
                best_kind = COL_KIND_FSST_ZSTD;
                best_raw_len = fsst_bytes.len() as u32;
                best_payload = fsst_zstd;
            }
        }
    }

    out.push(best_kind);
    out.push(0);
    if best_kind == COL_KIND_FSST_RAW {
        out.extend_from_slice(&(best_payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&best_payload);
    } else {
        out.extend_from_slice(&best_raw_len.to_le_bytes());
        out.extend_from_slice(&(best_payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&best_payload);
    }
    Ok(())
}

/// Flat contiguous byte arena for decoded column cells (avoids millions of per-cell `String` heap allocations).
pub(crate) struct FlatColumn {
    data: Vec<u8>,
    /// Byte offsets into `data`: cell `r` is `&data[offsets[r]..offsets[r + 1]]`.
    offsets: Vec<u32>,
}

impl FlatColumn {
    fn with_capacity(num_rows: usize, bytes_hint: usize) -> Self {
        let mut offsets = Vec::with_capacity(num_rows.min(65_536) + 1);
        offsets.push(0);
        Self {
            data: Vec::with_capacity(bytes_hint.min(1024 * 1024)),
            offsets,
        }
    }

    #[inline]
    fn push_bytes(&mut self, bytes: &[u8]) {
        self.data.extend_from_slice(bytes);
        self.offsets.push(self.data.len() as u32);
    }

    #[inline]
    pub(crate) fn get(&self, row: usize) -> &[u8] {
        let start = self.offsets[row] as usize;
        let end = self.offsets[row + 1] as usize;
        &self.data[start..end]
    }
}

/// Write canonical decimal representation of `i64` directly into `buf` (zero heap allocations).
#[inline]
fn write_i64_ascii(v: i64, buf: &mut Vec<u8>) {
    if v == 0 {
        buf.push(b'0');
        return;
    }
    if v < 0 {
        buf.push(b'-');
    }
    let mut abs = v.unsigned_abs();
    let mut tmp = [0u8; 20];
    let mut i = 20;
    while abs > 0 {
        i -= 1;
        tmp[i] = b'0' + (abs % 10) as u8;
        abs /= 10;
    }
    buf.extend_from_slice(&tmp[i..]);
}

/// Write canonical fixed-decimal value directly into `buf` (zero heap allocations).
#[inline]
fn write_fixed_decimal_ascii(v: i64, div_u: u64, scale: usize, buf: &mut Vec<u8>) {
    if v < 0 {
        buf.push(b'-');
    }
    let abs = v.unsigned_abs();
    let mut int_part = abs / div_u;
    let mut frac_part = abs % div_u;

    if int_part == 0 {
        buf.push(b'0');
    } else {
        let mut tmp = [0u8; 20];
        let mut i = 20;
        while int_part > 0 {
            i -= 1;
            tmp[i] = b'0' + (int_part % 10) as u8;
            int_part /= 10;
        }
        buf.extend_from_slice(&tmp[i..]);
    }
    buf.push(b'.');
    let mut ftmp = [b'0'; 9];
    for idx in (0..scale).rev() {
        ftmp[idx] = b'0' + (frac_part % 10) as u8;
        frac_part /= 10;
    }
    buf.extend_from_slice(&ftmp[..scale]);
}

/// Decode a single column previously serialized by [`encode_column`] into a flat zero-String arena.
pub(crate) fn decode_column_with<F>(
    cur: &mut SliceReader<'_>,
    num_rows: usize,
    zstd_dec_fn: &F,
) -> Result<FlatColumn>
where
    F: Fn(&[u8], usize) -> Result<Vec<u8>>,
{
    let kind = cur.read_u8()?;
    let param = cur.read_u8()?;
    match kind {
        COL_KIND_PCO_INT => {
            let len = cur.read_u32()? as usize;
            let payload = cur.read_slice(len)?;
            let ints: Vec<i64> = decompress_pco_bounded(payload, num_rows)?;
            if ints.len() != num_rows {
                return Err(CodecError::Decode("columnar int row count mismatch".into()));
            }
            let mut col = FlatColumn::with_capacity(num_rows, num_rows.saturating_mul(10));
            for v in ints {
                write_i64_ascii(v, &mut col.data);
                col.offsets.push(col.data.len() as u32);
            }
            Ok(col)
        }
        COL_KIND_PCO_FIXED_DEC => {
            let scale = param as usize;
            if !(1..=9).contains(&scale) {
                return Err(CodecError::Decode("invalid fixed-decimal scale".into()));
            }
            let len = cur.read_u32()? as usize;
            let payload = cur.read_slice(len)?;
            let scaled: Vec<i64> = decompress_pco_bounded(payload, num_rows)?;
            if scaled.len() != num_rows {
                return Err(CodecError::Decode(
                    "columnar fixed-decimal row count mismatch".into(),
                ));
            }
            let div_u = 10u64.pow(scale as u32);
            let mut col = FlatColumn::with_capacity(num_rows, num_rows.saturating_mul(scale + 6));
            for v in scaled {
                write_fixed_decimal_ascii(v, div_u, scale, &mut col.data);
                col.offsets.push(col.data.len() as u32);
            }
            Ok(col)
        }
        COL_KIND_DICT_PCO => {
            let len = cur.read_u32()? as usize;
            let payload = cur.read_slice(len)?;
            decode_dict_pco_col_flat(payload, num_rows, zstd_dec_fn)
        }
        COL_KIND_RAW_ZSTD => {
            let raw_len = cur.read_u32()? as usize;
            if raw_len > MAX_CHUNK_RAW_SIZE as usize {
                return Err(CodecError::Decode("columnar raw_len exceeds cap".into()));
            }
            let comp_len = cur.read_u32()? as usize;
            let payload = cur.read_slice(comp_len)?;
            let raw_col = zstd_dec_fn(payload, raw_len)?;
            decode_length_prefixed_flat(&raw_col, num_rows)
        }
        COL_KIND_FSST_ZSTD => {
            let fsst_raw_len = cur.read_u32()? as usize;
            if fsst_raw_len > MAX_CHUNK_RAW_SIZE as usize {
                return Err(CodecError::Decode(
                    "columnar fsst_raw_len exceeds cap".into(),
                ));
            }
            let comp_len = cur.read_u32()? as usize;
            let payload = cur.read_slice(comp_len)?;
            let fsst_bytes = zstd_dec_fn(payload, fsst_raw_len)?;
            let strings = decompress_string_column_fsst(&fsst_bytes, num_rows)?;
            let total: usize = strings.iter().map(String::len).sum();
            let mut col = FlatColumn::with_capacity(num_rows, total);
            for s in strings {
                col.push_bytes(s.as_bytes());
            }
            Ok(col)
        }
        COL_KIND_FSST_RAW => {
            let len = cur.read_u32()? as usize;
            let payload = cur.read_slice(len)?;
            let strings = decompress_string_column_fsst(payload, num_rows)?;
            let total: usize = strings.iter().map(String::len).sum();
            let mut col = FlatColumn::with_capacity(num_rows, total);
            for s in strings {
                col.push_bytes(s.as_bytes());
            }
            Ok(col)
        }
        other => Err(CodecError::Decode(format!(
            "unknown columnar kind: {}",
            other
        ))),
    }
}

/// Split a single CSV/TSV line on `delim`, respecting RFC-4180 double-quoted fields,
/// appending cells into a reusable scratch `Vec` (zero per-line heap allocation).
/// Returns `false` if a quote remains unclosed at EOL (multiline quoted record).
fn split_csv_line_rfc4180_into<'a>(line: &'a str, delim: u8, cells: &mut Vec<&'a str>) -> bool {
    cells.clear();
    let bytes = line.as_bytes();
    let mut start = 0usize;
    let mut in_quotes = false;
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'"' {
            in_quotes = !in_quotes;
        } else if b == delim && !in_quotes {
            cells.push(&line[start..i]);
            start = i + 1;
        }
    }
    if in_quotes {
        return false;
    }
    cells.push(&line[start..]);
    true
}

fn count_csv_cells_rfc4180(line: &str, delim: u8) -> usize {
    let mut count = 1usize;
    let mut in_quotes = false;
    for &b in line.as_bytes() {
        if b == b'"' {
            in_quotes = !in_quotes;
        } else if b == delim && !in_quotes {
            count += 1;
        }
    }
    if in_quotes {
        0
    } else {
        count
    }
}

/// Attempt bit-exact columnar compression on a CSV/TSV byte slice (including RFC-4180 quoted cells).
/// Returns `CodecError::NotApplicable` if the input is not a clean rectangular table.
pub fn compress_csv_columnar_with<F>(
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
    if lines.len() < MIN_ROWS + 1 {
        return Err(CodecError::NotApplicable);
    }
    if crlf && lines.iter().any(|l| l.contains('\n') || l.contains('\r')) {
        return Err(CodecError::NotApplicable);
    }
    if !crlf && lines.iter().any(|l| l.contains('\r')) {
        return Err(CodecError::NotApplicable);
    }

    let header = lines[0];
    let delim = (*b",;\t")
        .into_iter()
        .max_by_key(|&d| count_csv_cells_rfc4180(header, d))
        .unwrap();
    let mut scratch_cells = Vec::new();
    if !split_csv_line_rfc4180_into(header, delim, &mut scratch_cells) {
        return Err(CodecError::NotApplicable);
    }
    let num_cols = scratch_cells.len();
    if !(2..=MAX_COLS).contains(&num_cols) {
        return Err(CodecError::NotApplicable);
    }

    let data_rows = &lines[1..];
    let num_rows = data_rows.len();
    let mut columns: Vec<Vec<&str>> = (0..num_cols)
        .map(|_| Vec::with_capacity(num_rows))
        .collect();

    for &line in data_rows {
        if !split_csv_line_rfc4180_into(line, delim, &mut scratch_cells)
            || scratch_cells.len() != num_cols
        {
            return Err(CodecError::NotApplicable);
        }
        for (c, &cell) in scratch_cells.iter().enumerate() {
            columns[c].push(cell);
        }
    }

    let mut out = Vec::with_capacity(raw.len() / 4);
    let flags = (u8::from(crlf)) | (u8::from(trailing_nl) << 1);
    out.push(flags);
    out.push(delim);
    out.extend_from_slice(&(num_cols as u16).to_le_bytes());
    out.extend_from_slice(&(num_rows as u32).to_le_bytes());
    let header_bytes = header.as_bytes();
    out.extend_from_slice(&(header_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(header_bytes);

    let pco_cfg = ChunkConfig::default().with_compression_level(profile.pco_level());
    let zstd_lvl = profile.zstd_level();

    for col in &columns {
        encode_column(col, &pco_cfg, zstd_lvl, &zstd_fn, &mut out)?;
    }

    Ok(out)
}

/// Decompress a `ColumnarCsv` payload back into exact original CSV bytes (100% Pure Rust).
pub fn decompress_csv_columnar(comp: &[u8], expected_len: usize) -> Result<Vec<u8>> {
    decompress_csv_columnar_with(comp, expected_len, zstd_decompress_pure_rust)
}

/// Decompress a `ColumnarCsv` payload using a caller-supplied Zstd decompressor (`libzstd` on desktop, `ruzstd` on WASM).
pub fn decompress_csv_columnar_with<F>(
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
    let delim = cur.read_u8()?;
    let num_cols = cur.read_u16()? as usize;
    let num_rows = cur.read_u32()? as usize;
    if num_cols == 0 || num_cols > MAX_COLS {
        return Err(CodecError::Decode("invalid CSV column count".into()));
    }
    if num_rows > expected_len {
        return Err(CodecError::Decode("CSV row count exceeds raw size".into()));
    }
    let header_len = cur.read_u32()? as usize;
    if header_len > expected_len {
        return Err(CodecError::Decode("CSV header exceeds raw size".into()));
    }
    let header_bytes = cur.read_slice(header_len)?;

    let mut decoded_cols: Vec<FlatColumn> = Vec::with_capacity(num_cols);
    for _ in 0..num_cols {
        decoded_cols.push(decode_column_with(&mut cur, num_rows, &zstd_dec_fn)?);
    }

    let line_ending: &[u8] = if crlf { b"\r\n" } else { b"\n" };
    let mut out = Vec::with_capacity(expected_len);
    out.extend_from_slice(header_bytes);
    for r in 0..num_rows {
        out.extend_from_slice(line_ending);
        for (c, col) in decoded_cols.iter().enumerate() {
            if c > 0 {
                out.push(delim);
            }
            out.extend_from_slice(col.get(r));
        }
    }
    if trailing_nl {
        out.extend_from_slice(line_ending);
    }
    Ok(out)
}

/// Zero-allocation check that `cell` is the exact canonical decimal string of an `i64`
/// (rejects leading `+`, leading zeros like `"007"`, `"-0"`, and whitespace).
#[inline]
fn is_canonical_i64_str(cell: &str) -> bool {
    let b = cell.as_bytes();
    if b.is_empty() {
        return false;
    }
    if b == b"0" {
        return true;
    }
    let digits = if b[0] == b'-' {
        if b.len() < 2 || b[1] == b'0' {
            return false;
        }
        &b[1..]
    } else {
        if b[0] == b'0' {
            return false;
        }
        b
    };
    digits.iter().all(|c| c.is_ascii_digit())
}

fn try_parse_exact_i64_col(col: &[&str]) -> Option<Vec<i64>> {
    let mut out = Vec::with_capacity(col.len());
    for &cell in col {
        if !is_canonical_i64_str(cell) {
            return None;
        }
        let v: i64 = cell.parse().ok()?;
        out.push(v);
    }
    Some(out)
}

fn try_parse_exact_fixed_decimal_col(col: &[&str]) -> Option<(u8, Vec<i64>)> {
    let first = col.first()?;
    let dot_idx = first.find('.')?;
    let scale = first.len() - dot_idx - 1;
    if !(1..=9).contains(&scale) {
        return None;
    }
    let mul = 10i64.pow(scale as u32);
    let mut out = Vec::with_capacity(col.len());
    for &cell in col {
        let neg = cell.starts_with('-');
        let unsigned = if neg { &cell[1..] } else { cell };
        let dot = unsigned.find('.')?;
        let int_str = &unsigned[..dot];
        let frac_str = &unsigned[dot + 1..];
        if frac_str.len() != scale || int_str.is_empty() {
            return None;
        }
        let int_b = int_str.as_bytes();
        // Reject leading zeros on integer part (e.g. "00.50") to ensure canonical round-trip
        if int_b.len() > 1 && int_b[0] == b'0' {
            return None;
        }
        if !int_b.iter().all(|b| b.is_ascii_digit())
            || !frac_str.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        let int_part: i64 = int_str.parse().ok()?;
        let frac_part: i64 = frac_str.parse().ok()?;
        let abs_val = int_part.checked_mul(mul)?.checked_add(frac_part)?;
        // Reject "-0.00" (negative zero would round-trip as "0.00")
        if neg && abs_val == 0 {
            return None;
        }
        let val = if neg { abs_val.checked_neg()? } else { abs_val };
        out.push(val);
    }
    Some((scale as u8, out))
}

fn try_encode_dict_pco_col<F>(
    col: &[&str],
    pco_cfg: &ChunkConfig,
    zstd_lvl: i32,
    zstd_fn: &F,
) -> Result<Option<Vec<u8>>>
where
    F: Fn(&[u8], i32) -> Result<Vec<u8>>,
{
    let mut map: HashMap<&str, u32> = HashMap::new();
    let mut dict: Vec<&str> = Vec::new();
    let mut indices: Vec<u32> = Vec::with_capacity(col.len());
    let max_unique = (col.len() / 3).clamp(16, 65_535);

    for &s in col {
        if let Some(&id) = map.get(s) {
            indices.push(id);
        } else {
            if dict.len() >= max_unique {
                return Ok(None);
            }
            let id = dict.len() as u32;
            dict.push(s);
            map.insert(s, id);
            indices.push(id);
        }
    }

    let dict_raw = encode_length_prefixed_strings(&dict);
    let dict_comp = zstd_fn(&dict_raw, zstd_lvl)?;
    let idx_comp =
        simple_compress(&indices, pco_cfg).map_err(|e| CodecError::Encode(e.to_string()))?;

    let mut payload = Vec::with_capacity(16 + dict_comp.len() + idx_comp.len());
    payload.extend_from_slice(&(dict.len() as u32).to_le_bytes());
    payload.extend_from_slice(&(dict_raw.len() as u32).to_le_bytes());
    payload.extend_from_slice(&(dict_comp.len() as u32).to_le_bytes());
    payload.extend_from_slice(&dict_comp);
    payload.extend_from_slice(&(idx_comp.len() as u32).to_le_bytes());
    payload.extend_from_slice(&idx_comp);
    Ok(Some(payload))
}

fn decode_dict_pco_col_flat<F>(
    payload: &[u8],
    num_rows: usize,
    zstd_dec_fn: &F,
) -> Result<FlatColumn>
where
    F: Fn(&[u8], usize) -> Result<Vec<u8>>,
{
    let mut cur = SliceReader::new(payload);
    let dict_count = cur.read_u32()? as usize;
    let dict_raw_len = cur.read_u32()? as usize;
    if dict_count > num_rows.max(1) || dict_raw_len > MAX_CHUNK_RAW_SIZE as usize {
        return Err(CodecError::Decode("CSV dict metadata exceeds cap".into()));
    }
    let dict_comp_len = cur.read_u32()? as usize;
    let dict_comp = cur.read_slice(dict_comp_len)?;
    let idx_comp_len = cur.read_u32()? as usize;
    let idx_comp = cur.read_slice(idx_comp_len)?;

    let dict_raw = zstd_dec_fn(dict_comp, dict_raw_len)?;
    let dict = decode_length_prefixed_flat(&dict_raw, dict_count)?;
    let indices: Vec<u32> = decompress_pco_bounded(idx_comp, num_rows)?;
    if indices.len() != num_rows {
        return Err(CodecError::Decode(
            "CSV dict index row count mismatch".into(),
        ));
    }
    let mut out = FlatColumn::with_capacity(num_rows, num_rows.saturating_mul(8));
    for idx in indices {
        let i = idx as usize;
        if i >= dict_count {
            return Err(CodecError::Decode("CSV dict index out of bounds".into()));
        }
        out.push_bytes(dict.get(i));
    }
    Ok(out)
}

pub(crate) fn encode_length_prefixed_strings(strings: &[&str]) -> Vec<u8> {
    let mut out = Vec::with_capacity(strings.len() * 8);
    for &s in strings {
        let b = s.as_bytes();
        out.extend_from_slice(&(b.len() as u32).to_le_bytes());
        out.extend_from_slice(b);
    }
    out
}

fn decode_length_prefixed_flat(data: &[u8], expected_count: usize) -> Result<FlatColumn> {
    let mut cur = SliceReader::new(data);
    let mut out = FlatColumn::with_capacity(expected_count, data.len());
    for _ in 0..expected_count {
        let len = cur.read_u32()? as usize;
        let bytes = cur.read_slice(len)?;
        if std::str::from_utf8(bytes).is_err() {
            return Err(CodecError::Decode("invalid UTF-8 in string column".into()));
        }
        out.push_bytes(bytes);
    }
    Ok(out)
}

pub(crate) struct SliceReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> SliceReader<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
    pub(crate) fn read_slice(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| CodecError::Decode("columnar cursor overflow".into()))?;
        if end > self.data.len() {
            return Err(CodecError::Decode(
                "unexpected EOF in columnar payload".into(),
            ));
        }
        let s = &self.data[self.pos..end];
        self.pos = end;
        Ok(s)
    }
    pub(crate) fn read_u8(&mut self) -> Result<u8> {
        Ok(self.read_slice(1)?[0])
    }
    pub(crate) fn read_u16(&mut self) -> Result<u16> {
        let s = self.read_slice(2)?;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }
    pub(crate) fn read_u32(&mut self) -> Result<u32> {
        let s = self.read_slice(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_zstd(data: &[u8], lvl: i32) -> Result<Vec<u8>> {
        zstd::bulk::compress(data, lvl).map_err(|e| CodecError::Encode(e.to_string()))
    }

    #[test]
    fn csv_columnar_bit_exact_with_fsst_and_beats_zstd() {
        let mut csv = String::from("timestamp,sensor_id,endpoint_url,temperature,pressure\n");
        let sensors = ["S-01", "S-02", "S-03", "S-04", "S-05"];
        for i in 0..4_000i64 {
            let ts = 1_700_000_000 + i * 5;
            let sensor = sensors[(i as usize) % sensors.len()];
            let url = format!("https://ingest.baz.io/v1/node-{:04}/sample-{}", i % 97, i);
            let temp = 21.50 + ((i % 40) as f64) * 0.05;
            let press = 1013.25 - ((i % 25) as f64) * 0.10;
            csv.push_str(&format!(
                "{},{},{},{:.2},{:.2}\n",
                ts, sensor, url, temp, press
            ));
        }

        let raw = csv.as_bytes();
        let col_comp =
            compress_csv_columnar_with(raw, CompressionProfile::Balanced, test_zstd).unwrap();
        let zstd_comp = test_zstd(raw, CompressionProfile::Balanced.zstd_level()).unwrap();
        let decoded = decompress_csv_columnar(&col_comp, raw.len()).unwrap();

        assert_eq!(decoded, raw);
        assert!(
            col_comp.len() < zstd_comp.len(),
            "ColumnarCsv ({}) should beat raw Zstd ({})",
            col_comp.len(),
            zstd_comp.len()
        );
    }

    #[test]
    fn csv_columnar_handles_rfc4180_quoted_commas_and_escaped_quotes() {
        let mut csv = String::from("\"id\",\"location\",\"note\",value\n");
        for i in 0..300i64 {
            csv.push_str(&format!(
                "{},\"Milano, IT\",\"Sensor \"\"A-{}\"\" ok\",{:.2}\n",
                10_000 + i,
                i % 5,
                19.50 + (i % 15) as f64 * 0.25
            ));
        }
        let raw = csv.as_bytes();
        let comp =
            compress_csv_columnar_with(raw, CompressionProfile::Balanced, test_zstd).unwrap();
        let dec = decompress_csv_columnar(&comp, raw.len()).unwrap();
        assert_eq!(dec, raw);
    }
}
