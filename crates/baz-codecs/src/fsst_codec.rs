//! Pure-Rust FSST (Fast Static Symbol Table) string column compressor/decompressor
//! backed by `fsst-rs`, with compact serialized symbol tables for WASM-compatible decoding.

#![forbid(unsafe_code)]

use crate::{CodecError, Result};
use fsst::{Compressor, Decompressor, Symbol};

/// Train an FSST symbol table on `strings` and encode all strings into a single
/// self-contained binary payload `[n_syms: u8][lens: n_syms][syms_u64: n_syms*8][row_count: u32][lengths + compressed]`.
pub fn compress_string_column_fsst(strings: &[&str]) -> Result<Vec<u8>> {
    let samples: Vec<&[u8]> = strings.iter().map(|s| s.as_bytes()).collect();
    let compressor = Compressor::train(&samples);

    let sym_table = compressor.symbol_table();
    let sym_lens = compressor.symbol_lengths();
    let n_syms = compressor.n_symbols().min(255);

    let mut out = Vec::with_capacity(1 + n_syms * 9 + 4 + strings.len() * 6);
    out.push(n_syms as u8);
    out.extend_from_slice(&sym_lens[..n_syms]);
    for sym in &sym_table[..n_syms] {
        out.extend_from_slice(&sym.to_u64().to_le_bytes());
    }
    out.extend_from_slice(&(strings.len() as u32).to_le_bytes());

    let compressed_rows = compressor.compress_bulk(&samples);
    for row in &compressed_rows {
        let len = row.len();
        if len > u32::MAX as usize {
            return Err(CodecError::Encode("FSST string too long".into()));
        }
        out.extend_from_slice(&(len as u32).to_le_bytes());
        out.extend_from_slice(row);
    }

    Ok(out)
}

/// Decode a self-contained FSST string column payload back into exact UTF-8 strings.
pub fn decompress_string_column_fsst(payload: &[u8], expected_rows: usize) -> Result<Vec<String>> {
    if payload.is_empty() {
        return Err(CodecError::Decode("empty FSST payload".into()));
    }
    let n_syms = payload[0] as usize;
    let header_end = 1 + n_syms + n_syms * 8 + 4;
    if payload.len() < header_end {
        return Err(CodecError::Decode("truncated FSST header".into()));
    }

    let mut lengths = [0u8; 255];
    lengths[..n_syms].copy_from_slice(&payload[1..1 + n_syms]);

    let mut symbols = [Symbol::ZERO; 255];
    let mut pos = 1 + n_syms;
    for sym in symbols.iter_mut().take(n_syms) {
        let raw_bytes: [u8; 8] = payload[pos..pos + 8].try_into().unwrap();
        *sym = Symbol::from_slice(&raw_bytes);
        pos += 8;
    }

    let row_count = u32::from_le_bytes(payload[pos..pos + 4].try_into().unwrap()) as usize;
    pos += 4;
    if row_count != expected_rows {
        return Err(CodecError::Decode(format!(
            "FSST row count mismatch: expected {expected_rows}, got {row_count}"
        )));
    }

    let remaining = payload.len().saturating_sub(pos);
    if row_count > remaining / 4 {
        return Err(CodecError::Decode(
            "FSST row count exceeds payload bounds".into(),
        ));
    }

    let decompressor = Decompressor::new(&symbols, &lengths);
    let mut out = Vec::with_capacity(row_count.min(65_536));
    for _ in 0..row_count {
        if pos.checked_add(4).is_none_or(|e| e > payload.len()) {
            return Err(CodecError::Decode("truncated FSST row length".into()));
        }
        let len = u32::from_le_bytes(payload[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        let end = pos
            .checked_add(len)
            .ok_or_else(|| CodecError::Decode("FSST row offset overflow".into()))?;
        if end > payload.len() {
            return Err(CodecError::Decode("truncated FSST row payload".into()));
        }
        let decoded = decompressor.decompress(&payload[pos..end]);
        pos = end;
        let s = String::from_utf8(decoded)
            .map_err(|_| CodecError::Decode("invalid UTF-8 in FSST decoded string".into()))?;
        out.push(s);
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fsst_string_column_roundtrip_and_shrinks() {
        let urls: Vec<String> = (0..1500)
            .map(|i| {
                format!(
                    "https://api.bestazip.dev/v2/telemetry/region-eu-west-{}/node-{:04}/metrics?fmt=json",
                    i % 8,
                    i
                )
            })
            .collect();
        let refs: Vec<&str> = urls.iter().map(String::as_str).collect();
        let raw_bytes: usize = refs.iter().map(|s| s.len()).sum();

        let comp = compress_string_column_fsst(&refs).unwrap();
        let dec = decompress_string_column_fsst(&comp, refs.len()).unwrap();
        assert_eq!(dec, urls);
        assert!(
            comp.len() * 2 < raw_bytes,
            "FSST ({}) should compress repetitive URLs ({}) by >2x",
            comp.len(),
            raw_bytes
        );
    }
}
