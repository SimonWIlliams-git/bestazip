//! 100% Pure-Rust WebAssembly decoder for BESTAZIP (`.baz`) archives.
//!
//! Zero C/C++ toolchains (`#![forbid(unsafe_code)]`), built for **O(1) Split-Fetch Streaming**:
//! browse and extract individual files from multi-GB `.baz` archives over HTTP `Range`
//! requests or local `File.slice()` with near-zero RAM (`RemoteArchive` + `inspect_range_bootstrap`)
//! by fetching ONLY:
//! - First 56 bytes (`ArchiveHeader` + optional `CryptoHeader`)
//! - Last 32 bytes (`ArchiveFooter`)
//! - Central Directory (a few KB)
//! - The exact chunk range(s) of the requested file!

#![forbid(unsafe_code)]

use baz_codecs::crypto::{
    chunk_aad, derive_key, open_directory_payload_v2, open_payload, SecretKey,
};
use baz_codecs::{decompress_chunk_pure_rust, zstd_decompress_pure_rust};
use baz_format::{
    sanitize_archive_path, ArchiveFooter, ArchiveHeader, CentralDirectory, ChunkEntry,
    CryptoHeader, FormatError,
};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::io::Cursor;
use wasm_bindgen::prelude::*;
use xxhash_rust::xxh3::xxh3_64;

/// Browser-safe RAM cap for single-file extraction in WASM32 (512 MiB).
const MAX_WASM_EXTRACT_BYTES: u64 = 512 * 1024 * 1024;
/// Browser-safe Argon2id KDF limits (prevents 32-bit WASM linear memory OOM / UI freeze DoS).
const MAX_WASM_ARGON2_M_KIB: u32 = 128 * 1024;
const MAX_WASM_ARGON2_T_COST: u32 = 8;
const MAX_WASM_ARGON2_P_COST: u32 = 4;

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write;
                let _ = write!(&mut out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

fn decode_verified_chunk(
    entry: &ChunkEntry,
    chunk_index: u32,
    stored: &[u8],
    dicts: &[Vec<u8>],
    crypto: Option<&(CryptoHeader, SecretKey)>,
) -> Result<Vec<u8>, String> {
    if xxh3_64(stored) != entry.comp_xxh3 {
        return Err(format!("chunk {chunk_index} XXH3 checksum mismatch"));
    }
    let comp: Cow<'_, [u8]> = if let Some((chdr, key)) = crypto {
        let nonce = chdr.derive_nonce(chunk_index as u64);
        let aad = chunk_aad(
            chunk_index,
            entry.raw_len,
            entry.codec as u8,
            entry.codec_param,
        );
        Cow::Owned(open_payload(key, &nonce, &aad, stored).map_err(|e| e.to_string())?)
    } else {
        Cow::Borrowed(stored)
    };
    let decoded =
        decompress_chunk_pure_rust(&comp, entry.raw_len, entry.codec, entry.codec_param, dicts)
            .map_err(|e| e.to_string())?;
    if *blake3::hash(&decoded).as_bytes() != entry.blake3 {
        return Err(format!("chunk {chunk_index} BLAKE3 integrity mismatch"));
    }
    Ok(decoded)
}

fn format_files_json(dir: &CentralDirectory) -> String {
    let mut json = String::from("[");
    for (i, f) in dir.files.iter().enumerate() {
        if i > 0 {
            json.push(',');
        }
        // Compute unique compressed bytes required to fetch this file on-demand
        let mut seen = HashSet::new();
        let mut fetch_bytes = 0u64;
        for sp in &f.spans {
            if seen.insert(sp.chunk_index) {
                if let Some(c) = dir.chunks.get(sp.chunk_index as usize) {
                    fetch_bytes += c.comp_len as u64;
                }
            }
        }
        json.push_str(&format!(
            "{{\"path\":\"{}\",\"size\":{},\"is_dir\":{},\"chunks\":{},\"fetch_bytes\":{}}}",
            json_escape(&f.path),
            f.raw_size,
            f.is_dir(),
            seen.len(),
            fetch_bytes
        ));
    }
    json.push(']');
    json
}

/// Inspect the first `12..=56` bytes and last `32` bytes of a `.baz` archive (fetched via HTTP Range)
/// and return a JSON bootstrap descriptor with `dir_offset`, `dir_comp_len`, `encrypted`, etc.
#[wasm_bindgen]
pub fn inspect_range_bootstrap(
    head_bytes: &[u8],
    footer_bytes: &[u8],
    total_archive_len: Option<f64>,
) -> Result<String, JsValue> {
    let total_len = total_archive_len.map(|v| v as u64);
    inspect_range_bootstrap_internal(head_bytes, footer_bytes, total_len)
        .map_err(|e| JsValue::from_str(&e))
}

fn inspect_range_bootstrap_internal(
    head_bytes: &[u8],
    footer_bytes: &[u8],
    total_archive_len: Option<u64>,
) -> Result<String, String> {
    let mut cur = Cursor::new(head_bytes);
    let header = ArchiveHeader::read_from(&mut cur).map_err(|e| e.to_string())?;
    let footer = ArchiveFooter::from_bytes(
        footer_bytes,
        header.payload_start_offset(),
        total_archive_len,
    )
    .map_err(|e| e.to_string())?;
    Ok(format!(
        "{{\"version\":{},\"encrypted\":{},\"has_dicts\":{},\"lossless_media\":{},\"dir_offset\":{},\"dir_comp_len\":{},\"dir_raw_len\":{},\"payload_start\":{}}}",
        header.version,
        header.is_encrypted(),
        header.has_dicts(),
        header.has_lossless_media(),
        footer.dir_offset,
        footer.dir_comp_len,
        footer.dir_raw_len,
        header.payload_start_offset()
    ))
}

/// Stateful handle for split-fetch O(1) browsing & extraction over HTTP Range Requests
/// or local `File.slice()` (keeps Argon2id key derived once and avoids loading archive payload into RAM).
#[wasm_bindgen]
pub struct RemoteArchive {
    header: ArchiveHeader,
    dir: CentralDirectory,
    crypto: Option<(CryptoHeader, SecretKey)>,
}

#[wasm_bindgen]
impl RemoteArchive {
    /// Construct a `RemoteArchive` from ONLY the head (`12..=56 B`), footer (`32 B`),
    /// and Central Directory bytes fetched via HTTP `Range` or `File.slice()`.
    #[wasm_bindgen(constructor)]
    pub fn open(
        head_bytes: &[u8],
        footer_bytes: &[u8],
        dir_stored: &[u8],
        password: Option<String>,
    ) -> Result<RemoteArchive, JsValue> {
        Self::open_internal(head_bytes, footer_bytes, dir_stored, password.as_deref())
            .map_err(|e| JsValue::from_str(&e))
    }

    pub fn is_encrypted(&self) -> bool {
        self.header.is_encrypted()
    }

    pub fn has_lossless_media(&self) -> bool {
        self.header.has_lossless_media()
    }

    pub fn chunks_count(&self) -> usize {
        self.dir.chunks.len()
    }

    pub fn dicts_count(&self) -> usize {
        self.dir.dicts.len()
    }

    /// List all entries as JSON `[{"path","size","is_dir","chunks","fetch_bytes"}, ...]`.
    pub fn list_files_json(&self) -> String {
        format_files_json(&self.dir)
    }

    /// Return the exact minimal HTTP byte ranges needed to fetch & verify `target_path`.
    /// JSON format: `{"path":"...","raw_size":123,"ranges":[{"chunk_index":0,"offset":12,"length":456}]}`.
    pub fn file_fetch_plan_json(&self, target_path: &str) -> Result<String, JsValue> {
        self.file_fetch_plan_internal(target_path)
            .map_err(|e| JsValue::from_str(&e))
    }

    /// Verify and decode `target_path` from the exact chunk payloads downloaded per `file_fetch_plan_json`.
    /// `chunk_indices` and `chunk_lengths` align 1:1 with slices packed consecutively inside `concat_chunk_bytes`.
    pub fn decode_file_from_chunks(
        &self,
        target_path: &str,
        chunk_indices: &[u32],
        chunk_lengths: &[u32],
        concat_chunk_bytes: &[u8],
    ) -> Result<Vec<u8>, JsValue> {
        self.decode_file_internal(
            target_path,
            chunk_indices,
            chunk_lengths,
            concat_chunk_bytes,
        )
        .map_err(|e| JsValue::from_str(&e))
    }
}

impl RemoteArchive {
    fn open_internal(
        head_bytes: &[u8],
        footer_bytes: &[u8],
        dir_stored: &[u8],
        password: Option<&str>,
    ) -> Result<Self, String> {
        let mut cur = Cursor::new(head_bytes);
        let header = ArchiveHeader::read_from(&mut cur).map_err(|e| e.to_string())?;
        let crypto = if header.is_encrypted() {
            let chdr = CryptoHeader::read_from(&mut cur).map_err(|e| e.to_string())?;
            if chdr.argon2_m_kib > MAX_WASM_ARGON2_M_KIB
                || chdr.argon2_t_cost > MAX_WASM_ARGON2_T_COST
                || chdr.argon2_p_cost > MAX_WASM_ARGON2_P_COST
            {
                return Err(format!(
                    "Argon2id KDF parameters ({} KiB, t={}, p={}) exceed safe WASM browser limits",
                    chdr.argon2_m_kib, chdr.argon2_t_cost, chdr.argon2_p_cost
                ));
            }
            let pw =
                password.ok_or_else(|| "archive is encrypted: password required".to_string())?;
            let key = derive_key(pw.as_bytes(), &chdr).map_err(|e| e.to_string())?;
            Some((chdr, key))
        } else {
            None
        };

        let footer = ArchiveFooter::from_bytes(footer_bytes, header.payload_start_offset(), None)
            .map_err(|e| e.to_string())?;
        if dir_stored.len() as u64 != footer.dir_comp_len {
            return Err(format!(
                "directory byte length mismatch: expected {}, got {}",
                footer.dir_comp_len,
                dir_stored.len()
            ));
        }
        if (xxh3_64(dir_stored) as u32) != footer.dir_xxh3 {
            return Err(FormatError::FooterChecksumMismatch.to_string());
        }

        let dir_comp = if let Some((ref chdr, ref key)) = crypto {
            open_directory_payload_v2(chdr, key, dir_stored, &header, footer.dir_offset)
                .map_err(|e| e.to_string())?
        } else {
            dir_stored.to_vec()
        };

        let dir_raw = zstd_decompress_pure_rust(&dir_comp, footer.dir_raw_len as usize)
            .map_err(|e| e.to_string())?;
        let dir = CentralDirectory::from_bytes_with_flags(&dir_raw, header.flags)
            .map_err(|e| e.to_string())?;

        let payload_start = header.payload_start_offset();
        for (idx, c) in dir.chunks.iter().enumerate() {
            let end = c
                .offset
                .checked_add(c.comp_len as u64)
                .ok_or_else(|| format!("chunk {idx} offset overflow"))?;
            if c.offset < payload_start || end > footer.dir_offset {
                return Err(format!(
                    "chunk {idx} range [{}..{}) outside archive payload [{}..{})",
                    c.offset, end, payload_start, footer.dir_offset
                ));
            }
        }

        Ok(Self {
            header,
            dir,
            crypto,
        })
    }

    fn file_fetch_plan_internal(&self, target_path: &str) -> Result<String, String> {
        let clean = sanitize_archive_path(target_path).map_err(|e| e.to_string())?;
        let file = self
            .dir
            .files
            .iter()
            .find(|f| f.path == clean)
            .ok_or_else(|| "file not found in archive".to_string())?;

        let mut seen = HashSet::new();
        let mut ranges_json = String::from("[");
        let mut first = true;
        for sp in &file.spans {
            if seen.insert(sp.chunk_index) {
                let entry = self
                    .dir
                    .chunks
                    .get(sp.chunk_index as usize)
                    .ok_or_else(|| format!("chunk index {} out of bounds", sp.chunk_index))?;
                if !first {
                    ranges_json.push(',');
                }
                first = false;
                ranges_json.push_str(&format!(
                    "{{\"chunk_index\":{},\"offset\":{},\"length\":{}}}",
                    sp.chunk_index, entry.offset, entry.comp_len
                ));
            }
        }
        ranges_json.push(']');

        Ok(format!(
            "{{\"path\":\"{}\",\"raw_size\":{},\"ranges\":{}}}",
            json_escape(&file.path),
            file.raw_size,
            ranges_json
        ))
    }

    fn decode_file_internal(
        &self,
        target_path: &str,
        chunk_indices: &[u32],
        chunk_lengths: &[u32],
        concat_chunk_bytes: &[u8],
    ) -> Result<Vec<u8>, String> {
        if chunk_indices.len() != chunk_lengths.len() {
            return Err("chunk_indices and chunk_lengths must have equal length".to_string());
        }
        let clean = sanitize_archive_path(target_path).map_err(|e| e.to_string())?;
        let file = self
            .dir
            .files
            .iter()
            .find(|f| f.path == clean)
            .ok_or_else(|| "file not found in archive".to_string())?;

        // Decode every provided chunk once, verifying XXH3, AEAD, and BLAKE3
        let mut decoded_chunks: HashMap<u32, Vec<u8>> = HashMap::with_capacity(chunk_indices.len());
        let mut cursor = 0usize;
        for (&ci, &clen) in chunk_indices.iter().zip(chunk_lengths.iter()) {
            let end = cursor
                .checked_add(clen as usize)
                .ok_or_else(|| "concatenated chunk buffer overflow".to_string())?;
            let stored = concat_chunk_bytes
                .get(cursor..end)
                .ok_or_else(|| "concatenated chunk buffer truncated".to_string())?;
            cursor = end;

            let entry = self
                .dir
                .chunks
                .get(ci as usize)
                .ok_or_else(|| format!("chunk index {ci} out of bounds"))?;
            let raw =
                decode_verified_chunk(entry, ci, stored, &self.dir.dicts, self.crypto.as_ref())?;
            decoded_chunks.insert(ci, raw);
        }

        if file.raw_size > MAX_WASM_EXTRACT_BYTES {
            return Err(format!(
                "file '{}' size {} exceeds WASM browser extraction limit ({} bytes)",
                file.path, file.raw_size, MAX_WASM_EXTRACT_BYTES
            ));
        }

        // Reassemble file spans and verify full file BLAKE3
        let mut out = Vec::with_capacity(file.raw_size as usize);
        for span in &file.spans {
            let raw_chunk = decoded_chunks
                .get(&span.chunk_index)
                .ok_or_else(|| format!("missing fetched chunk {}", span.chunk_index))?;
            let s = span.slice_offset as usize;
            let e = s
                .checked_add(span.slice_len as usize)
                .ok_or_else(|| "span bounds overflow".to_string())?;
            let slice = raw_chunk
                .get(s..e)
                .ok_or_else(|| "span slice out of chunk bounds".to_string())?;
            out.extend_from_slice(slice);
        }

        if *blake3::hash(&out).as_bytes() != file.blake3 {
            return Err("file BLAKE3 integrity mismatch".to_string());
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use baz_engine::{pack, PackOptions};
    use std::fs;

    #[test]
    fn split_fetch_http_range_simulation_plain_and_encrypted() {
        for password in [None, Some("wasm-range-secret".to_string())] {
            let tag = if password.is_some() { "enc" } else { "plain" };
            let tmp =
                std::env::temp_dir().join(format!("baz_wasm_range_{tag}_{}", std::process::id()));
            let _ = fs::remove_dir_all(&tmp);
            let src = tmp.join("site");
            fs::create_dir_all(&src).unwrap();

            // Several small files + one 2.6 MiB multi-chunk binary (FastCDC!)
            for i in 0..10 {
                fs::write(
                    src.join(format!("note_{i:02}.txt")),
                    format!("Hello from BESTAZIP WASM Range test #{i}!\n").repeat(30),
                )
                .unwrap();
            }
            let mut big = vec![0u8; 2_600_000];
            let mut rng: u64 = 0x1122_3344_5566_7788;
            for chunk in big.chunks_mut(8) {
                rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
                chunk.copy_from_slice(&rng.to_le_bytes());
            }
            fs::write(src.join("big.bin"), &big).unwrap();

            let archive_path = tmp.join("remote.baz");
            pack(
                &src,
                &archive_path,
                &PackOptions {
                    password: password.clone(),
                    ..Default::default()
                },
            )
            .unwrap();
            let raw_archive = fs::read(&archive_path).unwrap();
            let total_len = raw_archive.len() as u64;

            // Simulate HTTP Range 1: first 56 bytes + last 32 bytes ONLY!
            let head = &raw_archive[..raw_archive.len().min(56)];
            let footer = &raw_archive[raw_archive.len() - 32..];
            let boot_json =
                inspect_range_bootstrap_internal(head, footer, Some(total_len)).unwrap();
            assert!(boot_json.contains(if password.is_some() {
                "\"encrypted\":true"
            } else {
                "\"encrypted\":false"
            }));

            // Extract dir_offset and dir_comp_len from footer (just like JS JSON.parse)
            let parsed_footer = ArchiveFooter::from_bytes(
                footer,
                if password.is_some() { 56 } else { 12 },
                Some(total_len),
            )
            .unwrap();
            let dir_start = parsed_footer.dir_offset as usize;
            let dir_end = dir_start + parsed_footer.dir_comp_len as usize;
            let dir_slice = &raw_archive[dir_start..dir_end];

            // Verify we fetched < 1% of the archive to list ALL files!
            let bootstrap_bytes = head.len() + footer.len() + dir_slice.len();
            assert!(
                bootstrap_bytes < raw_archive.len() / 100,
                "bootstrap ({bootstrap_bytes} B) should be <1% of archive ({} B)!",
                raw_archive.len()
            );

            // Simulate HTTP Range 2: open RemoteArchive from ONLY head + footer + dir_slice
            if password.is_some() {
                assert!(RemoteArchive::open_internal(head, footer, dir_slice, None).is_err());
                assert!(
                    RemoteArchive::open_internal(head, footer, dir_slice, Some("wrong")).is_err()
                );
            }
            let remote =
                RemoteArchive::open_internal(head, footer, dir_slice, password.as_deref()).unwrap();
            let list_json = remote.list_files_json();
            assert!(list_json.contains("\"note_05.txt\""));
            assert!(list_json.contains("\"big.bin\""));

            // Simulate HTTP Range 3: extract ONLY `note_05.txt` by fetching ONLY its single chunk!
            let plan_json = remote.file_fetch_plan_internal("note_05.txt").unwrap();
            assert!(plan_json.contains("\"path\":\"note_05.txt\""));
            let file_entry = remote
                .dir
                .files
                .iter()
                .find(|f| f.path == "note_05.txt")
                .unwrap();
            let ci = file_entry.spans[0].chunk_index;
            let chunk_meta = &remote.dir.chunks[ci as usize];
            let c_bytes = &raw_archive[chunk_meta.offset as usize
                ..(chunk_meta.offset as usize + chunk_meta.comp_len as usize)];
            let extracted_note = remote
                .decode_file_internal("note_05.txt", &[ci], &[chunk_meta.comp_len], c_bytes)
                .unwrap();
            assert_eq!(extracted_note, fs::read(src.join("note_05.txt")).unwrap());

            // Also test multi-chunk FastCDC extraction (`big.bin`) via split-fetch!
            let big_entry = remote
                .dir
                .files
                .iter()
                .find(|f| f.path == "big.bin")
                .unwrap();
            assert!(
                big_entry.spans.len() >= 4,
                "big.bin should span multiple FastCDC chunks"
            );
            let mut seen = HashSet::new();
            let mut idxs = Vec::new();
            let mut lens = Vec::new();
            let mut concat = Vec::new();
            for sp in &big_entry.spans {
                if seen.insert(sp.chunk_index) {
                    let cm = &remote.dir.chunks[sp.chunk_index as usize];
                    idxs.push(sp.chunk_index);
                    lens.push(cm.comp_len);
                    concat.extend_from_slice(
                        &raw_archive
                            [cm.offset as usize..(cm.offset as usize + cm.comp_len as usize)],
                    );
                }
            }
            let extracted_big = remote
                .decode_file_internal("big.bin", &idxs, &lens, &concat)
                .unwrap();
            assert_eq!(extracted_big, big);

            let _ = fs::remove_dir_all(&tmp);
        }
    }
}
