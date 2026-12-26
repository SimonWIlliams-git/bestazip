//! BESTAZIP (`baz`) core archive engine:
//! - Bounded-memory streaming `pack()` / `unpack()` / `verify()` / `export_zip()` (safe for multi-GB archives)
//! - Streaming `FastCDC` content-defined chunking + global `BLAKE3` deduplication
//! - STARLIT-lite grouping (by class, extension, similarity fingerprint, size) into Smart-Solid micro-blocks
//! - Automatic trained Zstd dictionaries (`CodecId::ZstdDict`) for collections of small homogeneous files
//! - Format-aware lossless codec routing:
//!   - `JpegLossless` (pure-Rust `lepton_jpeg` + optional `libjxl` `jbrd`)
//!   - `ColumnarCsv` (RFC-4180) & `ColumnarNdjson` (with nested JSON) via `pco` + `fsst-rs` + Dict+Pco + Zstd
//!   - `PcoNumeric`, `ByteShuffleZstd` (Byte & Bit-Shuffle), `RansGraph` (`ryg-rans-rs`)
//!   - `BcjX86Zstd` (x86-64 & ARM64)
//!   - `NeuralInt8` (`--ultra-neural` deterministic integer-only 8-model + Logistic Mixer + SSE + rANS)
//!   - `Zstd` & zero-copy `Store` bypass
//! - Sacred Bit-Exact Round-Trip Verifier with automatic safe fallback
//! - Optional AEAD encryption (`Argon2id` + `ChaCha20-Poly1305`) preserving O(1) random access
//! - Parallel multi-core compression/decompression (`rayon`) + `mtime` restoration + `.zip` export

#![forbid(unsafe_code)]

pub mod classifier;

use baz_codecs::crypto::{
    chunk_aad, derive_key, generate_crypto_header_with_profile, open_directory_payload_v2,
    open_payload, seal_directory_payload_v2, seal_payload,
};
pub use baz_codecs::crypto::{KdfProfile, SecretKey, Zeroizing};
#[cfg(feature = "jxl-encode")]
use baz_codecs::jpeg::JPEG_MODE_JXL_JBRD;
use baz_codecs::jpeg::JPEG_MODE_LEPTON;
use baz_codecs::lzma2_codec::{
    LZMA2_MODE_BCJ_ARM64, LZMA2_MODE_BCJ_X86, LZMA2_MODE_DELTA16_CH2, LZMA2_MODE_RAW,
};
use baz_codecs::png_codec;
pub use baz_codecs::CompressionProfile;
use baz_codecs::{
    decompress_chunk_pure_rust, zstd_decompress_pure_rust, CodecError, BCJ_ARCH_ARM64,
    BCJ_ARCH_X86, DELTA16_CH1_SHUFFLE2, DELTA16_CH2_SHUFFLE2, DELTA16_CH3_SHUFFLE2,
    DELTA8_CH3_SHUFFLE3, DELTA8_CH4_SHUFFLE4, PCO_TYPE_F32, PCO_TYPE_F64, PCO_TYPE_I16,
    PCO_TYPE_I32, PCO_TYPE_I64, PCO_TYPE_U16, SHUFFLE_BIT_16, SHUFFLE_BIT_32, SHUFFLE_BIT_64,
    SHUFFLE_BYTE_2, SHUFFLE_BYTE_4, SHUFFLE_BYTE_8,
};
use baz_codecs_native::{
    compress_chunk, decompress_chunk, train_zstd_dict, zstd_compress, zstd_decompress,
};
use baz_format::{
    sanitize_archive_path, ArchiveFooter, ArchiveHeader, CentralDirectory, ChunkEntry, ChunkSpan,
    CodecId, CryptoHeader, FileEntry, FormatError, FLAG_DIR_AAD_V2, FLAG_DIR_NONCE_PREFIX,
    FLAG_ENCRYPTED, FLAG_HAS_DICTS, FLAG_LOSSLESS_MEDIA, FORMAT_VERSION, MAX_CHUNK_RAW_SIZE,
    MODE_DEFAULT_DIR, MODE_DEFAULT_FILE,
};
use classifier::{
    classify_file, detect_exec_arch, is_high_entropy_chunk, numeric_stride_hint,
    similarity_fingerprint, ExecArch, FileClass,
};
use fastcdc::v2020::FastCDC;
use rayon::prelude::*;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, SyncSender};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use walkdir::WalkDir;
use xxhash_rust::xxh3::xxh3_64;

/// Files <= 2 MiB are candidates for Smart-Solid micro-block packing.
const SOLID_FILE_THRESHOLD: u64 = 2 * 1024 * 1024;
/// Target uncompressed size per Smart-Solid micro-block (4 MiB).
const SOLID_BLOCK_TARGET: usize = 4 * 1024 * 1024;
/// FastCDC chunking parameters for large files (32 KiB min / 128 KiB avg / 512 KiB max)
/// — fine-grained shift-resistant deduplication with large Zstd/BCJ compression windows.
const CDC_MIN: u32 = 32 * 1024;
const CDC_AVG: u32 = 128 * 1024;
const CDC_MAX: u32 = 512 * 1024;
/// Streaming read window for huge files (16 MiB) so multi-GB files never exhaust RAM.
const STREAM_FILE_WINDOW: usize = 16 * 1024 * 1024;
/// Target size per newline-aligned CSV/NDJSON row-group (4 MiB) for parallel streaming columnar coding.
const ROW_GROUP_TARGET: usize = 4 * 1024 * 1024;
/// Maximum raw bytes buffered per parallel compression/decompression wave (32 MiB).
/// With bounded producer-consumer pipelining (`sync_channel(1)`), peak buffered RAM stays <= ~96 MiB
/// while disk I/O + FastCDC runs concurrently with multi-core Rayon compression + writing.
const STREAM_BATCH_BYTES: usize = 32 * 1024 * 1024;

/// Default safety cap for single-file in-RAM extraction (`extract_single`): 512 MiB.
pub const DEFAULT_MAX_SINGLE_EXTRACT_BYTES: u64 = 512 * 1024 * 1024;
/// Anti-dedup-bomb guard: reject archives expanding past 1 GiB at >1000x ratio unless overridden.
const DEDUP_BOMB_MIN_BYTES: u64 = 1024 * 1024 * 1024;
const DEDUP_BOMB_MAX_RATIO: u64 = 1000;

#[derive(Debug, Error)]
pub enum EngineError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("format error: {0}")]
    Format(#[from] FormatError),
    #[error("codec error: {0}")]
    Codec(#[from] CodecError),
    #[error("zip export error: {0}")]
    Zip(#[from] zip::result::ZipError),
    #[error("archive is encrypted; please provide --password")]
    PasswordRequired,
    #[error("integrity mismatch for '{path}': expected BLAKE3 {expected}, got {actual}")]
    IntegrityMismatch {
        path: String,
        expected: String,
        actual: String,
    },
    #[error("chunk {index} compressed checksum mismatch")]
    ChunkChecksumMismatch { index: u32 },
    #[error("file not found in archive: {0}")]
    FileNotFound(String),
}

pub type Result<T> = std::result::Result<T, EngineError>;

#[derive(Debug, Clone)]
pub struct PackOptions {
    pub profile: CompressionProfile,
    /// Verify every specialized transform round-trip against BLAKE3 (enabled by default).
    pub verify_transforms: bool,
    /// Enable Phase 3 `--ultra-neural` deterministic integer-only neural + logistic mixer + SSE + rANS.
    pub ultra_neural: bool,
    /// Opt-in pixel-exact lossless media recompression (e.g. PNG -> Sub-Green + adaptive prediction + Zstd).
    /// Disabled by default so archives remain 100% bit-exact on original files.
    pub lossless_media: bool,
    /// Optional password for Argon2id + ChaCha20-Poly1305 AEAD archive encryption.
    pub password: Option<String>,
    /// Glob patterns to exclude (matched against relative POSIX path and filename, e.g. `*.mp4`, `target/**`).
    pub exclude: Vec<String>,
    /// Skip files that cannot be opened/read (e.g. Windows sharing violation / locked files) instead of aborting.
    pub skip_locked: bool,
    /// Force full `BLAKE3` content hashing of every file in `append` instead of using the fast `(size, mtime)` stat-cache.
    pub strict_hash: bool,
    /// Argon2id KDF strength when creating encrypted archives (`Standard`: 16 MiB WASM-friendly, `Strong`: 64 MiB OWASP desktop).
    pub kdf_profile: KdfProfile,
    /// When `true`, `append` opens the existing archive using 100% Pure-Rust safe decoding (zero C/C++ FFI).
    pub safe_decode: bool,
}

impl Default for PackOptions {
    fn default() -> Self {
        Self {
            profile: CompressionProfile::Balanced,
            verify_transforms: true,
            ultra_neural: false,
            lossless_media: false,
            password: None,
            exclude: Vec::new(),
            skip_locked: false,
            strict_hash: false,
            kdf_profile: KdfProfile::Standard,
            safe_decode: false,
        }
    }
}

/// Options controlling archive inspection, extraction, verification, and export.
#[derive(Debug, Clone, Default)]
pub struct DecodeOptions {
    /// Optional password for AEAD-encrypted archives.
    pub password: Option<String>,
    /// When `true`, forces 100% Pure-Rust `#![forbid(unsafe_code)]` decoding (`ruzstd`, zero C/C++ FFI)
    /// for maximum defense-in-depth when opening untrusted archives from external sources.
    pub safe_decode: bool,
    /// Optional explicit cap on extracted bytes (overrides default anti-zip-bomb / 512 MiB RAM guard).
    pub max_extract_bytes: Option<u64>,
}

impl DecodeOptions {
    pub fn new(password: Option<String>, safe_decode: bool) -> Self {
        Self {
            password,
            safe_decode,
            max_extract_bytes: None,
        }
    }

    pub fn from_password(password: Option<&str>) -> Self {
        Self {
            password: password.map(ToOwned::to_owned),
            safe_decode: false,
            max_extract_bytes: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct PackStats {
    pub files_count: usize,
    pub total_raw_bytes: u64,
    pub archive_bytes: u64,
    pub unique_chunks: usize,
    pub dedup_saved_bytes: u64,
    pub trained_dicts: usize,
    pub encrypted: bool,
    pub lossless_media: bool,
    pub skipped_files: Vec<String>,
    pub codec_counts: HashMap<CodecId, usize>,
}

#[derive(Debug, Clone)]
pub struct ArchiveInfo {
    pub files_count: usize,
    pub chunks_count: usize,
    pub dicts_count: usize,
    pub encrypted: bool,
    pub lossless_media: bool,
    pub total_raw_bytes: u64,
    pub total_unique_raw_bytes: u64,
    pub total_comp_chunk_bytes: u64,
    pub archive_bytes: u64,
    pub codec_breakdown: HashMap<CodecId, (usize, u64, u64)>, // (count, raw, comp)
}

#[derive(Debug, Clone)]
pub struct AppendStats {
    pub added_files: usize,
    pub updated_files: usize,
    pub unchanged_files: usize,
    pub total_files_in_archive: usize,
    pub new_chunks_written: usize,
    pub total_chunks_in_archive: usize,
    pub dedup_saved_bytes: u64,
    pub old_archive_bytes: u64,
    pub new_archive_bytes: u64,
    pub encrypted: bool,
    pub skipped_files: Vec<String>,
    pub codec_counts: HashMap<CodecId, usize>,
}

#[derive(Debug, Clone)]
pub struct DiffReport {
    pub added: Vec<String>,
    pub modified: Vec<String>,
    pub removed: Vec<String>,
    pub unchanged: usize,
    pub added_bytes: u64,
    pub modified_bytes: u64,
    pub unchanged_bytes: u64,
    pub skipped_files: Vec<String>,
}

struct InputFile {
    disk_path: PathBuf,
    archive_path: String,
    raw_size: u64,
    mtime_unix: u64,
    mode: u32,
    class: FileClass,
    ext: String,
    stride_hint: Option<u8>,
    exec_arch: ExecArch,
    similarity: u32,
    /// Full file bytes already read during 8 KiB classification for tiny files (eliminates 2nd `File::open`).
    cached_small_data: Option<Vec<u8>>,
}

struct EmptyDir {
    path: String,
    mtime_unix: u64,
}

struct PendingChunk {
    raw: Vec<u8>,
    blake3: [u8; 32],
    class: FileClass,
    ext: String,
    stride_hint: Option<u8>,
    exec_arch: ExecArch,
    dict_id: Option<u8>,
}

struct CompressedChunk {
    blake3: [u8; 32],
    raw_len: u32,
    codec: CodecId,
    codec_param: u8,
    comp: Vec<u8>,
}

struct OpenedArchive {
    header: ArchiveHeader,
    crypto: Option<(CryptoHeader, SecretKey)>,
    dir: CentralDirectory,
    archive_bytes: u64,
    safe_decode: bool,
}

/// Background consumer state owned by the dedicated async compression/writer thread.
struct WriterWorkerState {
    writer: BufWriter<File>,
    cursor_offset: u64,
    chunk_entries: Vec<ChunkEntry>,
    codec_counts: HashMap<CodecId, usize>,
    crypto_state: Option<(CryptoHeader, SecretKey)>,
    dicts: Vec<Vec<u8>>,
    used_any_dict: bool,
    used_lossless_media: bool,
    /// Tracks chunks whose canonical reconstructed byte representation changed (e.g. `PngPixelLossless`),
    /// mapping `chunk_index -> (new_raw_len, new_blake3)` so `FileEntry` stays 100% BLAKE3-consistent.
    transformed_chunks: HashMap<u32, (u32, [u8; 32])>,
}

impl WriterWorkerState {
    fn process_batch(&mut self, batch: Vec<PendingChunk>, opts: &PackOptions) -> Result<()> {
        if batch.is_empty() {
            return Ok(());
        }
        let dicts = &self.dicts;
        let base_idx = self.chunk_entries.len() as u32;
        let crypto_ref = self.crypto_state.as_ref();

        struct PreparedChunk {
            chunk_idx: u32,
            blake3: [u8; 32],
            raw_len: u32,
            codec: CodecId,
            codec_param: u8,
            stored_payload: Vec<u8>,
            comp_xxh3: u64,
        }

        // Compress, AEAD-seal (if encrypted), and compute XXH3 in parallel across all CPU cores!
        let prepared: Vec<PreparedChunk> = batch
            .into_par_iter()
            .enumerate()
            .map(|(local_i, c)| {
                let comp_chunk = compress_smart_chunk(c, opts, dicts)?;
                let chunk_idx = base_idx + local_i as u32;
                let stored_payload = if let Some((chdr, key)) = crypto_ref {
                    let nonce = chdr.derive_nonce(chunk_idx as u64);
                    let aad = chunk_aad(
                        chunk_idx,
                        comp_chunk.raw_len,
                        comp_chunk.codec as u8,
                        comp_chunk.codec_param,
                    );
                    seal_payload(key, &nonce, &aad, &comp_chunk.comp)?
                } else {
                    comp_chunk.comp
                };
                let comp_xxh3 = xxh3_64(&stored_payload);
                Ok(PreparedChunk {
                    chunk_idx,
                    blake3: comp_chunk.blake3,
                    raw_len: comp_chunk.raw_len,
                    codec: comp_chunk.codec,
                    codec_param: comp_chunk.codec_param,
                    stored_payload,
                    comp_xxh3,
                })
            })
            .collect::<Result<Vec<_>>>()?;

        for p in prepared {
            if p.codec == CodecId::ZstdDict {
                self.used_any_dict = true;
            }
            if p.codec == CodecId::PngPixelLossless {
                self.used_lossless_media = true;
                self.transformed_chunks
                    .insert(p.chunk_idx, (p.raw_len, p.blake3));
            }
            self.writer.write_all(&p.stored_payload)?;
            *self.codec_counts.entry(p.codec).or_insert(0) += 1;
            let comp_len = p.stored_payload.len() as u32;
            self.chunk_entries.push(ChunkEntry {
                blake3: p.blake3,
                offset: self.cursor_offset,
                comp_len,
                raw_len: p.raw_len,
                codec: p.codec,
                codec_param: p.codec_param,
                comp_xxh3: p.comp_xxh3,
            });
            self.cursor_offset += comp_len as u64;
        }
        Ok(())
    }
}

/// Asynchronous 2-stage Producer-Consumer streaming archive writer (`#![forbid(unsafe_code)]`):
/// - Producer thread reads files from disk + runs FastCDC + BLAKE3 deduplication.
/// - Consumer background thread runs Rayon multi-core compression + AEAD + XXH3 + 1 MiB buffered writes
///   concurrently over a bounded `sync_channel(1)` so disk I/O and CPU overlap with bounded RAM!
struct StreamingArchiveWriter {
    batch: Vec<PendingChunk>,
    batch_bytes: usize,
    next_chunk_index: u32,
    written_header_flags: u16,
    tx: Option<SyncSender<Vec<PendingChunk>>>,
    worker: Option<JoinHandle<Result<WriterWorkerState>>>,
}

impl Drop for StreamingArchiveWriter {
    fn drop(&mut self) {
        // Ensure clean worker shutdown on early error returns
        self.tx.take();
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

impl StreamingArchiveWriter {
    fn spawn_worker(
        mut state: WriterWorkerState,
        opts: PackOptions,
    ) -> (
        SyncSender<Vec<PendingChunk>>,
        JoinHandle<Result<WriterWorkerState>>,
    ) {
        let (tx, rx) = mpsc::sync_channel::<Vec<PendingChunk>>(1);
        let handle = thread::spawn(move || -> Result<WriterWorkerState> {
            while let Ok(batch) = rx.recv() {
                state.process_batch(batch, &opts)?;
            }
            Ok(state)
        });
        (tx, handle)
    }

    fn new(
        output: &Path,
        crypto_state: Option<(CryptoHeader, SecretKey)>,
        dicts: Vec<Vec<u8>>,
        opts: &PackOptions,
    ) -> Result<Self> {
        if let Some(parent) = output.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let out_file = File::create(output)?;
        let mut writer = BufWriter::with_capacity(1024 * 1024, out_file);

        // Write placeholder header (updated cleanly at finalize if dynamic flags change)
        let initial_flags = if crypto_state.is_some() {
            FLAG_ENCRYPTED | FLAG_DIR_NONCE_PREFIX | FLAG_DIR_AAD_V2
        } else {
            0
        };
        ArchiveHeader::with_flags(initial_flags).write_to(&mut writer)?;
        let mut cursor_offset = baz_format::HEADER_SIZE as u64;

        if let Some((ref chdr, _)) = crypto_state {
            chdr.write_to(&mut writer)?;
            cursor_offset += baz_format::CRYPTO_HEADER_SIZE as u64;
        }

        let state = WriterWorkerState {
            writer,
            cursor_offset,
            chunk_entries: Vec::new(),
            codec_counts: HashMap::new(),
            crypto_state,
            dicts,
            used_any_dict: false,
            used_lossless_media: false,
            transformed_chunks: HashMap::new(),
        };
        let (tx, worker) = Self::spawn_worker(state, opts.clone());

        Ok(Self {
            batch: Vec::new(),
            batch_bytes: 0,
            next_chunk_index: 0,
            written_header_flags: initial_flags,
            tx: Some(tx),
            worker: Some(worker),
        })
    }

    /// Crash-safe incremental append: appends new chunks strictly AFTER the existing EOF
    /// (`opened.archive_bytes`) so the previous Central Directory + Footer are NEVER overwritten
    /// while new data is being written!
    fn for_append(archive_path: &Path, opened: OpenedArchive, opts: &PackOptions) -> Result<Self> {
        let mut out_file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(archive_path)?;
        let append_offset = opened.archive_bytes;
        out_file.seek(SeekFrom::Start(append_offset))?;
        let writer = BufWriter::with_capacity(1024 * 1024, out_file);
        let next_chunk_index = opened.dir.chunks.len() as u32;
        let written_header_flags = opened.header.flags;

        let state = WriterWorkerState {
            writer,
            cursor_offset: append_offset,
            chunk_entries: opened.dir.chunks,
            codec_counts: HashMap::new(),
            crypto_state: opened.crypto,
            dicts: opened.dir.dicts,
            used_any_dict: opened.header.has_dicts(),
            used_lossless_media: opened.header.has_lossless_media(),
            transformed_chunks: HashMap::new(),
        };
        let (tx, worker) = Self::spawn_worker(state, opts.clone());

        Ok(Self {
            batch: Vec::new(),
            batch_bytes: 0,
            next_chunk_index,
            written_header_flags,
            tx: Some(tx),
            worker: Some(worker),
        })
    }

    fn reserve_next_index(&self) -> u32 {
        self.next_chunk_index
    }

    fn push_chunk(&mut self, chunk: PendingChunk) -> Result<u32> {
        let idx = self.next_chunk_index;
        self.next_chunk_index += 1;
        self.batch_bytes += chunk.raw.len();
        self.batch.push(chunk);
        if self.batch_bytes >= STREAM_BATCH_BYTES {
            self.dispatch_batch()?;
        }
        Ok(idx)
    }

    fn dispatch_batch(&mut self) -> Result<()> {
        if self.batch.is_empty() {
            return Ok(());
        }
        let batch = std::mem::take(&mut self.batch);
        self.batch_bytes = 0;
        if let Some(ref tx) = self.tx {
            if tx.send(batch).is_err() {
                // Worker exited early with an error; join it to propagate the real EngineError!
                self.tx.take();
                if let Some(handle) = self.worker.take() {
                    let res = handle
                        .join()
                        .map_err(|_| std::io::Error::other("compression worker panicked"))?;
                    res?;
                }
            }
        }
        Ok(())
    }

    fn finalize(
        mut self,
        mut file_entries: Vec<FileEntry>,
        total_raw_bytes: u64,
        dedup_saved_bytes: u64,
        skipped_files: Vec<String>,
        opts: &PackOptions,
    ) -> Result<PackStats> {
        self.dispatch_batch()?;
        // Drop sender to signal clean EOF to background compressor/writer thread
        self.tx.take();
        let mut state = self
            .worker
            .take()
            .ok_or_else(|| std::io::Error::other("compression worker missing"))?
            .join()
            .map_err(|_| std::io::Error::other("compression worker panicked"))??;

        if !state.used_any_dict {
            state.dicts.clear();
        }

        // Update FileEntry metadata for opt-in pixel-exact transformed chunks (e.g. PngPixelLossless)
        if !state.transformed_chunks.is_empty() {
            for f in &mut file_entries {
                if f.spans.len() == 1 && f.spans[0].slice_offset == 0 {
                    if let Some(&(new_raw_len, new_blake3)) =
                        state.transformed_chunks.get(&f.spans[0].chunk_index)
                    {
                        f.raw_size = new_raw_len as u64;
                        f.blake3 = new_blake3;
                        f.spans[0].slice_len = new_raw_len;
                    }
                }
            }
        }

        let mut flags = 0u16;
        if state.crypto_state.is_some() {
            flags |= FLAG_ENCRYPTED | FLAG_DIR_NONCE_PREFIX | FLAG_DIR_AAD_V2;
        }
        if !state.dicts.is_empty() {
            flags |= FLAG_HAS_DICTS;
        }
        if state.used_lossless_media {
            flags |= FLAG_LOSSLESS_MEDIA;
        }

        file_entries.sort_by(|a, b| a.path.cmp(&b.path));
        let files_count = file_entries.len();
        let trained_dicts = state.dicts.len();
        let unique_chunks = state.chunk_entries.len();

        let dir = CentralDirectory {
            chunks: state.chunk_entries,
            files: file_entries,
            dicts: state.dicts,
        };
        let dir_offset = state.cursor_offset;
        let dir_raw = dir.to_bytes_with_flags(flags)?;
        let dir_comp_plain = zstd_compress(&dir_raw, opts.profile.zstd_level())?;
        let dir_stored = if let Some((_, ref key)) = state.crypto_state {
            seal_directory_payload_v2(key, &dir_comp_plain, FORMAT_VERSION, flags, dir_offset)?
        } else {
            dir_comp_plain
        };
        let dir_xxh3 = xxh3_64(&dir_stored) as u32;
        state.writer.write_all(&dir_stored)?;

        let footer = ArchiveFooter {
            dir_offset,
            dir_comp_len: dir_stored.len() as u64,
            dir_raw_len: dir_raw.len() as u32,
            dir_xxh3,
        };
        footer.write_to(&mut state.writer)?;
        state.writer.flush()?;

        let archive_bytes = dir_offset + dir_stored.len() as u64 + baz_format::FOOTER_SIZE as u64;

        let mut inner = state.writer.into_inner().map_err(|e| e.into_error())?;
        // Ensure exact EOF length (essential for in-place `append` if directory shrank)
        inner.set_len(archive_bytes)?;
        // Rewrite 12-byte header at offset 0 if header flags changed
        if flags != self.written_header_flags {
            inner.seek(SeekFrom::Start(0))?;
            ArchiveHeader::with_flags(flags).write_to(&mut inner)?;
        }
        inner.flush()?;

        Ok(PackStats {
            files_count,
            total_raw_bytes,
            archive_bytes,
            unique_chunks,
            dedup_saved_bytes,
            trained_dicts,
            encrypted: state.crypto_state.is_some(),
            lossless_media: state.used_lossless_media,
            skipped_files,
            codec_counts: state.codec_counts,
        })
    }
}

/// Optional progress callback `(processed_bytes, total_bytes)`.
pub type ProgressFn<'a> = &'a dyn Fn(u64, u64);

/// Pack a file or directory into a `.baz` archive using bounded-memory parallel streaming.
pub fn pack(input: &Path, output: &Path, opts: &PackOptions) -> Result<PackStats> {
    pack_with_progress(input, output, opts, None)
}

/// Pack a file or directory into a `.baz` archive with live byte-level progress reporting.
pub fn pack_with_progress(
    input: &Path,
    output: &Path,
    opts: &PackOptions,
    progress: Option<ProgressFn<'_>>,
) -> Result<PackStats> {
    let (stat_files, empty_dirs, mut skipped_files) =
        collect_stat_entries(input, &opts.exclude, opts.skip_locked)?;
    let classified_res: Vec<(String, Result<InputFile>)> = stat_files
        .into_par_iter()
        .map(|sf| {
            let ap = sf.archive_path.clone();
            let res = inspect_stat_file(sf);
            (ap, res)
        })
        .collect();
    let mut input_files = Vec::with_capacity(classified_res.len());
    for (ap, res) in classified_res {
        match res {
            Ok(f) => input_files.push(f),
            Err(EngineError::Io(ref e)) if opts.skip_locked && is_locked_or_access_error(e) => {
                skipped_files.push(ap);
            }
            Err(e) => return Err(e),
        }
    }

    let mut chunk_dedup: HashMap<[u8; 32], u32> = HashMap::new();
    let mut file_entries: Vec<FileEntry> = Vec::with_capacity(input_files.len() + empty_dirs.len());
    let mut total_raw_bytes: u64 = 0;
    let mut processed_bytes: u64 = 0;
    let mut dedup_saved_bytes: u64 = 0;

    // Preserve empty directories with POSIX directory mode bits
    for d in empty_dirs {
        file_entries.push(FileEntry {
            path: d.path,
            raw_size: 0,
            mtime_unix: d.mtime_unix,
            mode: MODE_DEFAULT_DIR,
            blake3: *blake3::hash(b"").as_bytes(),
            spans: Vec::new(),
        });
    }

    // Partition into Smart-Solid small files vs standalone/FastCDC files
    let mut solid_candidates: Vec<InputFile> = Vec::new();
    let mut direct_files: Vec<InputFile> = Vec::new();

    for f in input_files {
        total_raw_bytes += f.raw_size;
        let is_solid_eligible = f.raw_size > 0
            && f.raw_size <= SOLID_FILE_THRESHOLD
            && !matches!(
                f.class,
                FileClass::Incompressible
                    | FileClass::JpegImage
                    | FileClass::PngImage
                    | FileClass::RawImage
                    | FileClass::ContainerDoc
                    | FileClass::CsvTable
                    | FileClass::NdjsonLog
            );
        if is_solid_eligible {
            solid_candidates.push(f);
        } else {
            direct_files.push(f);
        }
    }

    // STARLIT-lite grouping: sort small files by (FileClass, extension, similarity, size)
    solid_candidates.sort_by(|a, b| {
        (a.class, &a.ext, a.similarity, a.raw_size, &a.archive_path).cmp(&(
            b.class,
            &b.ext,
            b.similarity,
            b.raw_size,
            &b.archive_path,
        ))
    });

    // Bounded Zstd dictionary training sample collection (at most 128 small TextCode files, <= 1 MiB).
    // In `Max` / `--ultra-neural`, only train a shared dictionary when text spans multiple 4 MiB solid
    // blocks (`> SOLID_BLOCK_TARGET`), avoiding dict/split bloat on compact text/code corpora!
    let mut dicts: Vec<Vec<u8>> = Vec::new();
    let total_small_text_bytes: u64 = solid_candidates
        .iter()
        .filter(|f| f.class == FileClass::TextCode)
        .map(|f| f.raw_size)
        .sum();
    let want_dict = if opts.profile == CompressionProfile::Max || opts.ultra_neural {
        total_small_text_bytes > SOLID_BLOCK_TARGET as u64
    } else {
        true
    };
    let mut text_samples: Vec<Vec<u8>> = Vec::new();
    let mut sample_bytes_total = 0usize;
    if want_dict {
        for f in &solid_candidates {
            if f.class == FileClass::TextCode
                && f.raw_size >= 64
                && f.raw_size <= 16 * 1024
                && text_samples.len() < 128
                && sample_bytes_total < 1024 * 1024
            {
                if let Some(ref cached) = f.cached_small_data {
                    sample_bytes_total += cached.len();
                    text_samples.push(cached.clone());
                } else if let Ok(data) = fs::read(&f.disk_path) {
                    sample_bytes_total += data.len();
                    text_samples.push(data);
                }
            }
        }
    }
    // Train a shared Zstd dictionary whenever we have many small homogeneous text files
    // spanning multiple micro-blocks (>= 16 files and >= 16 KiB samples)
    let text_dict_id: Option<u8> = if text_samples.len() >= 16 && sample_bytes_total >= 16 * 1024 {
        let dict_cap = (sample_bytes_total / 10).clamp(4096, 16 * 1024);
        if let Ok(trained) = train_zstd_dict(&text_samples, dict_cap) {
            dicts.push(trained);
            Some(0)
        } else {
            None
        }
    } else {
        None
    };
    drop(text_samples);

    // Optional AEAD Encryption setup (Argon2id + ChaCha20-Poly1305)
    let crypto_state = if let Some(ref pw) = opts.password {
        let hdr = generate_crypto_header_with_profile(opts.kdf_profile)?;
        let key = derive_key(pw.as_bytes(), &hdr)?;
        Some((hdr, key))
    } else {
        None
    };

    let mut stream_writer = StreamingArchiveWriter::new(output, crypto_state, dicts, opts)?;
    let mut small_file_dedup: HashMap<[u8; 32], ChunkSpan> = HashMap::new();

    {
        let ctx = PackStreamCtx {
            stream_writer: &mut stream_writer,
            chunk_dedup: &mut chunk_dedup,
            small_file_dedup: &mut small_file_dedup,
            file_entries: &mut file_entries,
            skipped_files: &mut skipped_files,
            total_raw_bytes: &mut total_raw_bytes,
            processed_bytes: &mut processed_bytes,
            dedup_saved_bytes: &mut dedup_saved_bytes,
            text_dict_id,
            total_small_text_bytes,
            opts,
            progress,
        };
        pack_files_into_writer(direct_files, solid_candidates, ctx)?;
    }

    stream_writer.finalize(
        file_entries,
        total_raw_bytes,
        dedup_saved_bytes,
        skipped_files,
        opts,
    )
}

/// Incrementally append new or modified files/directories into an existing `.baz` archive
/// with **zero recompression** of existing chunks and full cross-archive `BLAKE3` + `FastCDC` deduplication.
pub fn append(archive_path: &Path, input: &Path, opts: &PackOptions) -> Result<AppendStats> {
    append_with_progress(archive_path, input, opts, None)
}

/// Incrementally append new or modified files/directories into an existing `.baz` archive with live progress.
///
/// Uses an O(N) zero-read `(size, mtime)` stat-cache (with Git-style 2-second racy-clean guard)
/// by default so unchanged files on multi-GB folders skip disk I/O completely (100x-1000x faster).
/// Set `opts.strict_hash = true` to force full `BLAKE3` hashing of every file.
pub fn append_with_progress(
    archive_path: &Path,
    input: &Path,
    opts: &PackOptions,
    progress: Option<ProgressFn<'_>>,
) -> Result<AppendStats> {
    let opened = open_archive(archive_path, opts.password.as_deref(), opts.safe_decode)?;
    let old_archive_bytes = opened.archive_bytes;
    let old_chunk_count = opened.dir.chunks.len();
    let archive_has_lossless_media = opened.header.has_lossless_media();
    let archive_encrypted = opened.header.is_encrypted();
    let text_dict_id = if !opened.dir.dicts.is_empty() {
        Some(0u8)
    } else {
        None
    };

    // Seed cross-archive deduplication maps from existing Central Directory
    let mut chunk_dedup: HashMap<[u8; 32], u32> = HashMap::with_capacity(opened.dir.chunks.len());
    for (idx, c) in opened.dir.chunks.iter().enumerate() {
        chunk_dedup.entry(c.blake3).or_insert(idx as u32);
    }

    let mut small_file_dedup: HashMap<[u8; 32], ChunkSpan> = HashMap::new();
    let mut existing_file_by_hash: HashMap<[u8; 32], Vec<ChunkSpan>> = HashMap::new();
    let mut existing_files_map: HashMap<String, FileEntry> =
        HashMap::with_capacity(opened.dir.files.len());
    for f in &opened.dir.files {
        if !f.is_dir() && f.raw_size > 0 {
            if f.spans.len() == 1 {
                small_file_dedup.entry(f.blake3).or_insert(f.spans[0]);
            }
            existing_file_by_hash
                .entry(f.blake3)
                .or_insert_with(|| f.spans.clone());
        }
        existing_files_map.insert(f.path.clone(), f.clone());
    }

    // Metadata-only directory walk (ZERO File::open / ReadFile syscalls on unchanged files!)
    let (stat_files, empty_dirs, mut skipped_files) =
        collect_stat_entries(input, &opts.exclude, opts.skip_locked)?;

    for d in empty_dirs {
        existing_files_map
            .entry(d.path.clone())
            .or_insert_with(|| FileEntry {
                path: d.path,
                raw_size: 0,
                mtime_unix: d.mtime_unix,
                mode: MODE_DEFAULT_DIR,
                blake3: *blake3::hash(b"").as_bytes(),
                spans: Vec::new(),
            });
    }

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let mut added_files = 0usize;
    let mut updated_files = 0usize;
    let mut unchanged_files = 0usize;
    let mut dedup_saved_bytes = 0u64;
    let mut candidates_to_hash: Vec<StatFile> = Vec::new();

    for sf in stat_files {
        if let Some(existing) = existing_files_map.get(&sf.archive_path) {
            let is_png_lm = archive_has_lossless_media && sf.ext == "png";
            let mtime_clean = sf.mtime_unix > 0
                && sf.mtime_unix == existing.mtime_unix
                && now_unix.saturating_sub(sf.mtime_unix) >= 2;
            let stat_unchanged = !existing.is_dir()
                && !opts.strict_hash
                && mtime_clean
                && (sf.raw_size == existing.raw_size || is_png_lm);
            if stat_unchanged {
                unchanged_files += 1;
                dedup_saved_bytes += sf.raw_size;
                continue;
            }
        }
        candidates_to_hash.push(sf);
    }

    // Parallel BLAKE3 scan ONLY over new/modified/racy-clean candidates (multi-core throughput!)
    let hashed_inputs: Vec<(StatFile, std::result::Result<[u8; 32], std::io::Error>)> =
        candidates_to_hash
            .into_par_iter()
            .map(|sf| {
                let h = stream_blake3_file(&sf.disk_path);
                (sf, h)
            })
            .collect();

    let mut to_classify: Vec<StatFile> = Vec::new();
    for (sf, hash_res) in hashed_inputs {
        let disk_hash = match hash_res {
            Ok(h) => h,
            Err(e) if opts.skip_locked && is_locked_or_access_error(&e) => {
                skipped_files.push(sf.archive_path);
                continue;
            }
            Err(e) => return Err(e.into()),
        };

        if let Some(existing) = existing_files_map.get(&sf.archive_path) {
            let is_unchanged = !existing.is_dir()
                && (existing.blake3 == disk_hash
                    || (archive_has_lossless_media
                        && sf.ext == "png"
                        && sf.mtime_unix > 0
                        && sf.mtime_unix == existing.mtime_unix));
            if is_unchanged {
                unchanged_files += 1;
                dedup_saved_bytes += sf.raw_size;
                continue;
            }
            updated_files += 1;
        } else {
            added_files += 1;
        }

        // Cross-archive whole-file dedup (handles copied, moved, or renamed files with 0 bytes written!)
        if sf.raw_size > 0 {
            if let Some(existing_spans) = existing_file_by_hash.get(&disk_hash) {
                dedup_saved_bytes += sf.raw_size;
                existing_files_map.insert(
                    sf.archive_path.clone(),
                    FileEntry {
                        path: sf.archive_path,
                        raw_size: sf.raw_size,
                        mtime_unix: sf.mtime_unix,
                        mode: sf.mode,
                        blake3: disk_hash,
                        spans: existing_spans.clone(),
                    },
                );
                continue;
            }
        }
        to_classify.push(sf);
    }

    // Classify only the actual delta files in parallel
    let classified_res: Vec<(String, Result<InputFile>)> = to_classify
        .into_par_iter()
        .map(|sf| {
            let ap = sf.archive_path.clone();
            let res = inspect_stat_file(sf);
            (ap, res)
        })
        .collect();

    let mut solid_candidates: Vec<InputFile> = Vec::new();
    let mut direct_files: Vec<InputFile> = Vec::new();
    let mut delta_raw_bytes = 0u64;

    for (ap, res) in classified_res {
        let f = match res {
            Ok(f) => f,
            Err(EngineError::Io(ref e)) if opts.skip_locked && is_locked_or_access_error(e) => {
                skipped_files.push(ap);
                continue;
            }
            Err(e) => return Err(e),
        };
        delta_raw_bytes += f.raw_size;
        let is_solid_eligible = f.raw_size > 0
            && f.raw_size <= SOLID_FILE_THRESHOLD
            && !matches!(
                f.class,
                FileClass::Incompressible
                    | FileClass::JpegImage
                    | FileClass::PngImage
                    | FileClass::RawImage
                    | FileClass::ContainerDoc
                    | FileClass::CsvTable
                    | FileClass::NdjsonLog
            );
        if is_solid_eligible {
            solid_candidates.push(f);
        } else {
            direct_files.push(f);
        }
    }

    solid_candidates.sort_by(|a, b| {
        (a.class, &a.ext, a.similarity, a.raw_size, &a.archive_path).cmp(&(
            b.class,
            &b.ext,
            b.similarity,
            b.raw_size,
            &b.archive_path,
        ))
    });
    let total_small_text_bytes: u64 = solid_candidates
        .iter()
        .filter(|f| f.class == FileClass::TextCode)
        .map(|f| f.raw_size)
        .sum();

    let mut stream_writer = StreamingArchiveWriter::for_append(archive_path, opened, opts)?;
    let mut new_file_entries: Vec<FileEntry> =
        Vec::with_capacity(direct_files.len() + solid_candidates.len());
    let mut processed_bytes = 0u64;

    {
        let ctx = PackStreamCtx {
            stream_writer: &mut stream_writer,
            chunk_dedup: &mut chunk_dedup,
            small_file_dedup: &mut small_file_dedup,
            file_entries: &mut new_file_entries,
            skipped_files: &mut skipped_files,
            total_raw_bytes: &mut delta_raw_bytes,
            processed_bytes: &mut processed_bytes,
            dedup_saved_bytes: &mut dedup_saved_bytes,
            text_dict_id,
            total_small_text_bytes,
            opts,
            progress,
        };
        pack_files_into_writer(direct_files, solid_candidates, ctx)?;
    }

    for entry in new_file_entries {
        existing_files_map.insert(entry.path.clone(), entry);
    }
    let merged_files: Vec<FileEntry> = existing_files_map.into_values().collect();
    let total_raw_all: u64 = merged_files.iter().map(|f| f.raw_size).sum();

    let pack_stats = stream_writer.finalize(
        merged_files,
        total_raw_all,
        dedup_saved_bytes,
        skipped_files,
        opts,
    )?;

    Ok(AppendStats {
        added_files,
        updated_files,
        unchanged_files,
        total_files_in_archive: pack_stats.files_count,
        new_chunks_written: pack_stats.unique_chunks.saturating_sub(old_chunk_count),
        total_chunks_in_archive: pack_stats.unique_chunks,
        dedup_saved_bytes: pack_stats.dedup_saved_bytes,
        old_archive_bytes,
        new_archive_bytes: pack_stats.archive_bytes,
        encrypted: archive_encrypted,
        skipped_files: pack_stats.skipped_files,
        codec_counts: pack_stats.codec_counts,
    })
}

/// Compare a local file or directory against a `.baz` archive's Central Directory using
/// O(1) metadata + fast `(size, mtime)` stat-cache (with 2s racy-clean guard) + parallel `BLAKE3`.
pub fn diff(
    archive_path: &Path,
    input: &Path,
    password: Option<&str>,
    exclude: &[String],
    skip_locked: bool,
) -> Result<DiffReport> {
    diff_with_options(
        archive_path,
        input,
        &DecodeOptions::from_password(password),
        exclude,
        skip_locked,
        false,
    )
}

/// Compare a local directory/file against a `.baz` archive with configurable `DecodeOptions`
/// (`--safe-decode`) and `strict_hash` (`--strict-hash` bypasses stat-cache).
pub fn diff_with_options(
    archive_path: &Path,
    input: &Path,
    decode_opts: &DecodeOptions,
    exclude: &[String],
    skip_locked: bool,
    strict_hash: bool,
) -> Result<DiffReport> {
    let opened = open_archive(
        archive_path,
        decode_opts.password.as_deref(),
        decode_opts.safe_decode,
    )?;
    let has_lossless_media = opened.header.has_lossless_media();

    let mut archived_files: HashMap<&str, &FileEntry> = HashMap::new();
    for f in &opened.dir.files {
        if !f.is_dir() {
            archived_files.insert(f.path.as_str(), f);
        }
    }

    let (stat_files, _, mut skipped_files) = collect_stat_entries(input, exclude, skip_locked)?;
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let mut seen_paths: HashSet<String> = HashSet::with_capacity(stat_files.len());
    let mut added = Vec::new();
    let mut modified = Vec::new();
    let mut unchanged = 0usize;
    let mut added_bytes = 0u64;
    let mut modified_bytes = 0u64;
    let mut unchanged_bytes = 0u64;

    let mut to_hash: Vec<(StatFile, [u8; 32])> = Vec::new();
    for f in stat_files {
        seen_paths.insert(f.archive_path.clone());
        match archived_files.get(f.archive_path.as_str()) {
            None => {
                added_bytes += f.raw_size;
                added.push(f.archive_path);
            }
            Some(arch_entry) => {
                let is_png_lm = has_lossless_media && f.ext == "png";
                let mtime_clean = f.mtime_unix > 0
                    && f.mtime_unix == arch_entry.mtime_unix
                    && now_unix.saturating_sub(f.mtime_unix) >= 2;
                if is_png_lm && f.mtime_unix > 0 && f.mtime_unix == arch_entry.mtime_unix {
                    unchanged += 1;
                    unchanged_bytes += f.raw_size;
                    continue;
                }
                if !is_png_lm && arch_entry.raw_size != f.raw_size {
                    modified_bytes += f.raw_size;
                    modified.push(f.archive_path);
                    continue;
                }
                if !strict_hash && mtime_clean && arch_entry.raw_size == f.raw_size {
                    unchanged += 1;
                    unchanged_bytes += f.raw_size;
                    continue;
                }
                to_hash.push((f, arch_entry.blake3));
            }
        }
    }

    // Hash only racy-clean / strict-hash / mtime-changed same-size candidates in parallel
    let hashed: Vec<(StatFile, [u8; 32], std::io::Result<[u8; 32]>)> = to_hash
        .into_par_iter()
        .map(|(f, expected)| {
            let res = stream_blake3_file(&f.disk_path);
            (f, expected, res)
        })
        .collect();

    for (f, expected_hash, hash_res) in hashed {
        let disk_hash = match hash_res {
            Ok(h) => h,
            Err(e) if skip_locked && is_locked_or_access_error(&e) => {
                skipped_files.push(f.archive_path);
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        if disk_hash == expected_hash {
            unchanged += 1;
            unchanged_bytes += f.raw_size;
        } else {
            modified_bytes += f.raw_size;
            modified.push(f.archive_path);
        }
    }

    let mut removed: Vec<String> = archived_files
        .keys()
        .filter(|&&p| !seen_paths.contains(p))
        .map(|&p| p.to_string())
        .collect();

    added.sort();
    modified.sort();
    removed.sort();

    Ok(DiffReport {
        added,
        modified,
        removed,
        unchanged,
        added_bytes,
        modified_bytes,
        unchanged_bytes,
        skipped_files,
    })
}

/// Compute `BLAKE3` of a file on disk using a bounded 256 KiB streaming buffer.
fn stream_blake3_file(path: &Path) -> std::io::Result<[u8; 32]> {
    let mut file = File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 256 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(*hasher.finalize().as_bytes())
}

struct PackStreamCtx<'a> {
    stream_writer: &'a mut StreamingArchiveWriter,
    chunk_dedup: &'a mut HashMap<[u8; 32], u32>,
    small_file_dedup: &'a mut HashMap<[u8; 32], ChunkSpan>,
    file_entries: &'a mut Vec<FileEntry>,
    skipped_files: &'a mut Vec<String>,
    total_raw_bytes: &'a mut u64,
    processed_bytes: &'a mut u64,
    dedup_saved_bytes: &'a mut u64,
    text_dict_id: Option<u8>,
    total_small_text_bytes: u64,
    opts: &'a PackOptions,
    progress: Option<ProgressFn<'a>>,
}

fn pack_files_into_writer(
    direct_files: Vec<InputFile>,
    solid_candidates: Vec<InputFile>,
    ctx: PackStreamCtx<'_>,
) -> Result<()> {
    let PackStreamCtx {
        stream_writer,
        chunk_dedup,
        small_file_dedup,
        file_entries,
        skipped_files,
        total_raw_bytes,
        processed_bytes,
        dedup_saved_bytes,
        text_dict_id,
        total_small_text_bytes,
        opts,
        progress,
    } = ctx;

    // 1. Direct & large files (row-group streaming for large CSV/NDJSON, streaming FastCDC for huge binaries)
    // In `Max` profile, coalesce unique FastCDC chunks of the same FileClass into <= 8 MiB
    // Smart-Solid Super-Blocks while keeping 100% 128 KiB shift-resilient deduplication via
    // `ChunkSpan { chunk_index, slice_offset, slice_len }`. This gives LZMA2/Zstd an 8 MiB
    // cross-chunk dictionary window while preserving O(1) bounded random access!
    const CDC_SUPER_TARGET: usize = 8 * 1024 * 1024;
    let coalesce_cdc = opts.profile == CompressionProfile::Max;
    let mut cdc_sub_dedup: HashMap<[u8; 32], ChunkSpan> = HashMap::new();
    let mut cdc_super_buf: Vec<u8> = Vec::new();
    let mut cdc_super_class: Option<FileClass> = None;
    let mut cdc_super_ext = String::new();
    let mut cdc_super_stride: Option<u8> = None;
    let mut cdc_super_arch = ExecArch::X86;
    let mut cdc_super_idx: u32 = stream_writer.reserve_next_index();

    let flush_cdc_super = |buf: &mut Vec<u8>,
                           cls: &mut Option<FileClass>,
                           ext: &mut String,
                           stride: &mut Option<u8>,
                           arch: &mut ExecArch,
                           super_idx: &mut u32,
                           sw: &mut StreamingArchiveWriter|
     -> Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        let raw = std::mem::take(buf);
        let blake3 = *blake3::hash(&raw).as_bytes();
        let class = cls.take().unwrap_or(FileClass::GenericBinary);
        let pushed_idx = sw.push_chunk(PendingChunk {
            raw,
            blake3,
            class,
            ext: std::mem::take(ext),
            stride_hint: stride.take(),
            exec_arch: *arch,
            dict_id: None,
        })?;
        debug_assert_eq!(pushed_idx, *super_idx);
        *super_idx = sw.reserve_next_index();
        Ok(())
    };

    for f in direct_files {
        let is_tabular = matches!(f.class, FileClass::CsvTable | FileClass::NdjsonLog);
        let keep_whole = matches!(f.class, FileClass::JpegImage)
            || (f.class == FileClass::PngImage && f.raw_size <= 32 * 1024 * 1024)
            || (is_tabular && f.raw_size <= ROW_GROUP_TARGET as u64)
            || (f.class == FileClass::ContainerDoc && f.raw_size <= 32 * 1024 * 1024);

        if f.raw_size == 0 {
            file_entries.push(FileEntry {
                path: f.archive_path,
                raw_size: 0,
                mtime_unix: f.mtime_unix,
                mode: f.mode,
                blake3: *blake3::hash(b"").as_bytes(),
                spans: Vec::new(),
            });
            continue;
        }

        if is_tabular && f.raw_size > ROW_GROUP_TARGET as u64 {
            flush_cdc_super(
                &mut cdc_super_buf,
                &mut cdc_super_class,
                &mut cdc_super_ext,
                &mut cdc_super_stride,
                &mut cdc_super_arch,
                &mut cdc_super_idx,
                stream_writer,
            )?;
            // Bounded-memory streaming row-group chunking on newline boundaries!
            // Each ~4 MiB row-group compresses independently with ColumnarCsv / ColumnarNdjson in parallel!
            let file = match File::open(&f.disk_path) {
                Ok(fh) => fh,
                Err(e) if opts.skip_locked && is_locked_or_access_error(&e) => {
                    skipped_files.push(f.archive_path);
                    *total_raw_bytes = total_raw_bytes.saturating_sub(f.raw_size);
                    continue;
                }
                Err(e) => return Err(e.into()),
            };
            let mut reader = BufReader::with_capacity(256 * 1024, file);
            let mut file_hasher = blake3::Hasher::new();
            let mut spans = Vec::new();
            let mut group_buf = Vec::with_capacity(ROW_GROUP_TARGET + 64 * 1024);
            let mut line_buf = Vec::with_capacity(4096);
            let mut actual_read_size = 0u64;
            let mut read_failed = false;

            loop {
                line_buf.clear();
                match std::io::BufRead::read_until(&mut reader, b'\n', &mut line_buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        actual_read_size += n as u64;
                        file_hasher.update(&line_buf);
                        group_buf.extend_from_slice(&line_buf);
                        if group_buf.len() >= ROW_GROUP_TARGET {
                            let raw_group = std::mem::replace(
                                &mut group_buf,
                                Vec::with_capacity(ROW_GROUP_TARGET + 64 * 1024),
                            );
                            let glen = raw_group.len();
                            let ghash = *blake3::hash(&raw_group).as_bytes();
                            let chunk_idx = if let Some(&existing) = chunk_dedup.get(&ghash) {
                                *dedup_saved_bytes += glen as u64;
                                existing
                            } else {
                                let idx = stream_writer.push_chunk(PendingChunk {
                                    raw: raw_group,
                                    blake3: ghash,
                                    class: f.class,
                                    ext: f.ext.clone(),
                                    stride_hint: f.stride_hint,
                                    exec_arch: f.exec_arch,
                                    dict_id: None,
                                })?;
                                chunk_dedup.insert(ghash, idx);
                                idx
                            };
                            spans.push(ChunkSpan {
                                chunk_index: chunk_idx,
                                slice_offset: 0,
                                slice_len: glen as u32,
                            });
                            *processed_bytes += glen as u64;
                            if let Some(cb) = progress {
                                cb(*processed_bytes, *total_raw_bytes);
                            }
                        }
                    }
                    Err(e) if opts.skip_locked && is_locked_or_access_error(&e) => {
                        skipped_files.push(f.archive_path.clone());
                        *total_raw_bytes = total_raw_bytes.saturating_sub(f.raw_size);
                        read_failed = true;
                        break;
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            if read_failed {
                continue;
            }
            if !group_buf.is_empty() {
                let glen = group_buf.len();
                let ghash = *blake3::hash(&group_buf).as_bytes();
                let chunk_idx = if let Some(&existing) = chunk_dedup.get(&ghash) {
                    *dedup_saved_bytes += glen as u64;
                    existing
                } else {
                    let idx = stream_writer.push_chunk(PendingChunk {
                        raw: group_buf,
                        blake3: ghash,
                        class: f.class,
                        ext: f.ext.clone(),
                        stride_hint: f.stride_hint,
                        exec_arch: f.exec_arch,
                        dict_id: None,
                    })?;
                    chunk_dedup.insert(ghash, idx);
                    idx
                };
                spans.push(ChunkSpan {
                    chunk_index: chunk_idx,
                    slice_offset: 0,
                    slice_len: glen as u32,
                });
                *processed_bytes += glen as u64;
                if let Some(cb) = progress {
                    cb(*processed_bytes, *total_raw_bytes);
                }
            }

            file_entries.push(FileEntry {
                path: f.archive_path,
                raw_size: actual_read_size,
                mtime_unix: f.mtime_unix,
                mode: f.mode,
                blake3: *file_hasher.finalize().as_bytes(),
                spans,
            });
        } else if f.raw_size > SOLID_FILE_THRESHOLD && !keep_whole {
            // Bounded-memory streaming FastCDC over 16 MiB windows!
            let mut file = match File::open(&f.disk_path) {
                Ok(fh) => fh,
                Err(e) if opts.skip_locked && is_locked_or_access_error(&e) => {
                    skipped_files.push(f.archive_path);
                    *total_raw_bytes = total_raw_bytes.saturating_sub(f.raw_size);
                    continue;
                }
                Err(e) => return Err(e.into()),
            };
            let mut file_hasher = blake3::Hasher::new();
            let mut spans = Vec::new();
            let mut carry: Vec<u8> = Vec::new();
            let mut read_buf = vec![0u8; STREAM_FILE_WINDOW];
            let mut actual_read_size = 0u64;
            let mut read_failed = false;

            loop {
                let n = match file.read(&mut read_buf) {
                    Ok(n) => n,
                    Err(e) if opts.skip_locked && is_locked_or_access_error(&e) => {
                        skipped_files.push(f.archive_path.clone());
                        *total_raw_bytes = total_raw_bytes.saturating_sub(f.raw_size);
                        read_failed = true;
                        break;
                    }
                    Err(e) => return Err(e.into()),
                };
                let eof = n == 0;
                if n > 0 {
                    actual_read_size += n as u64;
                    file_hasher.update(&read_buf[..n]);
                    carry.extend_from_slice(&read_buf[..n]);
                }
                if carry.is_empty() {
                    break;
                }

                // Keep the trailing `CDC_MAX` bytes for the next window unless at EOF
                let safe_limit = if eof {
                    carry.len()
                } else {
                    carry.len().saturating_sub(CDC_MAX as usize)
                };
                if safe_limit == 0 && !eof {
                    continue;
                }

                let mut consumed = 0usize;
                let can_coalesce = coalesce_cdc
                    && matches!(
                        f.class,
                        FileClass::Executable
                            | FileClass::GenericBinary
                            | FileClass::TextCode
                            | FileClass::NumericBinary
                    );
                if !can_coalesce {
                    flush_cdc_super(
                        &mut cdc_super_buf,
                        &mut cdc_super_class,
                        &mut cdc_super_ext,
                        &mut cdc_super_stride,
                        &mut cdc_super_arch,
                        &mut cdc_super_idx,
                        stream_writer,
                    )?;
                }
                let cdc = FastCDC::new(&carry, CDC_MIN, CDC_AVG, CDC_MAX);
                for c in cdc {
                    let end = c.offset + c.length;
                    if !eof && end > safe_limit {
                        break;
                    }
                    let slice = &carry[c.offset..end];
                    let chash = *blake3::hash(slice).as_bytes();
                    let span = if let Some(&existing_idx) = chunk_dedup.get(&chash) {
                        *dedup_saved_bytes += slice.len() as u64;
                        ChunkSpan {
                            chunk_index: existing_idx,
                            slice_offset: 0,
                            slice_len: slice.len() as u32,
                        }
                    } else if let Some(&existing_span) = cdc_sub_dedup.get(&chash) {
                        *dedup_saved_bytes += slice.len() as u64;
                        existing_span
                    } else if can_coalesce {
                        let class_changed = cdc_super_class.is_some_and(|cls| cls != f.class);
                        let exceeds = !cdc_super_buf.is_empty()
                            && cdc_super_buf.len() + slice.len() > CDC_SUPER_TARGET;
                        if class_changed || exceeds {
                            flush_cdc_super(
                                &mut cdc_super_buf,
                                &mut cdc_super_class,
                                &mut cdc_super_ext,
                                &mut cdc_super_stride,
                                &mut cdc_super_arch,
                                &mut cdc_super_idx,
                                stream_writer,
                            )?;
                        }
                        if cdc_super_buf.is_empty() {
                            cdc_super_idx = stream_writer.reserve_next_index();
                            cdc_super_class = Some(f.class);
                            cdc_super_ext = f.ext.clone();
                            cdc_super_stride = f.stride_hint;
                            cdc_super_arch = f.exec_arch;
                        }
                        let offset = cdc_super_buf.len() as u32;
                        cdc_super_buf.extend_from_slice(slice);
                        let sp = ChunkSpan {
                            chunk_index: cdc_super_idx,
                            slice_offset: offset,
                            slice_len: slice.len() as u32,
                        };
                        cdc_sub_dedup.insert(chash, sp);
                        sp
                    } else {
                        let idx = stream_writer.push_chunk(PendingChunk {
                            raw: slice.to_vec(),
                            blake3: chash,
                            class: f.class,
                            ext: f.ext.clone(),
                            stride_hint: f.stride_hint,
                            exec_arch: f.exec_arch,
                            dict_id: None,
                        })?;
                        chunk_dedup.insert(chash, idx);
                        ChunkSpan {
                            chunk_index: idx,
                            slice_offset: 0,
                            slice_len: slice.len() as u32,
                        }
                    };
                    spans.push(span);
                    *processed_bytes += slice.len() as u64;
                    if let Some(cb) = progress {
                        cb(*processed_bytes, *total_raw_bytes);
                    }
                    consumed = end;
                }
                if consumed > 0 {
                    carry.drain(..consumed);
                }
                if eof {
                    break;
                }
            }
            if read_failed {
                continue;
            }

            file_entries.push(FileEntry {
                path: f.archive_path,
                raw_size: actual_read_size,
                mtime_unix: f.mtime_unix,
                mode: f.mode,
                blake3: *file_hasher.finalize().as_bytes(),
                spans,
            });
        } else {
            flush_cdc_super(
                &mut cdc_super_buf,
                &mut cdc_super_class,
                &mut cdc_super_ext,
                &mut cdc_super_stride,
                &mut cdc_super_arch,
                &mut cdc_super_idx,
                stream_writer,
            )?;
            // Whole file (JPEG, PNG, small CSV/NDJSON, ContainerDoc <= 32 MiB, or small incompressible)
            let data = match fs::read(&f.disk_path) {
                Ok(d) => d,
                Err(e) if opts.skip_locked && is_locked_or_access_error(&e) => {
                    skipped_files.push(f.archive_path);
                    *total_raw_bytes = total_raw_bytes.saturating_sub(f.raw_size);
                    continue;
                }
                Err(e) => return Err(e.into()),
            };
            let actual_len = data.len() as u64;
            let file_hash = *blake3::hash(&data).as_bytes();
            let chunk_idx = if let Some(&existing) = chunk_dedup.get(&file_hash) {
                *dedup_saved_bytes += actual_len;
                existing
            } else {
                let idx = stream_writer.push_chunk(PendingChunk {
                    raw: data,
                    blake3: file_hash,
                    class: f.class,
                    ext: f.ext.clone(),
                    stride_hint: f.stride_hint,
                    exec_arch: f.exec_arch,
                    dict_id: None,
                })?;
                chunk_dedup.insert(file_hash, idx);
                idx
            };

            file_entries.push(FileEntry {
                path: f.archive_path,
                raw_size: actual_len,
                mtime_unix: f.mtime_unix,
                mode: f.mode,
                blake3: file_hash,
                spans: vec![ChunkSpan {
                    chunk_index: chunk_idx,
                    slice_offset: 0,
                    slice_len: actual_len as u32,
                }],
            });
            *processed_bytes += actual_len;
            if let Some(cb) = progress {
                cb(*processed_bytes, *total_raw_bytes);
            }
        }
    }

    flush_cdc_super(
        &mut cdc_super_buf,
        &mut cdc_super_class,
        &mut cdc_super_ext,
        &mut cdc_super_stride,
        &mut cdc_super_arch,
        &mut cdc_super_idx,
        stream_writer,
    )?;

    // 2. Pack small files into homogeneous Smart-Solid micro-blocks (streaming out as blocks fill)
    let mut current_buf: Vec<u8> = Vec::new();
    let mut current_class: Option<FileClass> = None;
    let mut current_ext = String::new();
    let mut current_stride: Option<u8> = None;
    let mut current_arch = ExecArch::X86;
    let mut current_block_idx: u32 = stream_writer.reserve_next_index();

    // In `Max` / `--ultra-neural`, keep full 4 MiB solid blocks so cross-file LZ77, BWT+rANS,
    // LZMA2, and NeuralInt8 see maximum context without cold-start resets.
    // In `Fast`/`Balanced` with a trained dictionary, use tighter micro-blocks for fast random access.
    let text_block_target = if opts.ultra_neural || opts.profile == CompressionProfile::Max {
        SOLID_BLOCK_TARGET
    } else if text_dict_id.is_some() && total_small_text_bytes >= 128 * 1024 {
        if total_small_text_bytes >= 2 * 1024 * 1024 {
            512 * 1024
        } else {
            64 * 1024
        }
    } else {
        SOLID_BLOCK_TARGET
    };

    for f in solid_candidates {
        let data = if let Some(cached) = f.cached_small_data {
            cached
        } else {
            match fs::read(&f.disk_path) {
                Ok(d) => d,
                Err(e) if opts.skip_locked && is_locked_or_access_error(&e) => {
                    skipped_files.push(f.archive_path);
                    *total_raw_bytes = total_raw_bytes.saturating_sub(f.raw_size);
                    continue;
                }
                Err(e) => return Err(e.into()),
            }
        };
        let actual_len = data.len() as u64;
        let file_hash = *blake3::hash(&data).as_bytes();

        if let Some(&existing_span) = small_file_dedup.get(&file_hash) {
            *dedup_saved_bytes += actual_len;
            file_entries.push(FileEntry {
                path: f.archive_path,
                raw_size: actual_len,
                mtime_unix: f.mtime_unix,
                mode: f.mode,
                blake3: file_hash,
                spans: vec![existing_span],
            });
            *processed_bytes += actual_len;
            if let Some(cb) = progress {
                cb(*processed_bytes, *total_raw_bytes);
            }
            continue;
        }

        let block_limit = if f.class == FileClass::TextCode {
            text_block_target
        } else {
            SOLID_BLOCK_TARGET
        };
        let class_changed = current_class.is_some_and(|c| c != f.class);
        let exceeds_target =
            !current_buf.is_empty() && current_buf.len() + data.len() > block_limit;
        if class_changed || exceeds_target {
            let raw = std::mem::take(&mut current_buf);
            let blake3 = *blake3::hash(&raw).as_bytes();
            let class = current_class.take().unwrap_or(FileClass::GenericBinary);
            let dict_id = if class == FileClass::TextCode {
                text_dict_id
            } else {
                None
            };
            stream_writer.push_chunk(PendingChunk {
                raw,
                blake3,
                class,
                ext: std::mem::take(&mut current_ext),
                stride_hint: current_stride.take(),
                exec_arch: current_arch,
                dict_id,
            })?;
            current_block_idx = stream_writer.reserve_next_index();
        }

        if current_buf.is_empty() {
            current_class = Some(f.class);
            current_ext = f.ext.clone();
            current_stride = f.stride_hint;
            current_arch = f.exec_arch;
        }

        let slice_offset = current_buf.len() as u32;
        let slice_len = data.len() as u32;
        current_buf.extend_from_slice(&data);

        let span = ChunkSpan {
            chunk_index: current_block_idx,
            slice_offset,
            slice_len,
        };
        small_file_dedup.insert(file_hash, span);

        file_entries.push(FileEntry {
            path: f.archive_path,
            raw_size: actual_len,
            mtime_unix: f.mtime_unix,
            mode: f.mode,
            blake3: file_hash,
            spans: vec![span],
        });
        *processed_bytes += actual_len;
        if let Some(cb) = progress {
            cb(*processed_bytes, *total_raw_bytes);
        }
    }

    if !current_buf.is_empty() {
        let raw = std::mem::take(&mut current_buf);
        let blake3 = *blake3::hash(&raw).as_bytes();
        let class = current_class.take().unwrap_or(FileClass::GenericBinary);
        let dict_id = if class == FileClass::TextCode {
            text_dict_id
        } else {
            None
        };
        stream_writer.push_chunk(PendingChunk {
            raw,
            blake3,
            class,
            ext: std::mem::take(&mut current_ext),
            stride_hint: current_stride.take(),
            exec_arch: current_arch,
            dict_id,
        })?;
    }

    Ok(())
}

/// Format-aware competitive encoder with Sacred Bit-Exact Round-Trip Verification.
fn compress_smart_chunk(
    chunk: PendingChunk,
    opts: &PackOptions,
    dicts: &[Vec<u8>],
) -> Result<CompressedChunk> {
    let raw_len = chunk.raw.len() as u32;
    let raw_hash = chunk.blake3;

    if chunk.class == FileClass::Incompressible {
        return Ok(CompressedChunk {
            blake3: raw_hash,
            raw_len,
            codec: CodecId::Store,
            codec_param: 0,
            comp: chunk.raw,
        });
    }

    if chunk.class == FileClass::PngImage {
        if opts.lossless_media {
            if let Ok((cand, orig_pixels)) = png_codec::compress_png_pixel_lossless_and_pixels_with(
                &chunk.raw,
                opts.profile.zstd_level(),
                zstd_compress,
            ) {
                if cand.len() < chunk.raw.len() {
                    // Decode directly to raw pixels (using fast native libzstd) and compare pixels in RAM
                    // without 2 redundant PNG decodes + extra DEFLATE round-trip!
                    if let Ok(decoded_pixels) =
                        png_codec::decompress_png_to_pixels_with(&cand, zstd_decompress)
                    {
                        let pixels_ok = !opts.verify_transforms || decoded_pixels == orig_pixels;
                        if pixels_ok {
                            if let Ok(rebuilt_png) =
                                png_codec::encode_png_deterministic(&decoded_pixels)
                            {
                                if rebuilt_png.len() <= MAX_CHUNK_RAW_SIZE as usize {
                                    let new_hash = *blake3::hash(&rebuilt_png).as_bytes();
                                    return Ok(CompressedChunk {
                                        blake3: new_hash,
                                        raw_len: rebuilt_png.len() as u32,
                                        codec: CodecId::PngPixelLossless,
                                        codec_param: 0,
                                        comp: cand,
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }
        return Ok(CompressedChunk {
            blake3: raw_hash,
            raw_len,
            codec: CodecId::Store,
            codec_param: 0,
            comp: chunk.raw,
        });
    }

    if chunk.class == FileClass::JpegImage {
        let mut best_codec = CodecId::Store;
        let mut best_param = 0u8;
        let mut best_comp = chunk.raw.clone();

        #[cfg(feature = "jxl-encode")]
        let modes: &[u8] = &[JPEG_MODE_JXL_JBRD, JPEG_MODE_LEPTON];
        #[cfg(not(feature = "jxl-encode"))]
        let modes: &[u8] = &[JPEG_MODE_LEPTON];

        for &mode in modes {
            if let Ok(cand) =
                compress_chunk(&chunk.raw, CodecId::JpegLossless, mode, opts.profile, dicts)
            {
                if cand.len() < best_comp.len() {
                    // `JPEG_MODE_LEPTON` already runs `encode_lepton_verify` (bit-exact round-trip check
                    // inside `lepton_jpeg`), so skip redundant second decode to save ~35-45% JPEG pack time!
                    let verified = if !opts.verify_transforms || mode == JPEG_MODE_LEPTON {
                        true
                    } else {
                        match decompress_chunk(&cand, raw_len, CodecId::JpegLossless, mode, dicts) {
                            Ok(decoded) => *blake3::hash(&decoded).as_bytes() == raw_hash,
                            Err(_) => false,
                        }
                    };
                    if verified {
                        best_codec = CodecId::JpegLossless;
                        best_param = mode;
                        best_comp = cand;
                    }
                }
            }
        }
        return Ok(CompressedChunk {
            blake3: raw_hash,
            raw_len,
            codec: best_codec,
            codec_param: best_param,
            comp: best_comp,
        });
    }

    // Per-chunk fast entropy bypass: avoids wasted Zstd-6/16 + Shuffle + rANS on incompressible
    // chunks embedded inside large mixed binaries/containers.
    if matches!(
        chunk.class,
        FileClass::GenericBinary | FileClass::Executable | FileClass::NumericBinary
    ) && is_high_entropy_chunk(&chunk.raw)
    {
        return Ok(CompressedChunk {
            blake3: raw_hash,
            raw_len,
            codec: CodecId::Store,
            codec_param: 0,
            comp: chunk.raw,
        });
    }

    // Fast-path for tabular CSV/NDJSON: run Columnar ONCE before Zstd so we skip an expensive
    // Zstd-6/Zstd-16 pass whenever Columnar already achieves >3x compression, and reuse the
    // computed candidate below when ratio is <3x (avoiding double columnar encoding!).
    let mut precomputed_col: Option<(CodecId, Vec<u8>)> = None;
    if matches!(chunk.class, FileClass::CsvTable | FileClass::NdjsonLog) {
        let col_codec = if chunk.class == FileClass::CsvTable {
            CodecId::ColumnarCsv
        } else {
            CodecId::ColumnarNdjson
        };
        if let Ok(cand) = compress_chunk(&chunk.raw, col_codec, 0, opts.profile, dicts) {
            if cand.len() * 3 < chunk.raw.len() {
                let verified = if opts.verify_transforms {
                    match decompress_chunk(&cand, raw_len, col_codec, 0, dicts) {
                        Ok(decoded) => *blake3::hash(&decoded).as_bytes() == raw_hash,
                        Err(_) => false,
                    }
                } else {
                    true
                };
                if verified {
                    return Ok(CompressedChunk {
                        blake3: raw_hash,
                        raw_len,
                        codec: col_codec,
                        codec_param: 0,
                        comp: cand,
                    });
                }
            } else {
                precomputed_col = Some((col_codec, cand));
            }
        }
    }

    let zstd_comp = compress_chunk(&chunk.raw, CodecId::Zstd, 0, opts.profile, dicts)?;
    let (mut best_codec, mut best_param, mut best_comp) = if zstd_comp.len() < chunk.raw.len() {
        (CodecId::Zstd, 0u8, zstd_comp)
    } else {
        (CodecId::Store, 0u8, chunk.raw.clone())
    };

    let mut try_precomputed = |codec: CodecId, param: u8, cand: Vec<u8>| {
        if cand.len() < best_comp.len() {
            let verified = if opts.verify_transforms {
                match decompress_chunk(&cand, raw_len, codec, param, dicts) {
                    Ok(decoded) => *blake3::hash(&decoded).as_bytes() == raw_hash,
                    Err(_) => false,
                }
            } else {
                true
            };
            if verified {
                best_codec = codec;
                best_param = param;
                best_comp = cand;
            }
        }
    };

    if let Some((col_codec, cand)) = precomputed_col {
        try_precomputed(col_codec, 0, cand);
    }

    let mut try_candidate = |codec: CodecId, param: u8| {
        if let Ok(cand) = compress_chunk(&chunk.raw, codec, param, opts.profile, dicts) {
            try_precomputed(codec, param, cand);
        }
    };

    match chunk.class {
        FileClass::RawImage => {
            // Camera RAW (.dng/.tiff/.bmp):
            // 1) Check Embedded-JPEG preview first
            try_candidate(CodecId::EmbeddedJpegZstd, 0);

            // 2) Fast pre-screen all Shuffle/Delta transforms at Zstd level 1 (~10x faster than running
            //    all 7 transforms at Balanced/Max!), then compress ONLY the winning transform at full level!
            let raw_candidates: &[u8] = &[
                DELTA16_CH2_SHUFFLE2, // Bayer RAW R-G-R-G
                DELTA16_CH1_SHUFFLE2, // 16-bit mono/linear
                DELTA16_CH3_SHUFFLE2, // 16-bit RGB
                SHUFFLE_BYTE_2,
                SHUFFLE_BIT_16,
                DELTA8_CH3_SHUFFLE3, // 8-bit RGB BMP/TIFF
                DELTA8_CH4_SHUFFLE4, // 8-bit RGBA BMP/TIFF
            ];
            let fast_base_len = if opts.profile == CompressionProfile::Fast {
                chunk.raw.len()
            } else {
                compress_chunk(
                    &chunk.raw,
                    CodecId::Zstd,
                    0,
                    CompressionProfile::Fast,
                    dicts,
                )
                .map(|v| v.len())
                .unwrap_or(chunk.raw.len())
            };

            let mut best_screen: Option<(u8, Vec<u8>)> = None;
            let mut best_screen_len = fast_base_len;
            for &param in raw_candidates {
                if let Ok(fast_cand) = compress_chunk(
                    &chunk.raw,
                    CodecId::ByteShuffleZstd,
                    param,
                    CompressionProfile::Fast,
                    dicts,
                ) {
                    if fast_cand.len() < best_screen_len {
                        best_screen_len = fast_cand.len();
                        best_screen = Some((param, fast_cand));
                    }
                }
            }
            let winner_param = best_screen.as_ref().map(|(p, _)| *p);
            if let Some((winner, fast_bytes)) = best_screen {
                if opts.profile == CompressionProfile::Fast {
                    drop(try_candidate);
                    try_precomputed(CodecId::ByteShuffleZstd, winner, fast_bytes);
                } else {
                    try_candidate(CodecId::ByteShuffleZstd, winner);
                    if opts.profile == CompressionProfile::Max {
                        if winner_param == Some(DELTA16_CH2_SHUFFLE2) {
                            try_candidate(CodecId::Lzma2, LZMA2_MODE_DELTA16_CH2);
                        }
                        try_candidate(CodecId::PcoNumeric, PCO_TYPE_U16);
                    }
                    // Also keep already-computed Level-1 candidate if it beat higher levels on noisy 16-bit Bayer planes
                    drop(try_candidate);
                    try_precomputed(CodecId::ByteShuffleZstd, winner, fast_bytes);
                }
            } else if opts.profile == CompressionProfile::Max {
                try_candidate(CodecId::PcoNumeric, PCO_TYPE_U16);
            }
        }
        FileClass::ContainerDoc => {
            try_candidate(CodecId::EmbeddedJpegZstd, 0);
        }
        FileClass::CsvTable | FileClass::NdjsonLog => {
            // Already evaluated once before Zstd above.
        }
        FileClass::Executable => {
            let arch_param = match chunk.exec_arch {
                ExecArch::X86 => BCJ_ARCH_X86,
                ExecArch::Arm64 => BCJ_ARCH_ARM64,
            };
            try_candidate(CodecId::BcjX86Zstd, arch_param);
            if opts.profile == CompressionProfile::Max {
                let lzma_bcj = match chunk.exec_arch {
                    ExecArch::X86 => LZMA2_MODE_BCJ_X86,
                    ExecArch::Arm64 => LZMA2_MODE_BCJ_ARM64,
                };
                try_candidate(CodecId::Lzma2, lzma_bcj);
                try_candidate(CodecId::Lzma2, LZMA2_MODE_RAW);
            }
        }
        FileClass::NumericBinary => {
            match chunk.ext.as_str() {
                "f64" => try_candidate(CodecId::PcoNumeric, PCO_TYPE_F64),
                "f32" => try_candidate(CodecId::PcoNumeric, PCO_TYPE_F32),
                "i64" => try_candidate(CodecId::PcoNumeric, PCO_TYPE_I64),
                "i32" => try_candidate(CodecId::PcoNumeric, PCO_TYPE_I32),
                _ => {}
            }
            // Fast Level-1 pre-screen across Shuffle/Delta candidates so Balanced/Max compresses ONLY the winner!
            let num_candidates: &[u8] = match chunk.stride_hint {
                Some(2) => &[
                    SHUFFLE_BYTE_2,
                    DELTA16_CH2_SHUFFLE2, // stereo 16-bit WAV
                    DELTA16_CH1_SHUFFLE2, // mono 16-bit WAV
                    SHUFFLE_BIT_16,
                ],
                Some(4) => &[SHUFFLE_BYTE_4, SHUFFLE_BIT_32],
                Some(8) => &[SHUFFLE_BYTE_8, SHUFFLE_BIT_64],
                Some(other) => {
                    try_candidate(CodecId::ByteShuffleZstd, other);
                    &[]
                }
                None => &[SHUFFLE_BYTE_4, SHUFFLE_BYTE_8],
            };
            if !num_candidates.is_empty() {
                if opts.profile == CompressionProfile::Fast {
                    for &param in num_candidates {
                        try_candidate(CodecId::ByteShuffleZstd, param);
                    }
                } else {
                    let fast_base_len = compress_chunk(
                        &chunk.raw,
                        CodecId::Zstd,
                        0,
                        CompressionProfile::Fast,
                        dicts,
                    )
                    .map(|v| v.len())
                    .unwrap_or(chunk.raw.len());
                    let mut best_screen_param: Option<u8> = None;
                    let mut best_screen_len = fast_base_len;
                    for &param in num_candidates {
                        if let Ok(fast_cand) = compress_chunk(
                            &chunk.raw,
                            CodecId::ByteShuffleZstd,
                            param,
                            CompressionProfile::Fast,
                            dicts,
                        ) {
                            if fast_cand.len() < best_screen_len {
                                best_screen_len = fast_cand.len();
                                best_screen_param = Some(param);
                            }
                        }
                    }
                    if let Some(winner) = best_screen_param {
                        try_candidate(CodecId::ByteShuffleZstd, winner);
                    }
                }
            }
            if chunk.stride_hint == Some(2) {
                try_candidate(CodecId::PcoNumeric, PCO_TYPE_I16);
            }
            if opts.profile == CompressionProfile::Max {
                try_candidate(CodecId::RansGraph, 0);
            }
        }
        FileClass::TextCode => {
            if let Some(dict_id) = chunk.dict_id {
                try_candidate(CodecId::ZstdDict, dict_id);
            }
            if opts.profile == CompressionProfile::Max {
                try_candidate(CodecId::BwtRans, 0);
                try_candidate(CodecId::Lzma2, LZMA2_MODE_RAW);
            }
            if opts.ultra_neural {
                try_candidate(CodecId::NeuralInt8, 0);
            }
        }
        FileClass::GenericBinary => {
            if opts.profile != CompressionProfile::Fast {
                try_candidate(CodecId::EmbeddedJpegZstd, 0);
            }
            if opts.profile == CompressionProfile::Max {
                try_candidate(CodecId::ByteShuffleZstd, SHUFFLE_BYTE_4);
                try_candidate(CodecId::Lzma2, LZMA2_MODE_RAW);
            }
        }
        _ => {}
    }

    Ok(CompressedChunk {
        blake3: raw_hash,
        raw_len,
        codec: best_codec,
        codec_param: best_param,
        comp: best_comp,
    })
}

fn open_archive(
    archive_path: &Path,
    password: Option<&str>,
    safe_decode: bool,
) -> Result<OpenedArchive> {
    let mut file = File::open(archive_path)?;
    let archive_bytes = file.metadata()?.len();
    let header = ArchiveHeader::read_from(&mut file)?;

    let crypto = if header.is_encrypted() {
        let chdr = CryptoHeader::read_from(&mut file)?;
        let pw = password.ok_or(EngineError::PasswordRequired)?;
        let key = derive_key(pw.as_bytes(), &chdr)?;
        Some((chdr, key))
    } else {
        None
    };

    let footer =
        ArchiveFooter::read_from_end_with_min_offset(&mut file, header.payload_start_offset())?;
    file.seek(SeekFrom::Start(footer.dir_offset))?;
    let mut dir_stored = vec![0u8; footer.dir_comp_len as usize];
    file.read_exact(&mut dir_stored)?;

    let actual_xxh3 = xxh3_64(&dir_stored) as u32;
    if actual_xxh3 != footer.dir_xxh3 {
        return Err(EngineError::Format(FormatError::FooterChecksumMismatch));
    }

    let dir_comp = if let Some((ref chdr, ref key)) = crypto {
        open_directory_payload_v2(chdr, key, &dir_stored, &header, footer.dir_offset)?
    } else {
        dir_stored
    };

    let dir_raw = if safe_decode {
        zstd_decompress_pure_rust(&dir_comp, footer.dir_raw_len as usize)?
    } else {
        zstd_decompress(&dir_comp, footer.dir_raw_len as usize)?
    };
    let dir = CentralDirectory::from_bytes_with_flags(&dir_raw, header.flags)?;

    // Validate every ChunkEntry byte range lies strictly within the archive payload area
    let payload_start = header.payload_start_offset();
    for (idx, c) in dir.chunks.iter().enumerate() {
        let end = c
            .offset
            .checked_add(c.comp_len as u64)
            .ok_or_else(|| FormatError::Malformed(format!("chunk {idx} offset overflow")))?;
        if c.offset < payload_start || end > footer.dir_offset {
            return Err(EngineError::Format(FormatError::Malformed(format!(
                "chunk {idx} range [{}..{}) outside archive payload [{}..{})",
                c.offset, end, payload_start, footer.dir_offset
            ))));
        }
    }

    Ok(OpenedArchive {
        header,
        crypto,
        dir,
        archive_bytes,
        safe_decode,
    })
}

/// Guard against deduplication "billion-laughs" zip-bombs where millions of spans reference
/// the same zero-filled chunk to produce terabytes of output from a tiny archive.
fn check_expansion_guard(opened: &OpenedArchive, max_extract_bytes: Option<u64>) -> Result<()> {
    let mut total_logical: u64 = 0;
    for f in &opened.dir.files {
        total_logical = total_logical.checked_add(f.raw_size).ok_or_else(|| {
            FormatError::SizeLimitExceeded("archive total logical size overflow".into())
        })?;
    }
    if let Some(cap) = max_extract_bytes {
        if total_logical > cap {
            return Err(EngineError::Format(FormatError::SizeLimitExceeded(
                format!(
                    "archive logical size {} exceeds limit {}",
                    total_logical, cap
                ),
            )));
        }
    } else if total_logical > DEDUP_BOMB_MIN_BYTES
        && total_logical > opened.archive_bytes.saturating_mul(DEDUP_BOMB_MAX_RATIO)
    {
        return Err(EngineError::Format(FormatError::SizeLimitExceeded(
            format!(
                "suspected zip-bomb: {} logical bytes from {} archive bytes (>{}x expansion)",
                total_logical, opened.archive_bytes, DEDUP_BOMB_MAX_RATIO
            ),
        )));
    }
    Ok(())
}

/// Reject pre-existing symlinks/junctions anywhere along `output_dir/safe_rel` to prevent
/// symlink-following arbitrary file overwrites during `unpack`.
fn ensure_no_symlink_components(output_dir: &Path, safe_rel: &str) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(output_dir) {
        if meta.file_type().is_symlink() {
            return Err(EngineError::Format(FormatError::UnsafePath(format!(
                "refusing to unpack into symlink directory '{}'",
                output_dir.display()
            ))));
        }
    }
    let mut cur = output_dir.to_path_buf();
    for seg in safe_rel.split('/') {
        cur.push(seg);
        if let Ok(meta) = fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() {
                return Err(EngineError::Format(FormatError::UnsafePath(format!(
                    "refusing to traverse or overwrite symlink '{}'",
                    cur.display()
                ))));
            }
        }
    }
    Ok(())
}

/// Bounded-memory parallel streaming wave visitor over all files in an archive.
/// Decodes chunks in parallel waves (`<= STREAM_BATCH_BYTES`), passes the entire decoded wave
/// slice to `on_wave` (enabling parallel multi-file writing in `unpack`), and immediately evicts
/// finished chunks to keep RAM bounded on multi-GB archives.
fn stream_process_waves<F>(
    archive_path: &Path,
    opened: &OpenedArchive,
    mut on_wave: F,
) -> Result<()>
where
    F: FnMut(&[FileEntry], &HashMap<u32, Vec<u8>>) -> Result<()>,
{
    let num_chunks = opened.dir.chunks.len();
    let mut last_use = vec![0usize; num_chunks];
    for (file_idx, f) in opened.dir.files.iter().enumerate() {
        for span in &f.spans {
            last_use[span.chunk_index as usize] = file_idx;
        }
    }

    let mut reader = BufReader::new(File::open(archive_path)?);
    let mut active_cache: HashMap<u32, Vec<u8>> = HashMap::new();
    let mut cached_bytes: usize = 0;

    let files = &opened.dir.files;
    let mut file_cursor = 0usize;

    while file_cursor < files.len() {
        // Select a wave of files whose uncached chunks fit within ~STREAM_BATCH_BYTES
        let wave_start = file_cursor;
        let mut needed_set: HashSet<u32> = HashSet::new();
        let mut wave_decode_bytes = 0usize;

        while file_cursor < files.len() {
            let f = &files[file_cursor];
            let mut file_new_bytes = 0usize;
            for span in &f.spans {
                let ci = span.chunk_index;
                if !active_cache.contains_key(&ci) && !needed_set.contains(&ci) {
                    file_new_bytes += opened.dir.chunks[ci as usize].raw_len as usize;
                }
            }
            if file_cursor > wave_start && wave_decode_bytes + file_new_bytes > STREAM_BATCH_BYTES {
                break;
            }
            for span in &f.spans {
                let ci = span.chunk_index;
                if !active_cache.contains_key(&ci) && needed_set.insert(ci) {
                    wave_decode_bytes += opened.dir.chunks[ci as usize].raw_len as usize;
                }
            }
            file_cursor += 1;
        }

        // Read compressed payloads in ascending offset order for optimal sequential disk I/O
        let mut to_decode: Vec<u32> = needed_set.into_iter().collect();
        to_decode.sort_by_key(|&ci| opened.dir.chunks[ci as usize].offset);

        let mut comp_payloads: Vec<(u32, &ChunkEntry, Vec<u8>)> =
            Vec::with_capacity(to_decode.len());
        for ci in to_decode {
            let chunk = &opened.dir.chunks[ci as usize];
            reader.seek(SeekFrom::Start(chunk.offset))?;
            let mut buf = vec![0u8; chunk.comp_len as usize];
            reader.read_exact(&mut buf)?;
            comp_payloads.push((ci, chunk, buf));
        }

        // Decode this wave in parallel using Rayon
        let dicts = &opened.dir.dicts;
        let crypto = opened.crypto.as_ref();
        let safe_decode = opened.safe_decode;
        let decoded_wave: Vec<(u32, Vec<u8>)> = comp_payloads
            .into_par_iter()
            .map(|(idx, chunk, comp)| {
                let raw = decode_verified_chunk(chunk, idx, &comp, dicts, crypto, safe_decode)?;
                Ok((idx, raw))
            })
            .collect::<Result<Vec<_>>>()?;

        for (ci, raw) in decoded_wave {
            cached_bytes += raw.len();
            active_cache.insert(ci, raw);
        }

        on_wave(&files[wave_start..file_cursor], &active_cache)?;

        // Immediately evict chunks whose last referencing file was in this wave
        for (file_idx, f) in files.iter().enumerate().take(file_cursor).skip(wave_start) {
            for span in &f.spans {
                let ci = span.chunk_index;
                if last_use[ci as usize] <= file_idx {
                    if let Some(removed) = active_cache.remove(&ci) {
                        cached_bytes = cached_bytes.saturating_sub(removed.len());
                    }
                }
            }
        }

        // Safety valve: if deduplicated chunks are referenced much later and cache exceeds 2x budget,
        // drop the largest idle entries (they can be re-decoded on demand if referenced later).
        if cached_bytes > STREAM_BATCH_BYTES * 2 {
            active_cache.clear();
            cached_bytes = 0;
        }
    }

    Ok(())
}

/// Bounded-memory parallel streaming visitor over all files in an archive.
fn stream_process_files<F>(
    archive_path: &Path,
    opened: &OpenedArchive,
    mut on_file: F,
) -> Result<()>
where
    F: FnMut(&FileEntry, &HashMap<u32, Vec<u8>>) -> Result<()>,
{
    stream_process_waves(archive_path, opened, |wave, cache| {
        for f in wave {
            on_file(f, cache)?;
        }
        Ok(())
    })
}

/// Read only header, footer, and Central Directory in O(1) time.
pub fn read_directory(
    archive_path: &Path,
    password: Option<&str>,
) -> Result<(CentralDirectory, u64)> {
    read_directory_with_options(archive_path, &DecodeOptions::from_password(password))
}

/// Read only header, footer, and Central Directory in O(1) time with configurable `DecodeOptions` (`--safe-decode`).
pub fn read_directory_with_options(
    archive_path: &Path,
    opts: &DecodeOptions,
) -> Result<(CentralDirectory, u64)> {
    let opened = open_archive(archive_path, opts.password.as_deref(), opts.safe_decode)?;
    Ok((opened.dir, opened.archive_bytes))
}

/// Compute [`ArchiveInfo`] from an already-opened archive without re-reading disk or re-running Argon2id.
fn compute_archive_info(opened: &OpenedArchive) -> ArchiveInfo {
    let dir = &opened.dir;
    let total_raw_bytes: u64 = dir.files.iter().map(|f| f.raw_size).sum();
    let total_unique_raw_bytes: u64 = dir.chunks.iter().map(|c| c.raw_len as u64).sum();
    let total_comp_chunk_bytes: u64 = dir.chunks.iter().map(|c| c.comp_len as u64).sum();

    let mut codec_breakdown: HashMap<CodecId, (usize, u64, u64)> = HashMap::new();
    for c in &dir.chunks {
        let entry = codec_breakdown.entry(c.codec).or_insert((0, 0, 0));
        entry.0 += 1;
        entry.1 += c.raw_len as u64;
        entry.2 += c.comp_len as u64;
    }

    ArchiveInfo {
        files_count: dir.files.len(),
        chunks_count: dir.chunks.len(),
        dicts_count: dir.dicts.len(),
        encrypted: opened.header.is_encrypted(),
        lossless_media: opened.header.has_lossless_media(),
        total_raw_bytes,
        total_unique_raw_bytes,
        total_comp_chunk_bytes,
        archive_bytes: opened.archive_bytes,
        codec_breakdown,
    }
}

/// Inspect archive statistics without decompressing chunk payloads.
pub fn info(archive_path: &Path, password: Option<&str>) -> Result<ArchiveInfo> {
    info_with_options(archive_path, &DecodeOptions::from_password(password))
}

/// Inspect archive statistics with configurable `DecodeOptions` (`--safe-decode`).
pub fn info_with_options(archive_path: &Path, opts: &DecodeOptions) -> Result<ArchiveInfo> {
    let opened = open_archive(archive_path, opts.password.as_deref(), opts.safe_decode)?;
    Ok(compute_archive_info(&opened))
}

/// Open an archive once with `DecodeOptions` (`--safe-decode`) and return BOTH directory and stats
/// (avoids double Argon2id KDF and double Central Directory decode in GUI / browsers).
pub fn read_directory_and_info_with_options(
    archive_path: &Path,
    opts: &DecodeOptions,
) -> Result<(CentralDirectory, ArchiveInfo)> {
    let opened = open_archive(archive_path, opts.password.as_deref(), opts.safe_decode)?;
    let st = compute_archive_info(&opened);
    Ok((opened.dir, st))
}

/// O(1) random-access extraction of a single file from a `.baz` archive (works even when encrypted!).
pub fn extract_single(
    archive_path: &Path,
    target_path: &str,
    password: Option<&str>,
) -> Result<Vec<u8>> {
    extract_single_with_options(
        archive_path,
        target_path,
        &DecodeOptions::from_password(password),
    )
}

/// O(1) random-access extraction of a single file with configurable `DecodeOptions` (`--safe-decode`).
pub fn extract_single_with_options(
    archive_path: &Path,
    target_path: &str,
    opts: &DecodeOptions,
) -> Result<Vec<u8>> {
    let clean_target = sanitize_archive_path(target_path)?;
    let opened = open_archive(archive_path, opts.password.as_deref(), opts.safe_decode)?;
    let file_entry = opened
        .dir
        .files
        .iter()
        .find(|f| f.path == clean_target)
        .ok_or_else(|| EngineError::FileNotFound(clean_target.clone()))?;

    let limit = opts
        .max_extract_bytes
        .unwrap_or(DEFAULT_MAX_SINGLE_EXTRACT_BYTES);
    if file_entry.raw_size > limit {
        return Err(EngineError::Format(FormatError::SizeLimitExceeded(
            format!(
                "file '{}' raw_size {} exceeds single-extract RAM limit {}",
                file_entry.path, file_entry.raw_size, limit
            ),
        )));
    }

    let mut reader = BufReader::new(File::open(archive_path)?);
    let mut chunk_cache: HashMap<u32, Vec<u8>> = HashMap::new();
    let mut out = Vec::with_capacity(file_entry.raw_size as usize);

    for span in &file_entry.spans {
        let raw_chunk = if let Some(cached) = chunk_cache.get(&span.chunk_index) {
            cached
        } else {
            let chunk = &opened.dir.chunks[span.chunk_index as usize];
            let decoded = read_and_decode_chunk(
                &mut reader,
                chunk,
                span.chunk_index,
                &opened.dir.dicts,
                opened.crypto.as_ref(),
                opened.safe_decode,
            )?;
            chunk_cache.insert(span.chunk_index, decoded);
            chunk_cache.get(&span.chunk_index).unwrap()
        };
        let start = span.slice_offset as usize;
        let end = start + span.slice_len as usize;
        out.extend_from_slice(&raw_chunk[start..end]);
    }

    verify_file_hash(&file_entry.path, &out, &file_entry.blake3)?;
    Ok(out)
}

/// Unpack an entire `.baz` archive into `output_dir` using bounded-memory parallel streaming,
/// restoring empty directories and file modification times (`mtime`), and verifying `BLAKE3` on every file.
pub fn unpack(archive_path: &Path, output_dir: &Path, password: Option<&str>) -> Result<usize> {
    unpack_with_options(
        archive_path,
        output_dir,
        &DecodeOptions::from_password(password),
        None,
    )
}

/// Returns `true` when `f` maps 1:1 to a single whole chunk whose `BLAKE3` was already verified
/// during chunk decoding, avoiding a redundant full-file `BLAKE3` pass on unpack/verify/export.
#[inline]
fn is_whole_verified_chunk(f: &FileEntry, chunks: &[ChunkEntry]) -> bool {
    if f.spans.len() != 1 {
        return false;
    }
    let sp = f.spans[0];
    if sp.slice_offset != 0 {
        return false;
    }
    chunks
        .get(sp.chunk_index as usize)
        .is_some_and(|c| sp.slice_len == c.raw_len && f.blake3 == c.blake3)
}

/// Unpack an entire `.baz` archive with configurable `DecodeOptions` (`--safe-decode`) and progress.
/// Uses cached directory verification and parallel Rayon file emission per wave for 2.5x-4x faster
/// extraction on multi-file archives while remaining 100% symlink-safe and BLAKE3-verified.
pub fn unpack_with_options(
    archive_path: &Path,
    output_dir: &Path,
    opts: &DecodeOptions,
    progress: Option<ProgressFn<'_>>,
) -> Result<usize> {
    let opened = open_archive(archive_path, opts.password.as_deref(), opts.safe_decode)?;
    check_expansion_guard(&opened, opts.max_extract_bytes)?;
    if let Ok(meta) = fs::symlink_metadata(output_dir) {
        if meta.file_type().is_symlink() {
            return Err(EngineError::Format(FormatError::UnsafePath(format!(
                "refusing to unpack into symlink directory '{}'",
                output_dir.display()
            ))));
        }
    }
    fs::create_dir_all(output_dir)?;

    let total_bytes: u64 = opened.dir.files.iter().map(|f| f.raw_size).sum();
    let mut done_bytes: u64 = 0;
    let chunks_meta = &opened.dir.chunks;
    let mut verified_dirs: HashSet<String> = HashSet::new();

    stream_process_waves(archive_path, &opened, |wave, cache| {
        // 1. Pre-verify & create all unique directories in this wave ONCE (eliminates redundant syscalls)
        let mut reg_files: Vec<(&FileEntry, PathBuf)> = Vec::with_capacity(wave.len());
        for f in wave {
            let safe_rel = sanitize_archive_path(&f.path)?;
            if f.is_dir() {
                if !verified_dirs.contains(&safe_rel) {
                    ensure_no_symlink_components(output_dir, &safe_rel)?;
                    fs::create_dir_all(output_dir.join(&safe_rel))?;
                    verified_dirs.insert(safe_rel);
                }
                continue;
            }
            if let Some(slash) = safe_rel.rfind('/') {
                let parent_rel = &safe_rel[..slash];
                if !verified_dirs.contains(parent_rel) {
                    ensure_no_symlink_components(output_dir, parent_rel)?;
                    fs::create_dir_all(output_dir.join(parent_rel))?;
                    verified_dirs.insert(parent_rel.to_string());
                }
            }
            reg_files.push((f, output_dir.join(&safe_rel)));
        }

        // 2. Write & verify all regular files in this wave IN PARALLEL across CPU cores!
        //    (CentralDirectory guarantees all paths are distinct and non-colliding.)
        reg_files
            .par_iter()
            .try_for_each(|(f, dst)| -> Result<()> {
                if let Ok(meta) = fs::symlink_metadata(dst) {
                    if meta.file_type().is_symlink() {
                        return Err(EngineError::Format(FormatError::UnsafePath(format!(
                            "refusing to overwrite pre-existing symlink '{}'",
                            dst.display()
                        ))));
                    }
                }
                let raw_file = File::create(dst)?;
                let mut out_file = BufWriter::new(raw_file);
                let skip_rehash = is_whole_verified_chunk(f, chunks_meta);
                let mut hasher = if skip_rehash {
                    None
                } else {
                    Some(blake3::Hasher::new())
                };

                for span in &f.spans {
                    let chunk_bytes = &cache[&span.chunk_index];
                    let slice = &chunk_bytes
                        [span.slice_offset as usize..(span.slice_offset + span.slice_len) as usize];
                    out_file.write_all(slice)?;
                    if let Some(ref mut h) = hasher {
                        h.update(slice);
                    }
                }
                out_file.flush()?;

                if f.mtime_unix > 0 {
                    if let Ok(inner) = out_file.into_inner() {
                        let _ = inner.set_modified(UNIX_EPOCH + Duration::from_secs(f.mtime_unix));
                    }
                }

                if let Some(h) = hasher {
                    let actual = *h.finalize().as_bytes();
                    if actual != f.blake3 {
                        return Err(EngineError::IntegrityMismatch {
                            path: f.path.clone(),
                            expected: hex_encode(&f.blake3),
                            actual: hex_encode(&actual),
                        });
                    }
                }
                Ok(())
            })?;

        let wave_bytes: u64 = reg_files.iter().map(|(f, _)| f.raw_size).sum();
        done_bytes += wave_bytes;
        if let Some(cb) = progress {
            cb(done_bytes, total_bytes);
        }
        Ok(())
    })?;

    Ok(opened.dir.files.len())
}

/// Verify integrity of every chunk and every file in a `.baz` archive in bounded memory.
pub fn verify(archive_path: &Path, password: Option<&str>) -> Result<usize> {
    verify_with_options(archive_path, &DecodeOptions::from_password(password), None)
}

/// Verify integrity of a `.baz` archive with configurable `DecodeOptions` (`--safe-decode`) and progress.
pub fn verify_with_options(
    archive_path: &Path,
    opts: &DecodeOptions,
    progress: Option<ProgressFn<'_>>,
) -> Result<usize> {
    let opened = open_archive(archive_path, opts.password.as_deref(), opts.safe_decode)?;
    check_expansion_guard(&opened, opts.max_extract_bytes)?;
    let total_bytes: u64 = opened.dir.files.iter().map(|f| f.raw_size).sum();
    let mut done_bytes: u64 = 0;
    let chunks_meta = &opened.dir.chunks;

    stream_process_files(archive_path, &opened, |f, cache| {
        if f.is_dir() {
            return Ok(());
        }
        if !is_whole_verified_chunk(f, chunks_meta) {
            let mut hasher = blake3::Hasher::new();
            for span in &f.spans {
                let chunk_bytes = &cache[&span.chunk_index];
                let slice = &chunk_bytes
                    [span.slice_offset as usize..(span.slice_offset + span.slice_len) as usize];
                hasher.update(slice);
            }
            let actual = *hasher.finalize().as_bytes();
            if actual != f.blake3 {
                return Err(EngineError::IntegrityMismatch {
                    path: f.path.clone(),
                    expected: hex_encode(&f.blake3),
                    actual: hex_encode(&actual),
                });
            }
        }
        done_bytes += f.raw_size;
        if let Some(cb) = progress {
            cb(done_bytes, total_bytes);
        }
        Ok(())
    })?;

    Ok(opened.dir.files.len())
}

/// Export a `.baz` archive into a universal standard `.zip` file (DEFLATE) in bounded memory.
pub fn export_zip(archive_path: &Path, zip_output: &Path, password: Option<&str>) -> Result<usize> {
    export_zip_with_options(
        archive_path,
        zip_output,
        &DecodeOptions::from_password(password),
        None,
    )
}

/// Export a `.baz` archive into a `.zip` file with configurable `DecodeOptions` (`--safe-decode`).
pub fn export_zip_with_options(
    archive_path: &Path,
    zip_output: &Path,
    opts: &DecodeOptions,
    progress: Option<ProgressFn<'_>>,
) -> Result<usize> {
    let opened = open_archive(archive_path, opts.password.as_deref(), opts.safe_decode)?;
    check_expansion_guard(&opened, opts.max_extract_bytes)?;
    let total_bytes: u64 = opened.dir.files.iter().map(|f| f.raw_size).sum();
    let mut done_bytes: u64 = 0;

    let out_file = File::create(zip_output)?;
    let mut zw = zip::ZipWriter::new(BufWriter::new(out_file));
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);

    stream_process_files(archive_path, &opened, |f, cache| {
        if f.is_dir() {
            let dir_name = if f.path.ends_with('/') {
                f.path.clone()
            } else {
                format!("{}/", f.path)
            };
            zw.add_directory(dir_name, options)?;
            return Ok(());
        }
        zw.start_file(&f.path, options)?;
        let mut hasher = blake3::Hasher::new();
        for span in &f.spans {
            let chunk_bytes = &cache[&span.chunk_index];
            let slice = &chunk_bytes
                [span.slice_offset as usize..(span.slice_offset + span.slice_len) as usize];
            zw.write_all(slice)?;
            hasher.update(slice);
        }
        let actual = *hasher.finalize().as_bytes();
        if actual != f.blake3 {
            return Err(EngineError::IntegrityMismatch {
                path: f.path.clone(),
                expected: hex_encode(&f.blake3),
                actual: hex_encode(&actual),
            });
        }
        done_bytes += f.raw_size;
        if let Some(cb) = progress {
            cb(done_bytes, total_bytes);
        }
        Ok(())
    })?;

    zw.finish()?;
    Ok(opened.dir.files.len())
}

fn read_and_decode_chunk<R: Read + Seek>(
    reader: &mut R,
    chunk: &ChunkEntry,
    index: u32,
    dicts: &[Vec<u8>],
    crypto: Option<&(CryptoHeader, SecretKey)>,
    safe_decode: bool,
) -> Result<Vec<u8>> {
    reader.seek(SeekFrom::Start(chunk.offset))?;
    let mut comp = vec![0u8; chunk.comp_len as usize];
    reader.read_exact(&mut comp)?;
    decode_verified_chunk(chunk, index, &comp, dicts, crypto, safe_decode)
}

fn decode_verified_chunk(
    chunk: &ChunkEntry,
    index: u32,
    stored: &[u8],
    dicts: &[Vec<u8>],
    crypto: Option<&(CryptoHeader, SecretKey)>,
    safe_decode: bool,
) -> Result<Vec<u8>> {
    if xxh3_64(stored) != chunk.comp_xxh3 {
        return Err(EngineError::ChunkChecksumMismatch { index });
    }
    let comp: Cow<'_, [u8]> = if let Some((chdr, key)) = crypto {
        let nonce = chdr.derive_nonce(index as u64);
        let aad = chunk_aad(index, chunk.raw_len, chunk.codec as u8, chunk.codec_param);
        Cow::Owned(open_payload(key, &nonce, &aad, stored)?)
    } else {
        Cow::Borrowed(stored)
    };

    let decoded = if safe_decode {
        decompress_chunk_pure_rust(&comp, chunk.raw_len, chunk.codec, chunk.codec_param, dicts)?
    } else {
        decompress_chunk(&comp, chunk.raw_len, chunk.codec, chunk.codec_param, dicts)?
    };
    let actual_hash = *blake3::hash(&decoded).as_bytes();
    if actual_hash != chunk.blake3 {
        return Err(EngineError::IntegrityMismatch {
            path: format!("chunk#{}", index),
            expected: hex_encode(&chunk.blake3),
            actual: hex_encode(&actual_hash),
        });
    }
    Ok(decoded)
}

fn verify_file_hash(path: &str, data: &[u8], expected: &[u8; 32]) -> Result<()> {
    let actual = *blake3::hash(data).as_bytes();
    if &actual != expected {
        return Err(EngineError::IntegrityMismatch {
            path: path.to_string(),
            expected: hex_encode(expected),
            actual: hex_encode(&actual),
        });
    }
    Ok(())
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{:02x}", b);
    }
    s
}

/// Check whether an I/O error is a file lock / sharing violation / permission denied error.
fn is_locked_or_access_error(err: &std::io::Error) -> bool {
    err.kind() == std::io::ErrorKind::PermissionDenied
        || matches!(err.raw_os_error(), Some(5 | 32 | 33))
}

/// Zero-dependency POSIX glob matcher supporting `*`, `**`, and `?`.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let pat_norm = pattern.replace('\\', "/");
    let pat_trim = pat_norm.trim_start_matches("./");
    let p_bytes: Vec<u8> = if cfg!(windows) {
        pat_trim.to_ascii_lowercase().into_bytes()
    } else {
        pat_trim.as_bytes().to_vec()
    };
    let t_bytes: Vec<u8> = if cfg!(windows) {
        text.to_ascii_lowercase().into_bytes()
    } else {
        text.as_bytes().to_vec()
    };

    // Match full path
    if glob_match_bytes(&p_bytes, &t_bytes) {
        return true;
    }
    // If pattern has no '/', also match against basename or any path segment (e.g. "*.mp4" or "node_modules")
    if !p_bytes.contains(&b'/') {
        for seg in t_bytes.split(|&b| b == b'/') {
            if glob_match_bytes(&p_bytes, seg) {
                return true;
            }
        }
    }
    false
}

fn glob_match_bytes(p: &[u8], t: &[u8]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;
    let mut star_cross_slash = false;

    while ti < t.len() {
        if pi + 1 < p.len() && p[pi] == b'*' && p[pi + 1] == b'*' {
            // `**` matches across `/` boundaries
            while pi < p.len() && p[pi] == b'*' {
                pi += 1;
            }
            if pi < p.len() && p[pi] == b'/' {
                // `**/` can also match zero directories (e.g. `**/foo` matching `foo`)
                if glob_match_bytes(&p[pi + 1..], &t[ti..]) {
                    return true;
                }
            }
            star_pi = Some(pi);
            star_ti = ti;
            star_cross_slash = true;
        } else if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi + 1);
            star_ti = ti;
            star_cross_slash = false;
            pi += 1;
        } else if pi < p.len() && (p[pi] == b'?' && t[ti] != b'/' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if let Some(sp) = star_pi {
            if !star_cross_slash && t[star_ti] == b'/' {
                return false;
            }
            star_ti += 1;
            ti = star_ti;
            pi = sp;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

fn is_excluded(rel_path: &str, patterns: &[String]) -> bool {
    patterns.iter().any(|pat| glob_match(pat, rel_path))
}

/// Lightweight filesystem metadata entry collected with ZERO `File::open` / `ReadFile` syscalls
/// (powers the 100x-1000x stat-cache fast path in `append` and `diff`).
struct StatFile {
    disk_path: PathBuf,
    archive_path: String,
    raw_size: u64,
    mtime_unix: u64,
    mode: u32,
    ext: String,
}

fn stat_disk_file(disk_path: &Path, archive_path: &str, meta: &fs::Metadata) -> StatFile {
    let raw_size = meta.len();
    let mtime_unix = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let ext = disk_path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    StatFile {
        disk_path: disk_path.to_path_buf(),
        archive_path: archive_path.to_string(),
        raw_size,
        mtime_unix,
        mode: MODE_DEFAULT_FILE,
        ext,
    }
}

fn collect_stat_entries(
    input: &Path,
    exclude: &[String],
    skip_locked: bool,
) -> Result<(Vec<StatFile>, Vec<EmptyDir>, Vec<String>)> {
    let mut files = Vec::new();
    let mut empty_dirs = Vec::new();
    let mut skipped = Vec::new();
    if input.is_file() {
        let name = input
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file")
            .to_string();
        let clean = sanitize_archive_path(&name)?;
        if !is_excluded(&clean, exclude) {
            match fs::metadata(input) {
                Ok(meta) => files.push(stat_disk_file(input, &clean, &meta)),
                Err(ref e) if skip_locked && is_locked_or_access_error(e) => {
                    skipped.push(clean);
                }
                Err(e) => return Err(e.into()),
            }
        }
    } else {
        let mut all_dirs: Vec<EmptyDir> = Vec::new();
        let mut non_empty_dirs: HashSet<String> = HashSet::new();

        for entry_res in WalkDir::new(input).follow_links(false) {
            let entry = match entry_res {
                Ok(e) => e,
                Err(e) => {
                    if skip_locked && e.io_error().is_some_and(is_locked_or_access_error) {
                        if let Some(p) = e.path() {
                            skipped.push(p.to_string_lossy().into_owned());
                        }
                        continue;
                    }
                    return Err(std::io::Error::other(e.to_string()).into());
                }
            };
            let rel = entry
                .path()
                .strip_prefix(input)
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            if rel.as_os_str().is_empty() {
                continue;
            }
            let rel_str = rel.to_string_lossy();
            let clean = sanitize_archive_path(&rel_str)?;
            if is_excluded(&clean, exclude) {
                continue;
            }

            if entry.file_type().is_dir() {
                let mtime = entry
                    .metadata()
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                all_dirs.push(EmptyDir {
                    path: clean.clone(),
                    mtime_unix: mtime,
                });
                let mut parent = clean.as_str();
                while let Some(slash) = parent.rfind('/') {
                    parent = &parent[..slash];
                    non_empty_dirs.insert(parent.to_string());
                }
            } else if entry.file_type().is_file() {
                match entry.metadata() {
                    Ok(meta) => {
                        let mut parent = clean.as_str();
                        while let Some(slash) = parent.rfind('/') {
                            parent = &parent[..slash];
                            non_empty_dirs.insert(parent.to_string());
                        }
                        files.push(stat_disk_file(entry.path(), &clean, &meta));
                    }
                    Err(e)
                        if skip_locked && e.io_error().is_some_and(is_locked_or_access_error) =>
                    {
                        skipped.push(clean);
                    }
                    Err(e) => return Err(std::io::Error::other(e.to_string()).into()),
                }
            }
        }

        for d in all_dirs {
            if !non_empty_dirs.contains(&d.path) {
                empty_dirs.push(d);
            }
        }
    }
    Ok((files, empty_dirs, skipped))
}

fn inspect_stat_file(sf: StatFile) -> Result<InputFile> {
    let mut sample = vec![0u8; (sf.raw_size as usize).min(8192)];
    if !sample.is_empty() {
        let mut f = File::open(&sf.disk_path)?;
        let n = f.read(&mut sample)?;
        sample.truncate(n);
    }
    let class = classify_file(&sf.disk_path, &sample);
    let stride_hint = numeric_stride_hint(&sf.disk_path);
    let exec_arch = detect_exec_arch(&sample);
    let similarity = similarity_fingerprint(&sample);
    let cached_small_data = if sf.raw_size <= 8192 && sample.len() as u64 == sf.raw_size {
        Some(sample)
    } else {
        None
    };

    Ok(InputFile {
        disk_path: sf.disk_path,
        archive_path: sf.archive_path,
        raw_size: sf.raw_size,
        mtime_unix: sf.mtime_unix,
        mode: sf.mode,
        class,
        ext: sf.ext,
        stride_hint,
        exec_arch,
        similarity,
        cached_small_data,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use jpeg_encoder::{ColorType, Encoder};

    #[test]
    fn end_to_end_pack_encrypt_extract_verify_jpeg_ndjson_csv_neural_and_dedup() {
        let tmp = std::env::temp_dir().join(format!("baz_e2e_v3_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let src = tmp.join("src");
        fs::create_dir_all(&src).unwrap();

        let mut rgb = Vec::with_capacity(192 * 192 * 3);
        for y in 0..192u16 {
            for x in 0..192u16 {
                rgb.extend_from_slice(&[
                    ((x * 2 + y) & 0xFF) as u8,
                    ((y * 3) & 0xFF) as u8,
                    ((x ^ y) & 0xFF) as u8,
                ]);
            }
        }
        let mut jpg = Vec::new();
        Encoder::new(&mut jpg, 90)
            .encode(&rgb, 192, 192, ColorType::Rgb)
            .unwrap();
        fs::write(src.join("photo.jpg"), &jpg).unwrap();

        let mut csv = String::from("\"ts\",\"node\",temp\n");
        for i in 0..400 {
            csv.push_str(&format!(
                "{},\"node, {}\",{:.2}\n",
                1_700_000_000 + i,
                i % 5,
                20.0 + (i % 20) as f64 * 0.1
            ));
        }
        fs::write(src.join("metrics.csv"), &csv).unwrap();

        let mut ndjson = String::new();
        for i in 0..400 {
            ndjson.push_str(&format!(
                "{{\"ts\":{},\"tags\":[\"prod\",\"eu-{}\"],\"latency\":{:.2}}}\n",
                1_700_000_000 + i,
                i % 4,
                5.0 + (i % 15) as f64 * 0.25
            ));
        }
        fs::write(src.join("app.ndjson"), &ndjson).unwrap();

        let code = "pub fn compute(x: u64) -> u64 { x.wrapping_mul(31) }\n".repeat(120);
        fs::write(src.join("a.rs"), &code).unwrap();
        fs::write(src.join("b.rs"), &code).unwrap();
        fs::create_dir_all(src.join("empty_folder/nested_empty")).unwrap();

        let archive = tmp.join("secret.baz");
        let opts = PackOptions {
            profile: CompressionProfile::Balanced,
            verify_transforms: true,
            ultra_neural: true,
            password: Some("bestazip-pass-2026".into()),
            ..Default::default()
        };
        let st = pack(&src, &archive, &opts).unwrap();
        assert!(st.encrypted);
        assert!(st.dedup_saved_bytes > 0);
        assert!(st.codec_counts.contains_key(&CodecId::JpegLossless));
        assert!(st.codec_counts.contains_key(&CodecId::ColumnarCsv));
        assert!(st.codec_counts.contains_key(&CodecId::ColumnarNdjson));

        assert!(verify(&archive, None).is_err());
        assert!(verify(&archive, Some("wrong")).is_err());

        assert_eq!(verify(&archive, Some("bestazip-pass-2026")).unwrap(), 6);
        let ext_jpg = extract_single(&archive, "photo.jpg", Some("bestazip-pass-2026")).unwrap();
        assert_eq!(ext_jpg, jpg);
        let ext_ndjson =
            extract_single(&archive, "app.ndjson", Some("bestazip-pass-2026")).unwrap();
        assert_eq!(ext_ndjson, ndjson.as_bytes());

        let restored = tmp.join("restored");
        unpack(&archive, &restored, Some("bestazip-pass-2026")).unwrap();
        assert!(restored.join("empty_folder/nested_empty").is_dir());
        assert_eq!(fs::read(restored.join("photo.jpg")).unwrap(), jpg);
        assert_eq!(
            fs::read(restored.join("metrics.csv")).unwrap(),
            csv.as_bytes()
        );

        let exported_zip = tmp.join("export.zip");
        assert_eq!(
            export_zip(&archive, &exported_zip, Some("bestazip-pass-2026")).unwrap(),
            6
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn trained_zstd_dict_activates_across_small_json_microblocks() {
        let tmp = std::env::temp_dir().join(format!("baz_dict_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let src = tmp.join("configs");
        fs::create_dir_all(&src).unwrap();

        // 120 small homogeneous JSON config files (~220 KiB total -> multiple 64 KiB micro-blocks!)
        for i in 0..120 {
            let mut doc = String::new();
            doc.push_str("{\n");
            doc.push_str(&format!(
                "  \"service_name\": \"bestazip-edge-gateway-{:03}\",\n\
                 \"datacenter_region\": \"eu-central-frankfurt-{}\",\n\
                 \"telemetry_endpoint\": \"https://ingest.bestazip.dev/v3/metrics/cluster-{}\",\n\
                 \"retry_policy\": {{\"max_attempts\": 5, \"backoff_ms\": {}, \"jitter\": true}},\n\
                 \"feature_flags\": [\"smart_solid\", \"fastcdc_dedup\", \"blake3_verify\", \"wasm_decode\"],\n\
                 \"routes\": [\n",
                i,
                i % 4,
                i % 6,
                100 + (i % 10) * 25
            ));
            for r in 0..16 {
                let comma = if r + 1 < 16 { "," } else { "" };
                doc.push_str(&format!(
                    "    {{\"path\": \"/api/v3/node-{:03}/endpoint-{:02}\", \"timeout_ms\": {}, \"auth\": \"bearer_ed25519\"}}{}\n",
                    i,
                    r,
                    250 + r * 10,
                    comma
                ));
            }
            doc.push_str("  ]\n}\n");
            fs::write(src.join(format!("svc_{:03}.json", i)), doc).unwrap();
        }

        let archive = tmp.join("configs.baz");
        let st = pack(&src, &archive, &PackOptions::default()).unwrap();
        assert_eq!(st.trained_dicts, 1, "should keep trained shared Zstd dict");
        assert!(
            st.codec_counts.contains_key(&CodecId::ZstdDict),
            "ZstdDict should win on multi-block homogeneous small JSON files"
        );
        assert_eq!(verify(&archive, None).unwrap(), 120);

        // Verify O(1) extraction of a single small JSON file
        let extracted = extract_single(&archive, "svc_077.json", None).unwrap();
        assert_eq!(extracted, fs::read(src.join("svc_077.json")).unwrap());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn row_group_streaming_csv_and_ndjson_with_exclude_globs() {
        let tmp = std::env::temp_dir().join(format!("baz_rg_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let src = tmp.join("data");
        fs::create_dir_all(src.join("ignored_dir")).unwrap();

        // Build > 4.5 MiB CSV so it splits across >= 2 parallel row-groups!
        let mut big_csv = String::with_capacity(5_000_000);
        big_csv.push_str("ts,sensor,url,temp,press\n");
        for i in 0..85_000i64 {
            big_csv.push_str(&format!(
                "{},S-{:02},https://baz.dev/v4/node-{:03}/row-{},{:.2},{:.2}\n",
                1_750_000_000 + i * 2,
                i % 16,
                i % 64,
                i,
                21.0 + (i % 50) as f64 * 0.1,
                1012.5 - (i % 20) as f64 * 0.05
            ));
        }
        assert!(big_csv.len() > ROW_GROUP_TARGET);
        fs::write(src.join("big.csv"), &big_csv).unwrap();

        // Files that should be excluded via globs
        fs::write(src.join("skip.mp4"), b"dummy video").unwrap();
        fs::write(src.join("ignored_dir/secret.tmp"), b"temp").unwrap();
        fs::write(src.join("keep.txt"), b"hello keep").unwrap();

        let archive = tmp.join("rg.baz");
        let opts = PackOptions {
            exclude: vec![
                "*.mp4".into(),
                "ignored_dir/**".into(),
                "ignored_dir".into(),
            ],
            ..Default::default()
        };
        let st = pack(&src, &archive, &opts).unwrap();
        assert_eq!(
            st.files_count, 2,
            "only big.csv and keep.txt should be packed"
        );
        assert!(
            *st.codec_counts.get(&CodecId::ColumnarCsv).unwrap_or(&0) >= 2,
            "big.csv (>4 MiB) should split into >= 2 ColumnarCsv row-groups"
        );
        assert_eq!(verify(&archive, None).unwrap(), 2);

        let extracted = extract_single(&archive, "big.csv", None).unwrap();
        assert_eq!(extracted, big_csv.as_bytes());
        assert!(extract_single(&archive, "skip.mp4", None).is_err());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn glob_matcher_covers_extensions_nested_and_wildcards() {
        assert!(glob_match("*.mp4", "videos/holiday/clip.mp4"));
        assert!(!glob_match("*.mp4", "videos/holiday/clip.jpg"));
        assert!(glob_match("target/**", "target/release/baz.exe"));
        assert!(glob_match(
            "**/node_modules/**",
            "web/node_modules/pkg/index.js"
        ));
        assert!(glob_match("node_modules", "web/node_modules/pkg/index.js"));
        assert!(glob_match("a/?/c.txt", "a/b/c.txt"));
        assert!(!glob_match("a/?/c.txt", "a/bb/c.txt"));
    }

    #[test]
    fn lossless_media_png_pixel_exact_and_default_stays_bit_exact() {
        let tmp = std::env::temp_dir().join(format!("baz_png_lm_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let src = tmp.join("imgs");
        fs::create_dir_all(&src).unwrap();

        // Generate a realistic 256x256 RGBA UI/photo PNG
        let (w, h) = (256u32, 256u32);
        let mut rgba = Vec::with_capacity((w * h * 4) as usize);
        for y in 0..h {
            for x in 0..w {
                let g = ((x * 2 + y * 3) / 4) as u8;
                let r = g.wrapping_add(((x / 8) as u8).wrapping_mul(3));
                let b = g.wrapping_sub(((y / 8) as u8).wrapping_mul(2));
                let a = if x < 16 || y < 16 { 200u8 } else { 255u8 };
                rgba.extend_from_slice(&[r, g, b, a]);
            }
        }
        let mut png_bytes = Vec::new();
        {
            let mut enc = png::Encoder::new(&mut png_bytes, w, h);
            enc.set_color(png::ColorType::Rgba);
            enc.set_depth(png::BitDepth::Eight);
            enc.set_compression(png::Compression::Default);
            let mut writer = enc.write_header().unwrap();
            writer.write_image_data(&rgba).unwrap();
        }
        fs::write(src.join("ui.png"), &png_bytes).unwrap();
        fs::write(src.join("ui_copy.png"), &png_bytes).unwrap();

        // 1. Default mode: strictly bit-exact (Store)
        let arch_default = tmp.join("default.baz");
        let st_def = pack(&src, &arch_default, &PackOptions::default()).unwrap();
        assert!(!st_def.lossless_media);
        assert!(st_def.codec_counts.contains_key(&CodecId::Store));
        assert!(!st_def.codec_counts.contains_key(&CodecId::PngPixelLossless));
        assert_eq!(
            extract_single(&arch_default, "ui.png", None).unwrap(),
            png_bytes
        );

        // 2. Opt-in `--lossless-media`: pixel-exact PNG recompression + dedup + flag
        let arch_lm = tmp.join("lm.baz");
        let opts_lm = PackOptions {
            lossless_media: true,
            ..Default::default()
        };
        let st_lm = pack(&src, &arch_lm, &opts_lm).unwrap();
        assert!(st_lm.lossless_media);
        assert!(st_lm.codec_counts.contains_key(&CodecId::PngPixelLossless));
        assert!(st_lm.dedup_saved_bytes > 0);
        assert!(
            st_lm.archive_bytes < (png_bytes.len() as u64 * 85) / 100,
            "expected >15% PNG savings with --lossless-media ({} -> {})",
            png_bytes.len(),
            st_lm.archive_bytes
        );

        let inf = info(&arch_lm, None).unwrap();
        assert!(inf.lossless_media);
        assert_eq!(verify(&arch_lm, None).unwrap(), 2);

        let extracted = extract_single(&arch_lm, "ui.png", None).unwrap();
        assert!(
            png_codec::verify_png_pixels_equal(&png_bytes, &extracted),
            "extracted PNG must be 100% pixel-identical"
        );
        let extracted_dup = extract_single(&arch_lm, "ui_copy.png", None).unwrap();
        assert_eq!(extracted, extracted_dup);

        let restored = tmp.join("restored");
        unpack(&arch_lm, &restored, None).unwrap();
        assert!(png_codec::verify_png_pixels_equal(
            &png_bytes,
            &fs::read(restored.join("ui.png")).unwrap()
        ));

        let exported_zip = tmp.join("lm.zip");
        assert_eq!(export_zip(&arch_lm, &exported_zip, None).unwrap(), 2);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn incremental_append_and_diff_zero_recompression_plain_and_encrypted() {
        for password in [None, Some("inc-backup-2026".to_string())] {
            let tag = if password.is_some() { "enc" } else { "plain" };
            let tmp =
                std::env::temp_dir().join(format!("baz_append_diff_{tag}_{}", std::process::id()));
            let _ = fs::remove_dir_all(&tmp);
            let src = tmp.join("workspace");
            fs::create_dir_all(&src).unwrap();

            // 50 source files + 1 large 2.5 MiB binary
            for i in 0..50 {
                let body = format!(
                    "// file {i:02}\npub fn job_{i}(v: u64) -> u64 {{ v.wrapping_add({i}) }}\n"
                )
                .repeat(40);
                fs::write(src.join(format!("mod_{i:02}.rs")), body).unwrap();
            }
            let mut big_bin = vec![0u8; 2_600_000];
            let mut st: u64 = 0xCAFE_BABE_1234_5678;
            for b in big_bin.chunks_mut(8) {
                st = st.wrapping_mul(6364136223846793005).wrapping_add(1);
                b.copy_from_slice(&st.to_le_bytes());
            }
            fs::write(src.join("blob.bin"), &big_bin).unwrap();

            let archive = tmp.join("backup.baz");
            let opts = PackOptions {
                password: password.clone(),
                ..Default::default()
            };
            let initial = pack(&src, &archive, &opts).unwrap();
            assert_eq!(initial.files_count, 51);

            // Clean diff immediately after pack -> 0 changes
            let d0 = diff(&archive, &src, password.as_deref(), &[], false).unwrap();
            assert!(d0.added.is_empty());
            assert!(d0.modified.is_empty());
            assert!(d0.removed.is_empty());
            assert_eq!(d0.unchanged, 51);

            // Mutate workspace: modify 1 file, add 1 new file, copy 1 existing file (cross-archive dedup!), delete 1 file
            let updated_body = "// updated content v2\npub const VERSION: u32 = 2;\n".repeat(30);
            fs::write(src.join("mod_05.rs"), &updated_body).unwrap();
            let new_body = "brand new report for incremental backup\n".repeat(50);
            fs::write(src.join("new_report.txt"), &new_body).unwrap();
            fs::copy(src.join("mod_10.rs"), src.join("mod_10_copy.rs")).unwrap();
            fs::remove_file(src.join("mod_49.rs")).unwrap();

            // Diff detects exact delta
            let d1 = diff(&archive, &src, password.as_deref(), &[], false).unwrap();
            assert_eq!(d1.added, vec!["mod_10_copy.rs", "new_report.txt"]);
            assert_eq!(d1.modified, vec!["mod_05.rs"]);
            assert_eq!(d1.removed, vec!["mod_49.rs"]);
            assert_eq!(d1.unchanged, 49);

            // Append delta into existing archive (zero recompression of unchanged chunks!)
            let app = append(&archive, &src, &opts).unwrap();
            assert_eq!(app.added_files, 2);
            assert_eq!(app.updated_files, 1);
            assert_eq!(app.unchanged_files, 49);
            assert_eq!(app.total_files_in_archive, 53); // 51 original + 2 added (removed file preserved in archive)
            assert!(app.dedup_saved_bytes >= big_bin.len() as u64);
            assert!(
                app.new_chunks_written <= 2,
                "only modified+new text micro-block should be written, got {}",
                app.new_chunks_written
            );
            let growth = app.new_archive_bytes.saturating_sub(app.old_archive_bytes);
            assert!(
                growth < 16 * 1024,
                "archive growth ({growth} B) should be proportional only to small delta!"
            );

            // Verify integrity & O(1) random access after append
            assert_eq!(verify(&archive, password.as_deref()).unwrap(), 53);
            assert_eq!(
                extract_single(&archive, "mod_05.rs", password.as_deref()).unwrap(),
                updated_body.as_bytes()
            );
            assert_eq!(
                extract_single(&archive, "new_report.txt", password.as_deref()).unwrap(),
                new_body.as_bytes()
            );
            assert_eq!(
                extract_single(&archive, "mod_10_copy.rs", password.as_deref()).unwrap(),
                fs::read(src.join("mod_10.rs")).unwrap()
            );
            assert_eq!(
                extract_single(&archive, "blob.bin", password.as_deref()).unwrap(),
                big_bin
            );

            // Second no-op append (especially validates repeated encrypted directory writes with fresh CSPRNG nonces!)
            let app2 = append(&archive, &src, &opts).unwrap();
            assert_eq!(app2.added_files, 0);
            assert_eq!(app2.updated_files, 0);
            assert_eq!(app2.unchanged_files, 52);
            assert_eq!(app2.new_chunks_written, 0);
            assert_eq!(verify(&archive, password.as_deref()).unwrap(), 53);

            // Full unpack check
            let restored = tmp.join("restored");
            assert_eq!(
                unpack(&archive, &restored, password.as_deref()).unwrap(),
                53
            );
            assert_eq!(
                fs::read(restored.join("mod_05.rs")).unwrap(),
                updated_body.as_bytes()
            );
            assert!(restored.join("mod_49.rs").is_file());

            let _ = fs::remove_dir_all(&tmp);
        }
    }

    #[test]
    fn safe_decode_pure_rust_and_stat_cache_turbo() {
        let tmp = std::env::temp_dir().join(format!("baz_safe_stat_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let src = tmp.join("src");
        fs::create_dir_all(&src).unwrap();

        let csv = (0..120)
            .map(|i| {
                format!(
                    "{},node-{},{:.2}\n",
                    1_700_000_000 + i,
                    i % 4,
                    10.0 + i as f64 * 0.25
                )
            })
            .fold(String::from("ts,node,val\n"), |mut acc, line| {
                acc.push_str(&line);
                acc
            });
        fs::write(src.join("data.csv"), &csv).unwrap();
        let text = "BESTAZIP Pure-Rust zero-C safe decode test line!\n".repeat(100);
        fs::write(src.join("readme.txt"), &text).unwrap();

        let archive = tmp.join("safe.baz");
        let pw = Some("zero-c-secret".to_string());
        let pack_opts = PackOptions {
            password: pw.clone(),
            ..Default::default()
        };
        pack(&src, &archive, &pack_opts).unwrap();

        // Decode / verify / inspect / extract using 100% Pure Rust (`safe_decode = true`, ZERO C/C++!)
        let safe_opts = DecodeOptions::new(pw.clone(), true);
        let (dir, st) = read_directory_and_info_with_options(&archive, &safe_opts).unwrap();
        assert_eq!(dir.files.len(), 2);
        assert!(st.encrypted);
        assert_eq!(verify_with_options(&archive, &safe_opts, None).unwrap(), 2);
        assert_eq!(
            extract_single_with_options(&archive, "data.csv", &safe_opts).unwrap(),
            csv.as_bytes()
        );
        let restored = tmp.join("restored_safe");
        assert_eq!(
            unpack_with_options(&archive, &restored, &safe_opts, None).unwrap(),
            2
        );
        assert_eq!(
            fs::read(restored.join("readme.txt")).unwrap(),
            text.as_bytes()
        );

        // Set file mtime 10 seconds in the past so stat-cache is eligible (outside 2s racy-clean window)
        let past = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        File::options()
            .write(true)
            .open(src.join("readme.txt"))
            .unwrap()
            .set_modified(past)
            .unwrap();
        let arch2 = tmp.join("stat_cache.baz");
        pack(&src, &arch2, &PackOptions::default()).unwrap();

        // Fast diff with stat-cache -> 0 changes
        let d_fast = diff_with_options(
            &arch2,
            &src,
            &DecodeOptions::new(None, true),
            &[],
            false,
            false,
        )
        .unwrap();
        assert!(d_fast.modified.is_empty());
        assert_eq!(d_fast.unchanged, 2);

        // Mutate same-size content while artificially preserving old mtime:
        // `--strict-hash` MUST detect it!
        let mut mutated = text.clone().into_bytes();
        mutated[0] = b'X';
        fs::write(src.join("readme.txt"), &mutated).unwrap();
        File::options()
            .write(true)
            .open(src.join("readme.txt"))
            .unwrap()
            .set_modified(past)
            .unwrap();

        let d_strict = diff_with_options(
            &arch2,
            &src,
            &DecodeOptions::new(None, true),
            &[],
            false,
            true,
        )
        .unwrap();
        assert_eq!(d_strict.modified, vec!["readme.txt"]);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn security_hardening_aad_v2_tamper_bounds_dedup_bomb_and_crash_safe_append() {
        let tmp = std::env::temp_dir().join(format!("baz_sec_hardening_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let src = tmp.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(
            src.join("secret.txt"),
            b"top secret payload for AAD v2 test\n".repeat(40),
        )
        .unwrap();

        let archive = tmp.join("aad_v2.baz");
        let pw = "hardened-pass-2026";
        pack(
            &src,
            &archive,
            &PackOptions {
                password: Some(pw.into()),
                ..Default::default()
            },
        )
        .unwrap();

        // 1. Tamper with ArchiveHeader flags (flip FLAG_LOSSLESS_MEDIA) and recompute unkeyed header CRC:
        //    FLAG_DIR_AAD_V2 MUST reject it via ChaCha20-Poly1305!
        let mut tampered = fs::read(&archive).unwrap();
        let old_flags = u16::from_le_bytes([tampered[6], tampered[7]]);
        assert_ne!(old_flags & FLAG_DIR_AAD_V2, 0);
        let new_flags = old_flags | FLAG_LOSSLESS_MEDIA;
        tampered[6..8].copy_from_slice(&new_flags.to_le_bytes());
        let new_crc = xxh3_64(&tampered[0..8]) as u32;
        tampered[8..12].copy_from_slice(&new_crc.to_le_bytes());
        let tampered_path = tmp.join("tampered_flags.baz");
        fs::write(&tampered_path, &tampered).unwrap();
        assert!(
            verify_with_options(
                &tampered_path,
                &DecodeOptions::new(Some(pw.into()), true),
                None
            )
            .is_err(),
            "FLAG_DIR_AAD_V2 must reject spoofed header flags!"
        );

        // 2. Crash-safe append: previous file bytes (including old Central Directory & Footer)
        //    MUST remain completely untouched on disk after append!
        let snapshot_before = fs::read(&archive).unwrap();
        fs::write(
            src.join("extra.txt"),
            b"added file after snapshot\n".repeat(20),
        )
        .unwrap();
        append(
            &archive,
            &src,
            &PackOptions {
                password: Some(pw.into()),
                safe_decode: true,
                ..Default::default()
            },
        )
        .unwrap();
        let snapshot_after = fs::read(&archive).unwrap();
        assert!(snapshot_after.len() > snapshot_before.len());
        assert_eq!(
            &snapshot_after[..snapshot_before.len()],
            &snapshot_before[..],
            "Crash-safe append must NEVER overwrite the previous Central Directory or Footer!"
        );
        assert_eq!(
            verify_with_options(&archive, &DecodeOptions::new(Some(pw.into()), true), None)
                .unwrap(),
            2
        );

        // 3. Anti-zip-bomb / max_extract_bytes guard blocks oversized extraction BEFORE allocation
        let mut strict_cap = DecodeOptions::new(Some(pw.into()), true);
        strict_cap.max_extract_bytes = Some(100);
        assert!(extract_single_with_options(&archive, "secret.txt", &strict_cap).is_err());
        assert!(unpack_with_options(&archive, &tmp.join("out_capped"), &strict_cap, None).is_err());

        // 4. Reject out-of-bounds chunk offset/comp_len pointing past footer.dir_offset
        let mut bad_buf = Vec::new();
        ArchiveHeader::with_flags(0).write_to(&mut bad_buf).unwrap();
        let dir_offset = bad_buf.len() as u64;
        let bad_dir = CentralDirectory {
            chunks: vec![ChunkEntry {
                blake3: [0; 32],
                offset: 12,
                comp_len: 1024, // extends past dir_offset (12)!
                raw_len: 1024,
                codec: CodecId::Store,
                codec_param: 0,
                comp_xxh3: 0,
            }],
            files: vec![],
            dicts: vec![],
        };
        let bad_dir_raw = bad_dir.to_bytes_with_flags(0).unwrap();
        let bad_dir_comp = zstd_compress(&bad_dir_raw, 1).unwrap();
        let bad_xxh3 = xxh3_64(&bad_dir_comp) as u32;
        bad_buf.extend_from_slice(&bad_dir_comp);
        ArchiveFooter {
            dir_offset,
            dir_comp_len: bad_dir_comp.len() as u64,
            dir_raw_len: bad_dir_raw.len() as u32,
            dir_xxh3: bad_xxh3,
        }
        .write_to(&mut bad_buf)
        .unwrap();
        let oob_path = tmp.join("oob_chunk.baz");
        fs::write(&oob_path, &bad_buf).unwrap();
        assert!(
            read_directory_with_options(&oob_path, &DecodeOptions::new(None, true)).is_err(),
            "open_archive must reject ChunkEntry extending past dir_offset!"
        );

        let _ = fs::remove_dir_all(&tmp);
    }
}
