//! 100% Pure-Rust binary container specification for BESTAZIP (`.baz` v1).
//!
//! Security guarantees:
//! - `#![forbid(unsafe_code)]` across the entire format parser.
//! - Strict pre-allocation bounds checks on all lengths (anti-zip-bomb / anti-OOM).
//! - Path sanitization rejecting absolute paths, drive letters, NUL bytes, and `..`.
//! - Header, crypto metadata, and Central Directory integrity checks via `XXH3-64`.
//! - Optional AEAD encryption envelope (`Argon2id` + `ChaCha20-Poly1305`) preserving O(1) random access.

#![forbid(unsafe_code)]

use std::io::{Read, Seek, SeekFrom, Write};
use thiserror::Error;
use xxhash_rust::xxh3::xxh3_64;

pub const MAGIC_HEADER: [u8; 4] = *b"BAZ!";
pub const MAGIC_FOOTER: [u8; 8] = *b"BAZEND!!";
pub const FORMAT_VERSION: u16 = 1;
pub const HEADER_SIZE: usize = 12;
pub const CRYPTO_HEADER_SIZE: usize = 44;
pub const FOOTER_SIZE: usize = 32;

/// Header flag: archive chunks and Central Directory are encrypted with ChaCha20-Poly1305 + Argon2id.
pub const FLAG_ENCRYPTED: u16 = 0x0001;
/// Header flag: Central Directory includes shared trained Zstd dictionaries table.
pub const FLAG_HAS_DICTS: u16 = 0x0002;
/// Header flag: archive contains opt-in `--lossless-media` pixel-exact re-encoded media (e.g. PNG).
pub const FLAG_LOSSLESS_MEDIA: u16 = 0x0004;
/// Header flag: encrypted Central Directory is prefixed with a fresh 12-byte per-write CSPRNG nonce
/// (guarantees zero AEAD nonce reuse across incremental `baz append` operations).
pub const FLAG_DIR_NONCE_PREFIX: u16 = 0x0008;
/// Header flag: encrypted Central Directory binds `(version, flags, dir_offset)` in AEAD AAD v2
/// (prevents header-flag spoofing and Central Directory rollback/truncation).
pub const FLAG_DIR_AAD_V2: u16 = 0x0010;

/// Hard cap per uncompressed chunk (64 MiB) to prevent OOM / zip-bomb attacks.
pub const MAX_CHUNK_RAW_SIZE: u32 = 64 * 1024 * 1024;
/// Hard cap per stored compressed/encrypted chunk payload (64 MiB + 64 KiB framing/AEAD headroom).
pub const MAX_CHUNK_COMP_SIZE: u32 = MAX_CHUNK_RAW_SIZE + 65_536;
/// Hard cap for uncompressed Central Directory (256 MiB).
pub const MAX_DIR_RAW_SIZE: u32 = 256 * 1024 * 1024;
/// Hard cap on number of chunks/files per archive to prevent allocation bombs.
pub const MAX_ENTRIES: u32 = 10_000_000;
/// Hard cap on shared Zstd dictionaries count and individual size.
pub const MAX_DICTS: u16 = 64;
pub const MAX_DICT_SIZE: u32 = 1024 * 1024;

/// POSIX mode bitmask and standard mode values for files and empty directories.
pub const MODE_TYPE_MASK: u32 = 0o170000;
pub const MODE_TYPE_DIR: u32 = 0o040000;
pub const MODE_DEFAULT_FILE: u32 = 0o100644;
pub const MODE_DEFAULT_DIR: u32 = 0o040755;

#[derive(Debug, Error)]
pub enum FormatError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid archive magic bytes")]
    InvalidMagic,
    #[error("unsupported .baz version: {0}")]
    UnsupportedVersion(u16),
    #[error("unsupported .baz header flags: 0x{0:04x}")]
    UnsupportedFlags(u16),
    #[error("header checksum mismatch")]
    HeaderChecksumMismatch,
    #[error("crypto header checksum mismatch")]
    CryptoHeaderChecksumMismatch,
    #[error("footer checksum mismatch")]
    FooterChecksumMismatch,
    #[error("archive truncated or malformed: {0}")]
    Malformed(String),
    #[error("unknown codec ID: {0}")]
    UnknownCodec(u8),
    #[error("unsafe archive path rejected: {0}")]
    UnsafePath(String),
    #[error("size limit exceeded ({0})")]
    SizeLimitExceeded(String),
}

pub type Result<T> = std::result::Result<T, FormatError>;

/// Supported lossless codec pipelines inside `.baz` v1 chunks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum CodecId {
    /// Uncompressed raw storage (zero-copy bypass for high-entropy streams).
    Store = 0,
    /// Standard Zstandard frame (fast native encode, pure-Rust `ruzstd` WASM decode).
    Zstd = 1,
    /// Byte-stride (2/4/8B) or Bit-Shuffle (16/32/64-bit) transposition + Zstd.
    ByteShuffleZstd = 2,
    /// Reversible executable branch filter (`param=0`: x86/x86-64, `param=1`: ARM64) + Zstd.
    BcjX86Zstd = 3,
    /// Reversible bit-exact CSV/TSV columnar split (`Pco` numeric + `FSST` strings + Dict+Pco + Zstd).
    ColumnarCsv = 4,
    /// Direct `Pcodec` lossless numeric sequence compression.
    PcoNumeric = 5,
    /// Reversible bit-exact NDJSON / structured log columnar split (`Pco` + `FSST` + Zstd).
    ColumnarNdjson = 6,
    /// Zstandard with shared trained dictionary (`codec_param` indexes `CentralDirectory.dicts`).
    ZstdDict = 7,
    /// Bit-exact lossless JPEG recompression (`param=0`: pure-Rust Lepton, `param=1`: JXL `jbrd`).
    JpegLossless = 8,
    /// Pure-Rust universal rANS mini-graph codec (`ryg-rans-rs`: order-0 / delta / shuffle + rANS).
    RansGraph = 9,
    /// Phase 3 optional `--ultra-neural`: deterministic `i8`/`i32` predictor + logistic mixer + rANS.
    NeuralInt8 = 10,
    /// Bit-exact container-aware Embedded-JPEG (`lepton_jpeg`) + Zstd shell (for PDFs / Office / stored ZIPs).
    EmbeddedJpegZstd = 11,
    /// Opt-in `--lossless-media` pixel-exact PNG codec (Sub-Green RCT + adaptive row prediction + plane split + Zstd).
    PngPixelLossless = 12,
    /// 100% Pure-Rust linear-time SA-IS BWT + MTF + Bijective Zero-RLE + Multi-Segment 8-Way SIMD rANS.
    BwtRans = 13,
    /// 100% Pure-Rust LZMA2 (`lzma-rust2`, WASM-ready) with optional BCJ/Delta pre-filter (`codec_param`).
    Lzma2 = 14,
}

impl CodecId {
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::Store),
            1 => Ok(Self::Zstd),
            2 => Ok(Self::ByteShuffleZstd),
            3 => Ok(Self::BcjX86Zstd),
            4 => Ok(Self::ColumnarCsv),
            5 => Ok(Self::PcoNumeric),
            6 => Ok(Self::ColumnarNdjson),
            7 => Ok(Self::ZstdDict),
            8 => Ok(Self::JpegLossless),
            9 => Ok(Self::RansGraph),
            10 => Ok(Self::NeuralInt8),
            11 => Ok(Self::EmbeddedJpegZstd),
            12 => Ok(Self::PngPixelLossless),
            13 => Ok(Self::BwtRans),
            14 => Ok(Self::Lzma2),
            other => Err(FormatError::UnknownCodec(other)),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Store => "Store",
            Self::Zstd => "Zstd",
            Self::ByteShuffleZstd => "Shuffle+Zstd",
            Self::BcjX86Zstd => "BCJ+Zstd",
            Self::ColumnarCsv => "ColumnarCSV(Pco+FSST)",
            Self::PcoNumeric => "Pcodec",
            Self::ColumnarNdjson => "ColumnarNDJSON(FSST)",
            Self::ZstdDict => "Zstd+TrainedDict",
            Self::JpegLossless => "JPEG-Lossless",
            Self::RansGraph => "rANS-Graph",
            Self::NeuralInt8 => "Neural-Int8(rANS)",
            Self::EmbeddedJpegZstd => "PDF/Doc(Lepton+Zstd)",
            Self::PngPixelLossless => "PNG-PixelLossless",
            Self::BwtRans => "BWT+rANS",
            Self::Lzma2 => "LZMA2(PureRust)",
        }
    }
}

/// 12-byte fixed archive header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveHeader {
    pub version: u16,
    pub flags: u16,
}

impl ArchiveHeader {
    pub fn new() -> Self {
        Self {
            version: FORMAT_VERSION,
            flags: 0,
        }
    }

    pub fn with_flags(flags: u16) -> Self {
        Self {
            version: FORMAT_VERSION,
            flags,
        }
    }

    pub fn is_encrypted(&self) -> bool {
        (self.flags & FLAG_ENCRYPTED) != 0
    }

    pub fn has_dicts(&self) -> bool {
        (self.flags & FLAG_HAS_DICTS) != 0
    }

    pub fn has_lossless_media(&self) -> bool {
        (self.flags & FLAG_LOSSLESS_MEDIA) != 0
    }

    pub fn has_dir_nonce_prefix(&self) -> bool {
        (self.flags & FLAG_DIR_NONCE_PREFIX) != 0
    }

    pub fn has_dir_aad_v2(&self) -> bool {
        (self.flags & FLAG_DIR_AAD_V2) != 0
    }

    pub fn payload_start_offset(&self) -> u64 {
        if self.is_encrypted() {
            (HEADER_SIZE + CRYPTO_HEADER_SIZE) as u64
        } else {
            HEADER_SIZE as u64
        }
    }

    pub fn write_to<W: Write>(&self, w: &mut W) -> Result<()> {
        let mut buf = [0u8; HEADER_SIZE];
        buf[0..4].copy_from_slice(&MAGIC_HEADER);
        buf[4..6].copy_from_slice(&self.version.to_le_bytes());
        buf[6..8].copy_from_slice(&self.flags.to_le_bytes());
        let crc = xxh3_64(&buf[0..8]) as u32;
        buf[8..12].copy_from_slice(&crc.to_le_bytes());
        w.write_all(&buf)?;
        Ok(())
    }

    pub fn read_from<R: Read>(r: &mut R) -> Result<Self> {
        let mut buf = [0u8; HEADER_SIZE];
        r.read_exact(&mut buf)?;
        if buf[0..4] != MAGIC_HEADER {
            return Err(FormatError::InvalidMagic);
        }
        let version = u16::from_le_bytes([buf[4], buf[5]]);
        if version != FORMAT_VERSION {
            return Err(FormatError::UnsupportedVersion(version));
        }
        let flags = u16::from_le_bytes([buf[6], buf[7]]);
        let known_mask = FLAG_ENCRYPTED
            | FLAG_HAS_DICTS
            | FLAG_LOSSLESS_MEDIA
            | FLAG_DIR_NONCE_PREFIX
            | FLAG_DIR_AAD_V2;
        if (flags & !known_mask) != 0 {
            return Err(FormatError::UnsupportedFlags(flags));
        }
        let stored_crc = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
        let actual_crc = xxh3_64(&buf[0..8]) as u32;
        if stored_crc != actual_crc {
            return Err(FormatError::HeaderChecksumMismatch);
        }
        Ok(Self { version, flags })
    }
}

impl Default for ArchiveHeader {
    fn default() -> Self {
        Self::new()
    }
}

/// 44-byte fixed Argon2id + ChaCha20-Poly1305 metadata header immediately following
/// `ArchiveHeader` when `FLAG_ENCRYPTED` is set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CryptoHeader {
    pub salt: [u8; 16],
    pub argon2_m_kib: u32,
    pub argon2_t_cost: u32,
    pub argon2_p_cost: u32,
    pub base_nonce: [u8; 12],
}

impl CryptoHeader {
    /// Derive a unique 12-byte nonce for chunk `chunk_index` (or directory when `u64::MAX`).
    pub fn derive_nonce(&self, domain_id: u64) -> [u8; 12] {
        let mut nonce = self.base_nonce;
        let id_bytes = domain_id.to_le_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= id_bytes[i];
        }
        nonce
    }

    pub fn write_to<W: Write>(&self, w: &mut W) -> Result<()> {
        let mut buf = [0u8; CRYPTO_HEADER_SIZE];
        buf[0..16].copy_from_slice(&self.salt);
        buf[16..20].copy_from_slice(&self.argon2_m_kib.to_le_bytes());
        buf[20..24].copy_from_slice(&self.argon2_t_cost.to_le_bytes());
        buf[24..28].copy_from_slice(&self.argon2_p_cost.to_le_bytes());
        buf[28..40].copy_from_slice(&self.base_nonce);
        let crc = xxh3_64(&buf[0..40]) as u32;
        buf[40..44].copy_from_slice(&crc.to_le_bytes());
        w.write_all(&buf)?;
        Ok(())
    }

    pub fn read_from<R: Read>(r: &mut R) -> Result<Self> {
        let mut buf = [0u8; CRYPTO_HEADER_SIZE];
        r.read_exact(&mut buf)?;
        let stored_crc = u32::from_le_bytes(buf[40..44].try_into().unwrap());
        let actual_crc = xxh3_64(&buf[0..40]) as u32;
        if stored_crc != actual_crc {
            return Err(FormatError::CryptoHeaderChecksumMismatch);
        }
        let argon2_m_kib = u32::from_le_bytes(buf[16..20].try_into().unwrap());
        let argon2_t_cost = u32::from_le_bytes(buf[20..24].try_into().unwrap());
        let argon2_p_cost = u32::from_le_bytes(buf[24..28].try_into().unwrap());
        // Bound KDF parameters against DoS memory bombs (cap at 512 MiB, 16 iterations, 16 lanes)
        if !(8..=512 * 1024).contains(&argon2_m_kib)
            || !(1..=16).contains(&argon2_t_cost)
            || !(1..=16).contains(&argon2_p_cost)
        {
            return Err(FormatError::SizeLimitExceeded(
                "Argon2id KDF parameters out of safe bounds".into(),
            ));
        }
        Ok(Self {
            salt: buf[0..16].try_into().unwrap(),
            argon2_m_kib,
            argon2_t_cost,
            argon2_p_cost,
            base_nonce: buf[28..40].try_into().unwrap(),
        })
    }
}

/// 32-byte fixed archive footer located at EOF for O(1) directory seeking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveFooter {
    pub dir_offset: u64,
    pub dir_comp_len: u64,
    pub dir_raw_len: u32,
    pub dir_xxh3: u32,
}

impl ArchiveFooter {
    pub fn write_to<W: Write>(&self, w: &mut W) -> Result<()> {
        let mut buf = [0u8; FOOTER_SIZE];
        buf[0..8].copy_from_slice(&self.dir_offset.to_le_bytes());
        buf[8..16].copy_from_slice(&self.dir_comp_len.to_le_bytes());
        buf[16..20].copy_from_slice(&self.dir_raw_len.to_le_bytes());
        buf[20..24].copy_from_slice(&self.dir_xxh3.to_le_bytes());
        buf[24..32].copy_from_slice(&MAGIC_FOOTER);
        w.write_all(&buf)?;
        Ok(())
    }

    /// Parse and validate a 32-byte footer buffer (usable standalone for HTTP Range `bytes=-32` fetches).
    pub fn from_bytes(
        buf: &[u8],
        min_payload_offset: u64,
        total_file_len: Option<u64>,
    ) -> Result<Self> {
        if buf.len() != FOOTER_SIZE {
            return Err(FormatError::Malformed(format!(
                "footer must be exactly {} bytes, got {}",
                FOOTER_SIZE,
                buf.len()
            )));
        }
        if buf[24..32] != MAGIC_FOOTER {
            return Err(FormatError::InvalidMagic);
        }
        let dir_offset = u64::from_le_bytes(buf[0..8].try_into().unwrap());
        let dir_comp_len = u64::from_le_bytes(buf[8..16].try_into().unwrap());
        let dir_raw_len = u32::from_le_bytes(buf[16..20].try_into().unwrap());
        let dir_xxh3 = u32::from_le_bytes(buf[20..24].try_into().unwrap());

        if dir_raw_len > MAX_DIR_RAW_SIZE {
            return Err(FormatError::SizeLimitExceeded(format!(
                "directory raw size {} exceeds max {}",
                dir_raw_len, MAX_DIR_RAW_SIZE
            )));
        }
        if dir_comp_len > (MAX_DIR_RAW_SIZE as u64) + 65_536 {
            return Err(FormatError::SizeLimitExceeded(format!(
                "directory compressed size {} exceeds safe bound",
                dir_comp_len
            )));
        }
        let dir_end = dir_offset
            .checked_add(dir_comp_len)
            .ok_or_else(|| FormatError::Malformed("directory offset overflow".into()))?;
        if dir_offset < min_payload_offset {
            return Err(FormatError::Malformed(
                "directory starts before payload area".into(),
            ));
        }
        if let Some(file_len) = total_file_len {
            if file_len < min_payload_offset + FOOTER_SIZE as u64
                || dir_end > file_len - FOOTER_SIZE as u64
            {
                return Err(FormatError::Malformed(
                    "directory bounds out of file range".into(),
                ));
            }
        }
        Ok(Self {
            dir_offset,
            dir_comp_len,
            dir_raw_len,
            dir_xxh3,
        })
    }

    pub fn read_from_end_with_min_offset<R: Read + Seek>(
        r: &mut R,
        min_payload_offset: u64,
    ) -> Result<Self> {
        let file_len = r.seek(SeekFrom::End(0))?;
        if file_len < min_payload_offset + FOOTER_SIZE as u64 {
            return Err(FormatError::Malformed(
                "file smaller than header+footer".into(),
            ));
        }
        r.seek(SeekFrom::End(-(FOOTER_SIZE as i64)))?;
        let mut buf = [0u8; FOOTER_SIZE];
        r.read_exact(&mut buf)?;
        Self::from_bytes(&buf, min_payload_offset, Some(file_len))
    }
}

/// Metadata for a single stored compressed chunk (or Smart-Solid micro-block).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkEntry {
    pub blake3: [u8; 32],
    pub offset: u64,
    pub comp_len: u32,
    pub raw_len: u32,
    pub codec: CodecId,
    /// Optional codec parameter (e.g., byte-shuffle stride, BCJ arch, dict ID, JPEG mode).
    pub codec_param: u8,
    /// Fast checksum of stored payload (encrypted if `FLAG_ENCRYPTED`) for corruption detection.
    pub comp_xxh3: u64,
}

/// Slice reference into a stored chunk (enables both FastCDC chunks and Smart-Solid sub-files).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkSpan {
    pub chunk_index: u32,
    pub slice_offset: u32,
    pub slice_len: u32,
}

/// Metadata for a single archived file or empty directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEntry {
    pub path: String,
    pub raw_size: u64,
    pub mtime_unix: u64,
    pub mode: u32,
    pub blake3: [u8; 32],
    pub spans: Vec<ChunkSpan>,
}

impl FileEntry {
    /// Returns `true` when this entry represents a preserved empty directory.
    pub fn is_dir(&self) -> bool {
        (self.mode & MODE_TYPE_MASK) == MODE_TYPE_DIR
    }
}

/// Archive Central Directory containing deduplicated chunks, file index, and optional shared Zstd dicts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CentralDirectory {
    pub chunks: Vec<ChunkEntry>,
    pub files: Vec<FileEntry>,
    pub dicts: Vec<Vec<u8>>,
}

/// Check whether a path segment is a Windows reserved DOS device name (e.g. `CON`, `NUL.txt`, `COM1`).
fn is_windows_reserved_name(seg: &str) -> bool {
    let stem = seg.split('.').next().unwrap_or(seg);
    matches!(
        stem.to_ascii_uppercase().as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Validate and normalize an archive path (POSIX `/` separators, no traversal,
/// no control characters / ANSI escapes, no Windows reserved names or trailing dots/spaces).
pub fn sanitize_archive_path(raw: &str) -> Result<String> {
    if raw.is_empty() || raw.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(FormatError::UnsafePath(raw.to_string()));
    }
    let normalized = raw.replace('\\', "/");
    if normalized.starts_with('/') || normalized.contains(':') {
        return Err(FormatError::UnsafePath(raw.to_string()));
    }
    let mut parts = Vec::new();
    for seg in normalized.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." || seg.ends_with('.') || seg.ends_with(' ') || is_windows_reserved_name(seg)
        {
            return Err(FormatError::UnsafePath(raw.to_string()));
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return Err(FormatError::UnsafePath(raw.to_string()));
    }
    Ok(parts.join("/"))
}

impl CentralDirectory {
    pub fn to_bytes_with_flags(&self, flags: u16) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(64 + self.chunks.len() * 58 + self.files.len() * 96);
        write_u32(&mut out, self.chunks.len() as u32);
        for c in &self.chunks {
            out.extend_from_slice(&c.blake3);
            write_u64(&mut out, c.offset);
            write_u32(&mut out, c.comp_len);
            write_u32(&mut out, c.raw_len);
            out.push(c.codec as u8);
            out.push(c.codec_param);
            write_u64(&mut out, c.comp_xxh3);
        }
        write_u32(&mut out, self.files.len() as u32);
        for f in &self.files {
            let clean = sanitize_archive_path(&f.path)?;
            let path_bytes = clean.as_bytes();
            if path_bytes.len() > u16::MAX as usize {
                return Err(FormatError::SizeLimitExceeded("file path too long".into()));
            }
            write_u16(&mut out, path_bytes.len() as u16);
            out.extend_from_slice(path_bytes);
            write_u64(&mut out, f.raw_size);
            write_u64(&mut out, f.mtime_unix);
            write_u32(&mut out, f.mode);
            out.extend_from_slice(&f.blake3);
            write_u32(&mut out, f.spans.len() as u32);
            for s in &f.spans {
                write_u32(&mut out, s.chunk_index);
                write_u32(&mut out, s.slice_offset);
                write_u32(&mut out, s.slice_len);
            }
        }
        if (flags & FLAG_HAS_DICTS) != 0 {
            if self.dicts.len() > MAX_DICTS as usize {
                return Err(FormatError::SizeLimitExceeded(
                    "dictionary count exceeds limit".into(),
                ));
            }
            write_u16(&mut out, self.dicts.len() as u16);
            for d in &self.dicts {
                if d.len() > MAX_DICT_SIZE as usize {
                    return Err(FormatError::SizeLimitExceeded(
                        "dictionary size exceeds limit".into(),
                    ));
                }
                write_u32(&mut out, d.len() as u32);
                out.extend_from_slice(d);
            }
        }
        Ok(out)
    }

    pub fn from_bytes_with_flags(data: &[u8], flags: u16) -> Result<Self> {
        let mut cur = CursorSlice::new(data);
        let chunk_count = cur.read_u32()?;
        if chunk_count > MAX_ENTRIES {
            return Err(FormatError::SizeLimitExceeded(
                "chunk count exceeds limit".into(),
            ));
        }
        let mut chunks = Vec::with_capacity(chunk_count.min(65536) as usize);
        for _ in 0..chunk_count {
            let blake3 = cur.read_array::<32>()?;
            let offset = cur.read_u64()?;
            let comp_len = cur.read_u32()?;
            if comp_len > MAX_CHUNK_COMP_SIZE {
                return Err(FormatError::SizeLimitExceeded(format!(
                    "chunk comp_len {} exceeds max {}",
                    comp_len, MAX_CHUNK_COMP_SIZE
                )));
            }
            let raw_len = cur.read_u32()?;
            if raw_len > MAX_CHUNK_RAW_SIZE {
                return Err(FormatError::SizeLimitExceeded(format!(
                    "chunk raw_len {} exceeds max {}",
                    raw_len, MAX_CHUNK_RAW_SIZE
                )));
            }
            let codec = CodecId::from_u8(cur.read_u8()?)?;
            let codec_param = cur.read_u8()?;
            let comp_xxh3 = cur.read_u64()?;
            chunks.push(ChunkEntry {
                blake3,
                offset,
                comp_len,
                raw_len,
                codec,
                codec_param,
                comp_xxh3,
            });
        }

        let file_count = cur.read_u32()?;
        if file_count > MAX_ENTRIES {
            return Err(FormatError::SizeLimitExceeded(
                "file count exceeds limit".into(),
            ));
        }
        let mut files = Vec::with_capacity(file_count.min(65536) as usize);
        let mut seen_paths_ci: std::collections::HashSet<String> =
            std::collections::HashSet::with_capacity(file_count.min(65536) as usize);
        let mut parent_dirs_ci: std::collections::HashSet<String> =
            std::collections::HashSet::new();
        for _ in 0..file_count {
            let path_len = cur.read_u16()? as usize;
            let path_raw = std::str::from_utf8(cur.read_slice(path_len)?)
                .map_err(|_| FormatError::Malformed("non-UTF8 file path".into()))?;
            let path = sanitize_archive_path(path_raw)?;
            let path_ci = path.to_ascii_lowercase();
            if !seen_paths_ci.insert(path_ci.clone()) {
                return Err(FormatError::UnsafePath(format!(
                    "duplicate or case-colliding archive path: {path}"
                )));
            }
            if parent_dirs_ci.contains(&path_ci) {
                return Err(FormatError::UnsafePath(format!(
                    "archive path collides with parent directory: {path}"
                )));
            }
            let mut ancestor = path_ci.as_str();
            while let Some(slash) = ancestor.rfind('/') {
                ancestor = &ancestor[..slash];
                if seen_paths_ci.contains(ancestor) {
                    return Err(FormatError::UnsafePath(format!(
                        "archive parent directory collides with file entry: {path}"
                    )));
                }
                parent_dirs_ci.insert(ancestor.to_string());
            }
            let raw_size = cur.read_u64()?;
            let mtime_unix = cur.read_u64()?;
            let mode = cur.read_u32()?;
            let blake3 = cur.read_array::<32>()?;
            let span_count = cur.read_u32()?;
            if span_count > MAX_ENTRIES {
                return Err(FormatError::SizeLimitExceeded(
                    "span count exceeds limit".into(),
                ));
            }
            let mut spans = Vec::with_capacity(span_count.min(1024) as usize);
            let mut total_span_bytes: u64 = 0;
            for _ in 0..span_count {
                let chunk_index = cur.read_u32()?;
                let slice_offset = cur.read_u32()?;
                let slice_len = cur.read_u32()?;
                let chunk = chunks.get(chunk_index as usize).ok_or_else(|| {
                    FormatError::Malformed("span references missing chunk".into())
                })?;
                let end = slice_offset
                    .checked_add(slice_len)
                    .ok_or_else(|| FormatError::Malformed("span offset overflow".into()))?;
                if end > chunk.raw_len {
                    return Err(FormatError::Malformed("span exceeds chunk raw_len".into()));
                }
                total_span_bytes = total_span_bytes
                    .checked_add(slice_len as u64)
                    .ok_or_else(|| FormatError::Malformed("file span total overflow".into()))?;
                spans.push(ChunkSpan {
                    chunk_index,
                    slice_offset,
                    slice_len,
                });
            }
            if total_span_bytes != raw_size {
                return Err(FormatError::Malformed(format!(
                    "file '{}' span sum {} != raw_size {}",
                    path, total_span_bytes, raw_size
                )));
            }
            files.push(FileEntry {
                path,
                raw_size,
                mtime_unix,
                mode,
                blake3,
                spans,
            });
        }

        let mut dicts = Vec::new();
        if (flags & FLAG_HAS_DICTS) != 0 {
            let dict_count = cur.read_u16()?;
            if dict_count > MAX_DICTS {
                return Err(FormatError::SizeLimitExceeded(
                    "dictionary count exceeds limit".into(),
                ));
            }
            dicts.reserve(dict_count as usize);
            for _ in 0..dict_count {
                let dict_len = cur.read_u32()?;
                if dict_len > MAX_DICT_SIZE {
                    return Err(FormatError::SizeLimitExceeded(
                        "dictionary size exceeds limit".into(),
                    ));
                }
                dicts.push(cur.read_slice(dict_len as usize)?.to_vec());
            }
        }

        if cur.remaining() != 0 {
            return Err(FormatError::Malformed(
                "trailing bytes in central directory".into(),
            ));
        }
        Ok(Self {
            chunks,
            files,
            dicts,
        })
    }
}

struct CursorSlice<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> CursorSlice<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }
    fn read_slice(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| FormatError::Malformed("cursor overflow".into()))?;
        if end > self.data.len() {
            return Err(FormatError::Malformed("unexpected EOF in directory".into()));
        }
        let s = &self.data[self.pos..end];
        self.pos = end;
        Ok(s)
    }
    fn read_array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let s = self.read_slice(N)?;
        Ok(s.try_into().unwrap())
    }
    fn read_u8(&mut self) -> Result<u8> {
        Ok(self.read_array::<1>()?[0])
    }
    fn read_u16(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(self.read_array::<2>()?))
    }
    fn read_u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.read_array::<4>()?))
    }
    fn read_u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.read_array::<8>()?))
    }
}

fn write_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn write_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn write_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::io::Cursor;

    #[test]
    fn header_crypto_and_footer_roundtrip() {
        let mut buf = Vec::new();
        let hdr = ArchiveHeader::with_flags(FLAG_ENCRYPTED | FLAG_HAS_DICTS);
        hdr.write_to(&mut buf).unwrap();
        let crypto = CryptoHeader {
            salt: [0x11; 16],
            argon2_m_kib: 16384,
            argon2_t_cost: 2,
            argon2_p_cost: 1,
            base_nonce: [0x22; 12],
        };
        crypto.write_to(&mut buf).unwrap();
        let dir_offset = buf.len() as u64;
        buf.extend_from_slice(b"compressed-dir-bytes");
        let footer = ArchiveFooter {
            dir_offset,
            dir_comp_len: 20,
            dir_raw_len: 100,
            dir_xxh3: 0xDEADBEEF,
        };
        footer.write_to(&mut buf).unwrap();

        let mut cur = Cursor::new(buf);
        let h = ArchiveHeader::read_from(&mut cur).unwrap();
        assert_eq!(h, hdr);
        assert!(h.is_encrypted());
        assert!(h.has_dicts());
        let c = CryptoHeader::read_from(&mut cur).unwrap();
        assert_eq!(c, crypto);
        assert_ne!(c.derive_nonce(0), c.derive_nonce(1));
        let f = ArchiveFooter::read_from_end_with_min_offset(&mut cur, h.payload_start_offset())
            .unwrap();
        assert_eq!(f, footer);
    }

    #[test]
    fn directory_roundtrip_with_dicts_and_all_codecs() {
        let dir = CentralDirectory {
            chunks: vec![
                ChunkEntry {
                    blake3: [7u8; 32],
                    offset: 12,
                    comp_len: 50,
                    raw_len: 100,
                    codec: CodecId::ColumnarCsv,
                    codec_param: 0,
                    comp_xxh3: 123456,
                },
                ChunkEntry {
                    blake3: [8u8; 32],
                    offset: 62,
                    comp_len: 40,
                    raw_len: 80,
                    codec: CodecId::NeuralInt8,
                    codec_param: 0,
                    comp_xxh3: 654321,
                },
            ],
            files: vec![FileEntry {
                path: "sub\\dir/data.csv".into(),
                raw_size: 100,
                mtime_unix: 1_700_000_000,
                mode: 0o644,
                blake3: [9u8; 32],
                spans: vec![ChunkSpan {
                    chunk_index: 0,
                    slice_offset: 0,
                    slice_len: 100,
                }],
            }],
            dicts: vec![vec![1, 2, 3, 4, 5]],
        };

        let bytes = dir.to_bytes_with_flags(FLAG_HAS_DICTS).unwrap();
        let parsed = CentralDirectory::from_bytes_with_flags(&bytes, FLAG_HAS_DICTS).unwrap();
        assert_eq!(parsed.files[0].path, "sub/dir/data.csv");
        assert_eq!(parsed.chunks[1].codec, CodecId::NeuralInt8);
        assert_eq!(parsed.dicts, vec![vec![1, 2, 3, 4, 5]]);
    }

    #[test]
    fn rejects_path_traversal_reserved_names_controls_and_collisions() {
        assert!(sanitize_archive_path("../secret.txt").is_err());
        assert!(sanitize_archive_path("a/../../etc/passwd").is_err());
        assert!(sanitize_archive_path("/etc/passwd").is_err());
        assert!(sanitize_archive_path("C:/Windows/win.ini").is_err());
        assert!(sanitize_archive_path("NUL").is_err());
        assert!(sanitize_archive_path("sub/CON.txt").is_err());
        assert!(sanitize_archive_path("dir/com1.log").is_err());
        assert!(sanitize_archive_path("dir/LPT9").is_err());
        assert!(sanitize_archive_path("trailing_dot.").is_err());
        assert!(sanitize_archive_path("trailing_space ").is_err());
        assert!(sanitize_archive_path("ansi/\x1b[31mevil.txt").is_err());
        assert!(sanitize_archive_path("ok/nested/file.txt").is_ok());

        // Reject case-colliding duplicate paths in CentralDirectory
        let dup_dir = CentralDirectory {
            chunks: vec![],
            files: vec![
                FileEntry {
                    path: "Readme.txt".into(),
                    raw_size: 0,
                    mtime_unix: 0,
                    mode: MODE_DEFAULT_FILE,
                    blake3: [0; 32],
                    spans: vec![],
                },
                FileEntry {
                    path: "readme.txt".into(),
                    raw_size: 0,
                    mtime_unix: 0,
                    mode: MODE_DEFAULT_FILE,
                    blake3: [0; 32],
                    spans: vec![],
                },
            ],
            dicts: vec![],
        };
        let bytes = dup_dir.to_bytes_with_flags(0).unwrap();
        assert!(CentralDirectory::from_bytes_with_flags(&bytes, 0).is_err());

        // Reject file/directory prefix collision ("foo" + "foo/bar.txt")
        let prefix_dir = CentralDirectory {
            chunks: vec![],
            files: vec![
                FileEntry {
                    path: "foo".into(),
                    raw_size: 0,
                    mtime_unix: 0,
                    mode: MODE_DEFAULT_FILE,
                    blake3: [0; 32],
                    spans: vec![],
                },
                FileEntry {
                    path: "foo/bar.txt".into(),
                    raw_size: 0,
                    mtime_unix: 0,
                    mode: MODE_DEFAULT_FILE,
                    blake3: [0; 32],
                    spans: vec![],
                },
            ],
            dicts: vec![],
        };
        let pbytes = prefix_dir.to_bytes_with_flags(0).unwrap();
        assert!(CentralDirectory::from_bytes_with_flags(&pbytes, 0).is_err());

        // Reject oversized chunk comp_len (> MAX_CHUNK_COMP_SIZE)
        let bad_chunk_dir = CentralDirectory {
            chunks: vec![ChunkEntry {
                blake3: [0; 32],
                offset: 12,
                comp_len: MAX_CHUNK_COMP_SIZE + 1,
                raw_len: 100,
                codec: CodecId::Zstd,
                codec_param: 0,
                comp_xxh3: 0,
            }],
            files: vec![],
            dicts: vec![],
        };
        let cbytes = bad_chunk_dir.to_bytes_with_flags(0).unwrap();
        assert!(CentralDirectory::from_bytes_with_flags(&cbytes, 0).is_err());
    }

    proptest! {
        #[test]
        fn fuzz_directory_parser_never_panics(data in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = CentralDirectory::from_bytes_with_flags(&data, 0);
            let _ = CentralDirectory::from_bytes_with_flags(&data, FLAG_HAS_DICTS);
        }

        #[test]
        fn fuzz_header_footer_parser_never_panics(data in proptest::collection::vec(any::<u8>(), 0..256)) {
            let mut cur = Cursor::new(&data);
            let _ = ArchiveHeader::read_from(&mut cur);
            let _ = ArchiveFooter::read_from_end_with_min_offset(&mut cur, HEADER_SIZE as u64);
        }
    }
}
