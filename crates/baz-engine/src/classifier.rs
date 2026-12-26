//! Fast content classifier, Shannon entropy estimator, and STARLIT-lite
//! similarity fingerprinting for routing chunks to the optimal lossless codec.

#![forbid(unsafe_code)]

use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FileClass {
    Incompressible,
    JpegImage,
    PngImage,
    RawImage,
    ContainerDoc,
    CsvTable,
    NdjsonLog,
    Executable,
    NumericBinary,
    TextCode,
    GenericBinary,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecArch {
    X86,
    Arm64,
}

/// Compute Shannon entropy in bits/byte (0.0 ..= 8.0) on a sample slice.
pub fn shannon_entropy(sample: &[u8]) -> f64 {
    if sample.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in sample {
        counts[b as usize] += 1;
    }
    let len = sample.len() as f64;
    let mut entropy = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// Fast per-chunk entropy pre-check (< 1 us) to bypass wasted Zstd/Shuffle/rANS work
/// on high-entropy chunks inside large mixed files (e.g. .tar / .iso / containers).
pub fn is_high_entropy_chunk(chunk: &[u8]) -> bool {
    chunk.len() >= 4096 && shannon_entropy(&chunk[..4096]) >= 7.96
}

/// Lightweight STARLIT-lite similarity bucket (quantized 64-bit min-shingle hash)
/// so similar small files are sorted next to each other inside Smart-Solid micro-blocks.
pub fn similarity_fingerprint(sample: &[u8]) -> u32 {
    if sample.len() < 8 {
        return 0;
    }
    let mut min_hash = u32::MAX;
    for win in sample.windows(4).take(1024) {
        let v = u32::from_le_bytes([win[0], win[1], win[2], win[3]]);
        let h = v.wrapping_mul(0x9E37_79B1) ^ (v >> 13);
        if h < min_hash {
            min_hash = h;
        }
    }
    min_hash
}

/// Classify a file from its path extension and first bytes (up to 8 KiB).
pub fn classify_file(path: &Path, sample: &[u8]) -> FileClass {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    // 1. JPEG images -> lossless JPEG recompression (Lepton / JXL jbrd) with BLAKE3 verification!
    if is_jpeg_magic(sample) || matches!(ext.as_str(), "jpg" | "jpeg") {
        return FileClass::JpegImage;
    }

    // 1a. PNG images -> zero-copy Store by default (bit-exact), or opt-in `--lossless-media` pixel-exact PNG codec!
    if is_png_magic(sample) || ext == "png" {
        return FileClass::PngImage;
    }

    // 1b. Camera RAW / TIFF / BMP images -> multi-channel Delta16/8 + Shuffle + Embedded-JPEG!
    if is_tiff_or_bmp_magic(sample)
        || matches!(
            ext.as_str(),
            "dng" | "tif" | "tiff" | "bmp" | "cr2" | "nef" | "arw" | "orf" | "rw2" | "ppm" | "pgm"
        )
    {
        return FileClass::RawImage;
    }

    // 1b. PDF / Office documents (DOCX/PPTX/XLSX/EPUB) -> check for embedded JPEGs + Zstd!
    if is_pdf_magic(sample) || matches!(ext.as_str(), "pdf" | "docx" | "pptx" | "xlsx" | "epub") {
        return FileClass::ContainerDoc;
    }

    // 2. Magic-byte detection for executables (PE / ELF / Mach-O)
    if is_executable_magic(sample) || matches!(ext.as_str(), "exe" | "dll" | "so" | "dylib") {
        return FileClass::Executable;
    }

    // 3. Known already-compressed / encrypted audio/video/archives (with strict entropy confirmation)
    let is_compressed_magic = is_precompressed_magic(sample)
        || matches!(
            ext.as_str(),
            "mp4"
                | "mkv"
                | "webm"
                | "mov"
                | "avi"
                | "mp3"
                | "aac"
                | "ogg"
                | "opus"
                | "flac"
                | "heic"
                | "webp"
                | "avif"
                | "jxl"
                | "gz"
                | "bz2"
                | "xz"
                | "7z"
                | "zst"
                | "baz"
                | "rar"
        );
    let probe = &sample[..sample.len().min(8192)];
    let entropy = shannon_entropy(probe);
    if is_compressed_magic && entropy >= 7.80 {
        return FileClass::Incompressible;
    }
    if sample.len() >= 4096 && entropy >= 7.96 {
        return FileClass::Incompressible;
    }

    // 4. Tabular CSV / TSV
    if matches!(ext.as_str(), "csv" | "tsv") {
        return FileClass::CsvTable;
    }

    // 5. Structured NDJSON / JSONL logs
    if matches!(ext.as_str(), "ndjson" | "jsonl") || looks_like_ndjson(probe) {
        return FileClass::NdjsonLog;
    }

    // 6. Structured numeric / audio / tensor binary formats
    if matches!(
        ext.as_str(),
        "f64" | "f32" | "i64" | "i32" | "wav" | "pcm" | "raw" | "npy" | "safetensors"
    ) {
        return FileClass::NumericBinary;
    }

    // 7. Text / source code / structured text
    if is_likely_text(probe) {
        return FileClass::TextCode;
    }

    FileClass::GenericBinary
}

/// Detect executable architecture hint (x86-64 vs ARM64) for BCJ filter selection.
pub fn detect_exec_arch(sample: &[u8]) -> ExecArch {
    // ELF e_machine at offset 18 (little-endian): 183 = EM_AARCH64
    if sample.len() >= 20 && &sample[0..4] == b"\x7fELF" {
        let e_machine = u16::from_le_bytes([sample[18], sample[19]]);
        if e_machine == 183 {
            return ExecArch::Arm64;
        }
    }
    // Mach-O 64-bit little-endian CPU_TYPE_ARM64 = 0x0100_000C
    if sample.len() >= 8 && &sample[0..4] == b"\xCF\xFA\xED\xFE" {
        let cpu_type = u32::from_le_bytes([sample[4], sample[5], sample[6], sample[7]]);
        if cpu_type == 0x0100_000C {
            return ExecArch::Arm64;
        }
    }
    ExecArch::X86
}

/// Optional numeric stride hint based on file extension.
pub fn numeric_stride_hint(path: &Path) -> Option<u8> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "f64" | "i64" => Some(8),
        "f32" | "i32" => Some(4),
        "wav" | "pcm" => Some(2),
        _ => None,
    }
}

fn is_jpeg_magic(s: &[u8]) -> bool {
    s.len() >= 3 && s[0..3] == [0xFF, 0xD8, 0xFF]
}

fn is_png_magic(s: &[u8]) -> bool {
    s.len() >= 8 && &s[0..8] == b"\x89PNG\r\n\x1a\n"
}

fn is_pdf_magic(s: &[u8]) -> bool {
    s.len() >= 5 && &s[0..5] == b"%PDF-"
}

fn is_tiff_or_bmp_magic(s: &[u8]) -> bool {
    (s.len() >= 4 && (&s[0..4] == b"II*\x00" || &s[0..4] == b"MM\x00*"))
        || (s.len() >= 2 && &s[0..2] == b"BM")
}

fn is_executable_magic(s: &[u8]) -> bool {
    (s.len() >= 2 && &s[0..2] == b"MZ")
        || (s.len() >= 4 && &s[0..4] == b"\x7fELF")
        || (s.len() >= 4
            && matches!(
                &s[0..4],
                b"\xFE\xED\xFA\xCE"
                    | b"\xCE\xFA\xED\xFE"
                    | b"\xFE\xED\xFA\xCF"
                    | b"\xCF\xFA\xED\xFE"
            ))
}

fn is_precompressed_magic(s: &[u8]) -> bool {
    (s.len() >= 2 && s[0..2] == [0x1F, 0x8B]) // GZIP
        || (s.len() >= 4 && s[0..4] == [0x28, 0xB5, 0x2F, 0xFD]) // ZSTD
        || (s.len() >= 6 && &s[0..6] == b"7z\xBC\xAF\x27\x1C") // 7z
        || (s.len() >= 12 && &s[4..8] == b"ftyp") // MP4/MOV/HEIC/AVIF
        || (s.len() >= 4 && &s[0..4] == b"BAZ!")
}

fn looks_like_ndjson(sample: &[u8]) -> bool {
    if sample.len() < 32 || !sample.starts_with(b"{\"") {
        return false;
    }
    // Safely handle UTF-8 multi-byte characters split at the 8 KiB sample boundary
    let text = match std::str::from_utf8(sample) {
        Ok(s) => s,
        Err(e) if e.error_len().is_none() => {
            match std::str::from_utf8(&sample[..e.valid_up_to()]) {
                Ok(s) => s,
                Err(_) => return false,
            }
        }
        Err(_) => return false,
    };
    let mut json_lines = 0usize;
    for line in text.lines().take(6) {
        let trimmed = line.trim();
        if trimmed.starts_with("{\"") && trimmed.ends_with('}') {
            json_lines += 1;
        }
    }
    json_lines >= 3
}

fn is_likely_text(sample: &[u8]) -> bool {
    if sample.is_empty() {
        return true;
    }
    if sample.contains(&0) {
        return false;
    }
    match std::str::from_utf8(sample) {
        Ok(_) => true,
        Err(e) => e.error_len().is_none(),
    }
}
