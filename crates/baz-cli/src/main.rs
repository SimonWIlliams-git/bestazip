//! BESTAZIP (`baz`) CLI entry point.

#![forbid(unsafe_code)]

use baz_engine::{
    append_with_progress, diff_with_options, export_zip_with_options, extract_single,
    extract_single_with_options, info, info_with_options, pack, pack_with_progress, read_directory,
    read_directory_with_options, unpack_with_options, verify, verify_with_options,
    CompressionProfile, DecodeOptions, KdfProfile, PackOptions, Zeroizing,
};
use clap::{Parser, Subcommand, ValueEnum};
use jpeg_encoder::{ColorType, Encoder};
use std::cell::Cell;
use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};
use walkdir::WalkDir;

#[derive(Parser)]
#[command(
    name = "baz",
    version,
    about = "BESTAZIP (.baz) — Smart-Solid, deduplicating, format-aware, AEAD-encrypted file archiver"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
enum LevelArg {
    Fast,
    Balanced,
    Max,
}

impl From<LevelArg> for CompressionProfile {
    fn from(v: LevelArg) -> Self {
        match v {
            LevelArg::Fast => CompressionProfile::Fast,
            LevelArg::Balanced => CompressionProfile::Balanced,
            LevelArg::Max => CompressionProfile::Max,
        }
    }
}

#[derive(Subcommand)]
enum Commands {
    /// Compress a file or directory into a .baz archive
    Pack {
        /// Input file or directory
        input: PathBuf,
        /// Output .baz archive path
        #[arg(short, long)]
        output: PathBuf,
        /// Compression profile (fast, balanced, max)
        #[arg(short, long, value_enum, default_value_t = LevelArg::Balanced)]
        level: LevelArg,
        /// Enable Phase 3 deterministic integer-only neural + logistic mixer + rANS codec on text/code
        #[arg(long)]
        ultra_neural: bool,
        /// Opt-in pixel-exact lossless media recompression (re-encodes PNGs with 100% identical pixels for 15-35% extra savings)
        #[arg(long)]
        lossless_media: bool,
        /// Encrypt archive with Argon2id + ChaCha20-Poly1305 AEAD (prefer --password-stdin or BAZ_PASSWORD to avoid shell history)
        #[arg(short, long)]
        password: Option<String>,
        /// Read encryption password from stdin (first line; avoids CLI/shell history exposure)
        #[arg(long)]
        password_stdin: bool,
        /// Use hardened OWASP Argon2id KDF (64 MiB, t=3) instead of WASM-friendly 16 MiB default
        #[arg(long)]
        kdf_strong: bool,
        /// Exclude files/directories matching glob pattern (repeatable, e.g. -x "*.mp4" -x "target/**")
        #[arg(short = 'x', long = "exclude")]
        exclude: Vec<String>,
        /// Skip locked/unreadable files (e.g. open Windows files) with a warning instead of aborting
        #[arg(long)]
        skip_locked: bool,
        /// Skip round-trip verification of specialized transforms (not recommended)
        #[arg(long)]
        no_verify_transforms: bool,
    },
    /// Extract all files from a .baz archive with full BLAKE3 verification
    Unpack {
        /// Input .baz archive
        archive: PathBuf,
        /// Destination directory
        #[arg(short, long)]
        output: PathBuf,
        /// Password for encrypted archives (prefer --password-stdin or BAZ_PASSWORD)
        #[arg(short, long)]
        password: Option<String>,
        /// Read decryption password from stdin (first line)
        #[arg(long)]
        password_stdin: bool,
        /// Maximum security: decode with 100% Pure Rust (zero C/C++ FFI, `#![forbid(unsafe_code)]`) for untrusted archives
        #[arg(long)]
        safe_decode: bool,
        /// Optional cap on total extracted bytes (overrides default anti-zip-bomb guard)
        #[arg(long)]
        max_extract_bytes: Option<u64>,
    },
    /// List all files in a .baz archive in O(1) time
    List {
        /// Input .baz archive
        archive: PathBuf,
        /// Password for encrypted archives (prefer --password-stdin or BAZ_PASSWORD)
        #[arg(short, long)]
        password: Option<String>,
        /// Read decryption password from stdin (first line)
        #[arg(long)]
        password_stdin: bool,
        /// Maximum security: decode Central Directory with 100% Pure Rust (zero C/C++ FFI)
        #[arg(long)]
        safe_decode: bool,
    },
    /// Extract a single file in O(1) random access time
    Extract {
        /// Input .baz archive
        archive: PathBuf,
        /// Archive-relative path of the file to extract
        file: String,
        /// Output file path
        #[arg(short, long)]
        output: PathBuf,
        /// Password for encrypted archives (prefer --password-stdin or BAZ_PASSWORD)
        #[arg(short, long)]
        password: Option<String>,
        /// Read decryption password from stdin (first line)
        #[arg(long)]
        password_stdin: bool,
        /// Maximum security: decode with 100% Pure Rust (zero C/C++ FFI) for untrusted archives
        #[arg(long)]
        safe_decode: bool,
        /// Optional RAM cap in bytes for single-file extraction (default: 512 MiB)
        #[arg(long)]
        max_extract_bytes: Option<u64>,
    },
    /// Verify integrity of all chunks and files in a .baz archive
    Verify {
        /// Input .baz archive
        archive: PathBuf,
        /// Password for encrypted archives (prefer --password-stdin or BAZ_PASSWORD)
        #[arg(short, long)]
        password: Option<String>,
        /// Read decryption password from stdin (first line)
        #[arg(long)]
        password_stdin: bool,
        /// Maximum security: verify using 100% Pure Rust decoders (zero C/C++ FFI)
        #[arg(long)]
        safe_decode: bool,
        /// Optional cap on total verified bytes (overrides default anti-zip-bomb guard)
        #[arg(long)]
        max_extract_bytes: Option<u64>,
    },
    /// Display detailed deduplication, encryption, and codec statistics
    Info {
        /// Input .baz archive
        archive: PathBuf,
        /// Password for encrypted archives (prefer --password-stdin or BAZ_PASSWORD)
        #[arg(short, long)]
        password: Option<String>,
        /// Read decryption password from stdin (first line)
        #[arg(long)]
        password_stdin: bool,
        /// Maximum security: decode Central Directory with 100% Pure Rust (zero C/C++ FFI)
        #[arg(long)]
        safe_decode: bool,
    },
    /// Incrementally append new or modified files/directories into an existing .baz archive (zero recompression!)
    Append {
        /// Existing .baz archive to update in-place (crash-safe append past old EOF)
        archive: PathBuf,
        /// Input file or directory to append/sync
        input: PathBuf,
        /// Compression profile for newly added chunks (fast, balanced, max)
        #[arg(short, long, value_enum, default_value_t = LevelArg::Balanced)]
        level: LevelArg,
        /// Enable Phase 3 deterministic integer-only neural codec on newly appended text/code
        #[arg(long)]
        ultra_neural: bool,
        /// Enable opt-in pixel-exact PNG recompression on newly appended PNGs
        #[arg(long)]
        lossless_media: bool,
        /// Password for encrypted archives (prefer --password-stdin or BAZ_PASSWORD)
        #[arg(short, long)]
        password: Option<String>,
        /// Read password from stdin (first line)
        #[arg(long)]
        password_stdin: bool,
        /// Maximum security: open existing archive with 100% Pure Rust (zero C/C++ FFI)
        #[arg(long)]
        safe_decode: bool,
        /// Exclude files/directories matching glob pattern (repeatable)
        #[arg(short = 'x', long = "exclude")]
        exclude: Vec<String>,
        /// Skip locked/unreadable files with a warning instead of aborting
        #[arg(long)]
        skip_locked: bool,
        /// Bypass fast `(size, mtime)` stat-cache and force full BLAKE3 hashing of every file on disk
        #[arg(long)]
        strict_hash: bool,
        /// Skip round-trip verification of specialized transforms (not recommended)
        #[arg(long)]
        no_verify_transforms: bool,
    },
    /// Compare a local directory or file against an existing .baz archive (added, modified, removed)
    Diff {
        /// Existing .baz archive
        archive: PathBuf,
        /// Local file or directory to compare
        input: PathBuf,
        /// Password for encrypted archives (prefer --password-stdin or BAZ_PASSWORD)
        #[arg(short, long)]
        password: Option<String>,
        /// Read decryption password from stdin (first line)
        #[arg(long)]
        password_stdin: bool,
        /// Exclude files/directories matching glob pattern (repeatable)
        #[arg(short = 'x', long = "exclude")]
        exclude: Vec<String>,
        /// Skip locked/unreadable files with a warning instead of aborting
        #[arg(long)]
        skip_locked: bool,
        /// Bypass fast `(size, mtime)` stat-cache and force full BLAKE3 hashing of every file
        #[arg(long)]
        strict_hash: bool,
        /// Maximum security: decode Central Directory with 100% Pure Rust (zero C/C++ FFI)
        #[arg(long)]
        safe_decode: bool,
    },
    /// Export a .baz archive into a standard universal .zip file
    ExportZip {
        /// Input .baz archive
        archive: PathBuf,
        /// Output .zip file path
        #[arg(short, long)]
        output: PathBuf,
        /// Password for encrypted archives (prefer --password-stdin or BAZ_PASSWORD)
        #[arg(short, long)]
        password: Option<String>,
        /// Read decryption password from stdin (first line)
        #[arg(long)]
        password_stdin: bool,
        /// Maximum security: decode source .baz with 100% Pure Rust (zero C/C++ FFI)
        #[arg(long)]
        safe_decode: bool,
        /// Optional cap on total exported bytes (overrides default anti-zip-bomb guard)
        #[arg(long)]
        max_extract_bytes: Option<u64>,
    },
    /// Phase 0-3 benchmark: BESTAZIP vs .zip (DEFLATE), Solid Zstd (L3 & L19), and 7z (if installed)
    Bench {
        /// Optional existing directory to benchmark (omit to generate the 5-category mixed PC corpus)
        dir: Option<PathBuf>,
        /// Also benchmark Phase 3 `--ultra-neural` mode
        #[arg(long)]
        ultra_neural: bool,
        /// Enable opt-in `--lossless-media` pixel-exact PNG recompression during benchmark
        #[arg(long)]
        lossless_media: bool,
        /// Emit the full deterministic 5-suite benchmark corpora into this directory and exit (used by benches/run_benchmarks.py)
        #[arg(long)]
        emit_suites: Option<PathBuf>,
    },
}

fn main() {
    let cli = Cli::parse();
    if let Err(err) = run(cli) {
        eprintln!("Error: {err}");
        std::process::exit(1);
    }
}

/// Lightweight zero-dependency terminal progress bar rendered on stderr.
struct TerminalProgress {
    label: &'static str,
    started: Instant,
    last_draw: Cell<Instant>,
    active: Cell<bool>,
}

impl TerminalProgress {
    fn new(label: &'static str) -> Self {
        let now = Instant::now();
        Self {
            label,
            started: now,
            last_draw: Cell::new(now.checked_sub(Duration::from_secs(1)).unwrap_or(now)),
            active: Cell::new(false),
        }
    }

    fn update(&self, done: u64, total: u64) {
        if total == 0 {
            return;
        }
        let now = Instant::now();
        if done < total && now.duration_since(self.last_draw.get()) < Duration::from_millis(80) {
            return;
        }
        self.last_draw.set(now);
        self.active.set(true);

        let pct = ((done as f64 / total as f64) * 100.0).clamp(0.0, 100.0);
        let filled = ((pct / 100.0) * 24.0).round() as usize;
        let bar = format!("{}{}", "#".repeat(filled), "-".repeat(24 - filled));
        let secs = now.duration_since(self.started).as_secs_f64().max(0.001);
        let mib_s = (done as f64 / (1024.0 * 1024.0)) / secs;

        let mut err = io::stderr().lock();
        let _ = write!(
            err,
            "\r{} [{}] {:5.1}% ({} / {} | {:.1} MiB/s)   ",
            self.label,
            bar,
            pct,
            fmt_bytes(done),
            fmt_bytes(total),
            mib_s
        );
        let _ = err.flush();
    }

    fn clear(&self) {
        if self.active.get() {
            let mut err = io::stderr().lock();
            let _ = write!(err, "\r{}\r", " ".repeat(84));
            let _ = err.flush();
        }
    }
}

/// Resolve encryption/decryption password safely without forcing CLI command-line exposure:
/// priority: `--password-stdin` -> `--password` -> `BAZ_PASSWORD` env var.
fn resolve_password(
    cli_pw: Option<String>,
    password_stdin: bool,
) -> Result<Option<Zeroizing<String>>, Box<dyn std::error::Error>> {
    if password_stdin {
        let mut line = String::new();
        io::stdin().read_line(&mut line)?;
        while line.ends_with('\n') || line.ends_with('\r') {
            line.pop();
        }
        if line.is_empty() {
            return Err("empty password read from --password-stdin".into());
        }
        return Ok(Some(Zeroizing::new(line)));
    }
    if let Some(pw) = cli_pw {
        return Ok(Some(Zeroizing::new(pw)));
    }
    if let Ok(env_pw) = std::env::var("BAZ_PASSWORD") {
        if !env_pw.is_empty() {
            return Ok(Some(Zeroizing::new(env_pw)));
        }
    }
    Ok(None)
}

/// Escape ASCII control characters when printing archive paths to a terminal (blocks ANSI injection).
fn safe_display_path(p: &str) -> String {
    if p.bytes().all(|b| b >= 0x20 && b != 0x7F) {
        p.to_string()
    } else {
        p.chars()
            .map(|c| if c.is_control() { '?' } else { c })
            .collect()
    }
}

fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    match cli.command {
        Commands::Pack {
            input,
            output,
            level,
            ultra_neural,
            lossless_media,
            password,
            password_stdin,
            kdf_strong,
            exclude,
            skip_locked,
            no_verify_transforms,
        } => {
            let t0 = Instant::now();
            let resolved_pw = resolve_password(password, password_stdin)?;
            let opts = PackOptions {
                profile: level.into(),
                verify_transforms: !no_verify_transforms,
                ultra_neural,
                lossless_media,
                password: resolved_pw.as_deref().map(ToOwned::to_owned),
                exclude,
                skip_locked,
                strict_hash: false,
                kdf_profile: if kdf_strong {
                    KdfProfile::Strong
                } else {
                    KdfProfile::Standard
                },
                safe_decode: false,
            };
            let pb = TerminalProgress::new("Packing ");
            let cb = |done, total| pb.update(done, total);
            let stats = pack_with_progress(&input, &output, &opts, Some(&cb))?;
            pb.clear();
            let elapsed = t0.elapsed();
            let ratio = if stats.archive_bytes > 0 {
                stats.total_raw_bytes as f64 / stats.archive_bytes as f64
            } else {
                1.0
            };
            let pct = if stats.total_raw_bytes > 0 {
                100.0 * (1.0 - (stats.archive_bytes as f64 / stats.total_raw_bytes as f64))
            } else {
                0.0
            };
            println!(
                "Packed {} entries ({} -> {}, {:.2}x, -{:.1}%) in {:.1} ms{}{}",
                stats.files_count,
                fmt_bytes(stats.total_raw_bytes),
                fmt_bytes(stats.archive_bytes),
                ratio,
                pct,
                elapsed.as_secs_f64() * 1000.0,
                if stats.encrypted {
                    " [AEAD Encrypted]"
                } else {
                    ""
                },
                if stats.lossless_media {
                    " [Lossless-Media]"
                } else {
                    ""
                }
            );
            if !stats.skipped_files.is_empty() {
                eprintln!(
                    "  Warning: skipped {} locked/unreadable files (first: {})",
                    stats.skipped_files.len(),
                    stats.skipped_files[0]
                );
            }
            if stats.dedup_saved_bytes > 0 {
                println!(
                    "  Deduplication saved: {} across {} unique chunks",
                    fmt_bytes(stats.dedup_saved_bytes),
                    stats.unique_chunks
                );
            }
            if stats.trained_dicts > 0 {
                println!("  Trained Zstd dicts : {}", stats.trained_dicts);
            }
            let mut sorted: Vec<_> = stats.codec_counts.into_iter().collect();
            sorted.sort_by_key(|(c, _)| *c as u8);
            for (codec, count) in sorted {
                println!("  Codec {:22}: {} chunks", codec.name(), count);
            }
        }

        Commands::Unpack {
            archive,
            output,
            password,
            password_stdin,
            safe_decode,
            max_extract_bytes,
        } => {
            let t0 = Instant::now();
            let resolved_pw = resolve_password(password, password_stdin)?;
            let pb = TerminalProgress::new("Unpack  ");
            let cb = |done, total| pb.update(done, total);
            let mut dec_opts =
                DecodeOptions::new(resolved_pw.as_deref().map(ToOwned::to_owned), safe_decode);
            dec_opts.max_extract_bytes = max_extract_bytes;
            let count = unpack_with_options(&archive, &output, &dec_opts, Some(&cb))?;
            pb.clear();
            println!(
                "Unpacked & verified {} entries to '{}' in {:.1} ms{}",
                count,
                output.display(),
                t0.elapsed().as_secs_f64() * 1000.0,
                if safe_decode {
                    " [Pure-Rust Safe Decode]"
                } else {
                    ""
                }
            );
        }

        Commands::List {
            archive,
            password,
            password_stdin,
            safe_decode,
        } => {
            let resolved_pw = resolve_password(password, password_stdin)?;
            let dec_opts =
                DecodeOptions::new(resolved_pw.as_deref().map(ToOwned::to_owned), safe_decode);
            let (dir, _) = read_directory_with_options(&archive, &dec_opts)?;
            println!("{:>12}  {:>6}  PATH", "SIZE", "SPANS");
            for f in &dir.files {
                let sz = if f.is_dir() {
                    "<DIR>".to_string()
                } else {
                    fmt_bytes(f.raw_size)
                };
                println!(
                    "{:>12}  {:>6}  {}",
                    sz,
                    f.spans.len(),
                    safe_display_path(&f.path)
                );
            }
            println!(
                "\nTotal: {} entries, {} chunks, {} dicts",
                dir.files.len(),
                dir.chunks.len(),
                dir.dicts.len()
            );
        }

        Commands::Extract {
            archive,
            file,
            output,
            password,
            password_stdin,
            safe_decode,
            max_extract_bytes,
        } => {
            let t0 = Instant::now();
            let resolved_pw = resolve_password(password, password_stdin)?;
            let mut dec_opts =
                DecodeOptions::new(resolved_pw.as_deref().map(ToOwned::to_owned), safe_decode);
            dec_opts.max_extract_bytes = max_extract_bytes;
            let data = extract_single_with_options(&archive, &file, &dec_opts)?;
            if let Some(parent) = output.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }
            fs::write(&output, &data)?;
            println!(
                "Extracted '{}' ({}) in {:.2} ms (BLAKE3 verified{})",
                file,
                fmt_bytes(data.len() as u64),
                t0.elapsed().as_secs_f64() * 1000.0,
                if safe_decode {
                    ", Pure-Rust Safe Decode"
                } else {
                    ""
                }
            );
        }

        Commands::Verify {
            archive,
            password,
            password_stdin,
            safe_decode,
            max_extract_bytes,
        } => {
            let t0 = Instant::now();
            let resolved_pw = resolve_password(password, password_stdin)?;
            let pb = TerminalProgress::new("Verify  ");
            let cb = |done, total| pb.update(done, total);
            let mut dec_opts =
                DecodeOptions::new(resolved_pw.as_deref().map(ToOwned::to_owned), safe_decode);
            dec_opts.max_extract_bytes = max_extract_bytes;
            let count = verify_with_options(&archive, &dec_opts, Some(&cb))?;
            pb.clear();
            println!(
                "OK: verified all {} entries (BLAKE3 + XXH3{}) in {:.1} ms",
                count,
                if safe_decode {
                    ", Pure-Rust Safe Decode"
                } else {
                    ""
                },
                t0.elapsed().as_secs_f64() * 1000.0
            );
        }

        Commands::Info {
            archive,
            password,
            password_stdin,
            safe_decode,
        } => {
            let resolved_pw = resolve_password(password, password_stdin)?;
            let dec_opts =
                DecodeOptions::new(resolved_pw.as_deref().map(ToOwned::to_owned), safe_decode);
            let st = info_with_options(&archive, &dec_opts)?;
            let ratio = if st.archive_bytes > 0 {
                st.total_raw_bytes as f64 / st.archive_bytes as f64
            } else {
                1.0
            };
            let dedup_saved = st.total_raw_bytes.saturating_sub(st.total_unique_raw_bytes);
            println!("Archive       : {}", archive.display());
            println!(
                "Encrypted     : {}",
                if st.encrypted {
                    "Yes (Argon2id + ChaCha20-Poly1305)"
                } else {
                    "No"
                }
            );
            println!(
                "Lossless Media: {}",
                if st.lossless_media {
                    "Yes (pixel-exact PNG)"
                } else {
                    "No (100% bit-exact)"
                }
            );
            println!("Files         : {}", st.files_count);
            println!("Unique Chunks : {}", st.chunks_count);
            println!("Trained Dicts : {}", st.dicts_count);
            println!("Raw Size      : {}", fmt_bytes(st.total_raw_bytes));
            println!("Dedup Saved   : {}", fmt_bytes(dedup_saved));
            println!(
                "Archive Size  : {} ({:.2}x)",
                fmt_bytes(st.archive_bytes),
                ratio
            );
            println!("\nCodec Breakdown:");
            let mut sorted: Vec<_> = st.codec_breakdown.into_iter().collect();
            sorted.sort_by_key(|(c, _)| *c as u8);
            for (codec, (cnt, raw, comp)) in sorted {
                let r = if comp > 0 {
                    raw as f64 / comp as f64
                } else {
                    1.0
                };
                println!(
                    "  {:22} : {:>4} chunks | {:>10} -> {:>10} ({:.2}x)",
                    codec.name(),
                    cnt,
                    fmt_bytes(raw),
                    fmt_bytes(comp),
                    r
                );
            }
        }

        Commands::Append {
            archive,
            input,
            level,
            ultra_neural,
            lossless_media,
            password,
            password_stdin,
            safe_decode,
            exclude,
            skip_locked,
            strict_hash,
            no_verify_transforms,
        } => {
            let t0 = Instant::now();
            let resolved_pw = resolve_password(password, password_stdin)?;
            let opts = PackOptions {
                profile: level.into(),
                verify_transforms: !no_verify_transforms,
                ultra_neural,
                lossless_media,
                password: resolved_pw.as_deref().map(ToOwned::to_owned),
                exclude,
                skip_locked,
                strict_hash,
                kdf_profile: KdfProfile::Standard,
                safe_decode,
            };
            let pb = TerminalProgress::new("Append  ");
            let cb = |done, total| pb.update(done, total);
            let stats = append_with_progress(&archive, &input, &opts, Some(&cb))?;
            pb.clear();
            let elapsed = t0.elapsed();
            let delta_bytes = stats.new_archive_bytes as i64 - stats.old_archive_bytes as i64;
            let delta_str = if delta_bytes >= 0 {
                format!("+{}", fmt_bytes(delta_bytes as u64))
            } else {
                format!("-{}", fmt_bytes((-delta_bytes) as u64))
            };
            println!(
                "Appended to '{}': +{} added, ~{} updated, ={} unchanged ({} -> {}, {}) in {:.1} ms{}",
                archive.display(),
                stats.added_files,
                stats.updated_files,
                stats.unchanged_files,
                fmt_bytes(stats.old_archive_bytes),
                fmt_bytes(stats.new_archive_bytes),
                delta_str,
                elapsed.as_secs_f64() * 1000.0,
                if stats.encrypted {
                    " [AEAD Encrypted]"
                } else {
                    ""
                }
            );
            println!(
                "  Archive totals     : {} entries, {} chunks (+{} new)",
                stats.total_files_in_archive,
                stats.total_chunks_in_archive,
                stats.new_chunks_written
            );
            if stats.dedup_saved_bytes > 0 {
                println!(
                    "  Cross-archive dedup: {} skipped/reused (zero recompression)",
                    fmt_bytes(stats.dedup_saved_bytes)
                );
            }
            if !stats.skipped_files.is_empty() {
                eprintln!(
                    "  Warning: skipped {} locked/unreadable files (first: {})",
                    stats.skipped_files.len(),
                    stats.skipped_files[0]
                );
            }
            let mut sorted: Vec<_> = stats.codec_counts.into_iter().collect();
            sorted.sort_by_key(|(c, _)| *c as u8);
            for (codec, count) in sorted {
                println!("  New codec {:18}: {} chunks", codec.name(), count);
            }
        }

        Commands::Diff {
            archive,
            input,
            password,
            password_stdin,
            exclude,
            skip_locked,
            strict_hash,
            safe_decode,
        } => {
            let t0 = Instant::now();
            let resolved_pw = resolve_password(password, password_stdin)?;
            let dec_opts =
                DecodeOptions::new(resolved_pw.as_deref().map(ToOwned::to_owned), safe_decode);
            let rep = diff_with_options(
                &archive,
                &input,
                &dec_opts,
                &exclude,
                skip_locked,
                strict_hash,
            )?;
            for p in &rep.added {
                println!("  + {}", safe_display_path(p));
            }
            for p in &rep.modified {
                println!("  ~ {}", safe_display_path(p));
            }
            for p in &rep.removed {
                println!("  - {}", safe_display_path(p));
            }
            if rep.added.is_empty() && rep.modified.is_empty() && rep.removed.is_empty() {
                println!(
                    "Up to date: all {} files match '{}' ({}) in {:.1} ms",
                    rep.unchanged,
                    archive.display(),
                    fmt_bytes(rep.unchanged_bytes),
                    t0.elapsed().as_secs_f64() * 1000.0
                );
            } else {
                println!(
                    "\nDiff summary ({:.1} ms): +{} added ({}), ~{} modified ({}), -{} removed, ={} unchanged ({})",
                    t0.elapsed().as_secs_f64() * 1000.0,
                    rep.added.len(),
                    fmt_bytes(rep.added_bytes),
                    rep.modified.len(),
                    fmt_bytes(rep.modified_bytes),
                    rep.removed.len(),
                    rep.unchanged,
                    fmt_bytes(rep.unchanged_bytes)
                );
            }
            if !rep.skipped_files.is_empty() {
                eprintln!(
                    "  Warning: skipped {} locked/unreadable files (first: {})",
                    rep.skipped_files.len(),
                    rep.skipped_files[0]
                );
            }
        }

        Commands::ExportZip {
            archive,
            output,
            password,
            password_stdin,
            safe_decode,
            max_extract_bytes,
        } => {
            let t0 = Instant::now();
            let resolved_pw = resolve_password(password, password_stdin)?;
            let pb = TerminalProgress::new("To ZIP  ");
            let cb = |done, total| pb.update(done, total);
            let mut dec_opts =
                DecodeOptions::new(resolved_pw.as_deref().map(ToOwned::to_owned), safe_decode);
            dec_opts.max_extract_bytes = max_extract_bytes;
            let count = export_zip_with_options(&archive, &output, &dec_opts, Some(&cb))?;
            pb.clear();
            println!(
                "Exported {} entries to standard ZIP '{}' in {:.1} ms",
                count,
                output.display(),
                t0.elapsed().as_secs_f64() * 1000.0
            );
        }

        Commands::Bench {
            dir,
            ultra_neural,
            lossless_media,
            emit_suites,
        } => {
            if let Some(out_dir) = emit_suites {
                emit_benchmark_suites(&out_dir)?;
            } else {
                run_benchmark(dir.as_deref(), ultra_neural, lossless_media)?;
            }
        }
    }
    Ok(())
}

fn run_benchmark(
    existing_dir: Option<&Path>,
    ultra_neural: bool,
    lossless_media: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = std::env::temp_dir().join(format!("baz_bench_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp)?;

    let corpus_dir = if let Some(d) = existing_dir {
        d.to_path_buf()
    } else {
        let gen = tmp.join("corpus");
        generate_phase0_corpus(&gen)?;
        gen
    };

    let mut raw_total = 0u64;
    let mut file_paths = Vec::new();
    for entry in WalkDir::new(&corpus_dir).follow_links(false) {
        let entry = entry?;
        if entry.file_type().is_file() {
            raw_total += entry.metadata()?.len();
            file_paths.push(entry.path().to_path_buf());
        }
    }

    println!("=== BESTAZIP (baz) Phase 0-3 Mixed Corpus Benchmark ===");
    println!(
        "Corpus: {} ({} files, {})\n",
        corpus_dir.display(),
        file_paths.len(),
        fmt_bytes(raw_total)
    );

    // 1. Standard .zip (DEFLATE) — streaming io::copy so large corpora never exhaust RAM!
    eprintln!("[1/5] Benchmarking .zip (DEFLATE)...");
    let zip_path = tmp.join("baseline.zip");
    let t0 = Instant::now();
    {
        let f = File::create(&zip_path)?;
        let mut zw = zip::ZipWriter::new(BufWriter::new(f));
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        for p in &file_paths {
            let rel = p
                .strip_prefix(&corpus_dir)?
                .to_string_lossy()
                .replace('\\', "/");
            zw.start_file(rel, opts)?;
            let mut src_f = File::open(p)?;
            io::copy(&mut src_f, &mut zw)?;
        }
        zw.finish()?;
    }
    let zip_pack_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let zip_size = fs::metadata(&zip_path)?.len();
    let t1 = Instant::now();
    {
        let mut zr = zip::ZipArchive::new(File::open(&zip_path)?)?;
        let mut sink = io::sink();
        for i in 0..zr.len() {
            let mut entry = zr.by_index(i)?;
            io::copy(&mut entry, &mut sink)?;
        }
    }
    let zip_unpack_ms = t1.elapsed().as_secs_f64() * 1000.0;

    // 2. Solid Zstd (tar.zst equivalent: level 3 and level 19) — bounded-memory streaming!
    eprintln!("[2/5] Benchmarking Solid Zstd L3 (streaming)...");
    let zst3_path = tmp.join("baseline_l3.zst");
    let t0 = Instant::now();
    {
        let out_f = File::create(&zst3_path)?;
        let mut enc = zstd::stream::Encoder::new(BufWriter::new(out_f), 3)?;
        for p in &file_paths {
            let mut src_f = File::open(p)?;
            io::copy(&mut src_f, &mut enc)?;
        }
        enc.finish()?;
    }
    let zst3_pack_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let zst3_size = fs::metadata(&zst3_path)?.len();
    let t1 = Instant::now();
    {
        let mut dec = zstd::stream::Decoder::new(File::open(&zst3_path)?)?;
        io::copy(&mut dec, &mut io::sink())?;
    }
    let zst3_unpack_ms = t1.elapsed().as_secs_f64() * 1000.0;

    let zst19_res = if raw_total <= 64 * 1024 * 1024 {
        eprintln!("[3/5] Benchmarking Solid Zstd L19 (streaming)...");
        let zst19_path = tmp.join("baseline_l19.zst");
        let t0 = Instant::now();
        {
            let out_f = File::create(&zst19_path)?;
            let mut enc = zstd::stream::Encoder::new(BufWriter::new(out_f), 19)?;
            for p in &file_paths {
                let mut src_f = File::open(p)?;
                io::copy(&mut src_f, &mut enc)?;
            }
            enc.finish()?;
        }
        let p_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let sz = fs::metadata(&zst19_path)?.len();
        let t1 = Instant::now();
        {
            let mut dec = zstd::stream::Decoder::new(File::open(&zst19_path)?)?;
            io::copy(&mut dec, &mut io::sink())?;
        }
        let u_ms = t1.elapsed().as_secs_f64() * 1000.0;
        Some((sz, p_ms, u_ms))
    } else {
        eprintln!("[3/5] Skipping single-threaded Solid Zstd L19 (corpus > 64 MiB)...");
        None
    };

    // Optional 7z baseline if installed
    let sevenz_result = run_7z_if_available(&corpus_dir, &tmp);

    // 3. BESTAZIP (.baz Balanced, Max, and optional Ultra-Neural)
    eprintln!("[4/5] Benchmarking baz (Balanced)...");
    let baz_bal = tmp.join("baz_balanced.baz");
    let t0 = Instant::now();
    let st_bal = pack(
        &corpus_dir,
        &baz_bal,
        &PackOptions {
            profile: CompressionProfile::Balanced,
            lossless_media,
            ..Default::default()
        },
    )?;
    let qbal_pack_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let t1 = Instant::now();
    verify(&baz_bal, None)?;
    let qbal_unpack_ms = t1.elapsed().as_secs_f64() * 1000.0;

    eprintln!("[5/5] Benchmarking baz (Max)...");
    let baz_max = tmp.join("baz_max.baz");
    let t0 = Instant::now();
    let st_max = pack(
        &corpus_dir,
        &baz_max,
        &PackOptions {
            profile: CompressionProfile::Max,
            lossless_media,
            ..Default::default()
        },
    )?;
    let qmax_pack_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let t1 = Instant::now();
    verify(&baz_max, None)?;
    let qmax_unpack_ms = t1.elapsed().as_secs_f64() * 1000.0;

    let neural_res = if ultra_neural {
        let baz_neu = tmp.join("baz_neural.baz");
        let t0 = Instant::now();
        let st = pack(
            &corpus_dir,
            &baz_neu,
            &PackOptions {
                profile: CompressionProfile::Max,
                ultra_neural: true,
                lossless_media,
                ..Default::default()
            },
        )?;
        let p_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let t1 = Instant::now();
        verify(&baz_neu, None)?;
        let u_ms = t1.elapsed().as_secs_f64() * 1000.0;
        Some((st, p_ms, u_ms, baz_neu))
    } else {
        None
    };

    // Measure single-file O(1) random access extraction on .baz
    let (dir_meta, _) = read_directory(&baz_bal, None)?;
    let sample_target = dir_meta
        .files
        .first()
        .map(|f| f.path.clone())
        .unwrap_or_default();
    let t_rand = Instant::now();
    let _ = extract_single(&baz_bal, &sample_target, None)?;
    let rand_ms = t_rand.elapsed().as_secs_f64() * 1000.0;

    println!(
        "{:<26} {:>11} {:>8} {:>9} {:>11} {:>11} {:>14}",
        "FORMAT", "SIZE", "RATIO", "VS ZIP", "PACK (ms)", "UNPACK (ms)", "RANDOM ACCESS"
    );
    println!("{}", "-".repeat(96));
    print_row(
        ".zip (DEFLATE)",
        zip_size,
        raw_total,
        zip_size,
        zip_pack_ms,
        zip_unpack_ms,
        "Yes",
    );
    print_row(
        "Solid Zstd (tar.zst L3)",
        zst3_size,
        raw_total,
        zip_size,
        zst3_pack_ms,
        zst3_unpack_ms,
        "No (solid)",
    );
    if let Some((zst19_size, zst19_pack_ms, zst19_unpack_ms)) = zst19_res {
        print_row(
            "Solid Zstd (tar.zst L19)",
            zst19_size,
            raw_total,
            zip_size,
            zst19_pack_ms,
            zst19_unpack_ms,
            "No (solid)",
        );
    }
    if let Some((sz_size, sz_pack, sz_unpack)) = sevenz_result {
        print_row(
            "7z (LZMA2)",
            sz_size,
            raw_total,
            zip_size,
            sz_pack,
            sz_unpack,
            "No (solid)",
        );
    }
    let bal_label = if lossless_media {
        "baz (Balanced +LM)"
    } else {
        "baz (Balanced)"
    };
    let max_label = if lossless_media {
        "baz (Max +LM)"
    } else {
        "baz (Max)"
    };
    print_row(
        bal_label,
        st_bal.archive_bytes,
        raw_total,
        zip_size,
        qbal_pack_ms,
        qbal_unpack_ms,
        &format!("Yes ({:.2}ms)", rand_ms),
    );
    print_row(
        max_label,
        st_max.archive_bytes,
        raw_total,
        zip_size,
        qmax_pack_ms,
        qmax_unpack_ms,
        "Yes (O(1))",
    );
    if let Some((ref st_n, p_ms, u_ms, _)) = neural_res {
        print_row(
            "baz (Max --ultra-neural)",
            st_n.archive_bytes,
            raw_total,
            zip_size,
            p_ms,
            u_ms,
            "Yes (O(1))",
        );
    }

    let inspect_path = neural_res
        .as_ref()
        .map(|(_, _, _, p)| p.as_path())
        .unwrap_or(&baz_bal);
    let label = if neural_res.is_some() {
        "baz (Max --ultra-neural)"
    } else {
        "baz (Balanced)"
    };
    println!("\n{label} Breakdown:");
    let details = info(inspect_path, None)?;
    let dedup_saved = details
        .total_raw_bytes
        .saturating_sub(details.total_unique_raw_bytes);
    println!("  Dedup Saved   : {}", fmt_bytes(dedup_saved));
    println!("  Trained Dicts : {}", details.dicts_count);
    let mut sorted: Vec<_> = details.codec_breakdown.into_iter().collect();
    sorted.sort_by_key(|(c, _)| *c as u8);
    for (codec, (cnt, raw, comp)) in sorted {
        let r = if comp > 0 {
            raw as f64 / comp as f64
        } else {
            1.0
        };
        println!(
            "  {:22} : {:>3} chunks | {:>10} -> {:>10} ({:.2}x)",
            codec.name(),
            cnt,
            fmt_bytes(raw),
            fmt_bytes(comp),
            r
        );
    }

    let _ = fs::remove_dir_all(&tmp);
    Ok(())
}

fn run_7z_if_available(corpus_dir: &Path, tmp: &Path) -> Option<(u64, f64, f64)> {
    let out_7z = tmp.join("baseline.7z");
    let t0 = Instant::now();
    let status = Command::new("7z")
        .arg("a")
        .arg("-t7z")
        .arg("-mx=5")
        .arg(&out_7z)
        .arg(corpus_dir)
        .output()
        .ok()?;
    if !status.status.success() {
        return None;
    }
    let pack_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let size = fs::metadata(&out_7z).ok()?.len();
    let t1 = Instant::now();
    let test_status = Command::new("7z").arg("t").arg(&out_7z).output().ok()?;
    if !test_status.status.success() {
        return None;
    }
    let unpack_ms = t1.elapsed().as_secs_f64() * 1000.0;
    Some((size, pack_ms, unpack_ms))
}

fn print_row(
    name: &str,
    size: u64,
    raw: u64,
    zip_size: u64,
    pack_ms: f64,
    unpack_ms: f64,
    rand: &str,
) {
    let ratio = if size > 0 {
        raw as f64 / size as f64
    } else {
        1.0
    };
    let vs_zip = if zip_size > 0 {
        100.0 * (size as f64 - zip_size as f64) / zip_size as f64
    } else {
        0.0
    };
    println!(
        "{:<26} {:>11} {:>7.2}x {:>+8.1}% {:>11.1} {:>11.1} {:>14}",
        name,
        fmt_bytes(size),
        ratio,
        vs_zip,
        pack_ms,
        unpack_ms,
        rand
    );
}

/// Phase 0 realistic 5-category mixed PC corpus (~20 MB):
/// 1. Real baseline JPEG photos (generated via `jpeg-encoder` -> tests lossless JPEG ~20%+ savings!)
/// 2. Source code & Markdown docs (40+ small homogeneous files -> tests Smart-Solid + Trained Dict + Neural!)
/// 3. Structured data: Telemetry CSV + NDJSON logs (tests `ColumnarCsv` + `ColumnarNdjson` with `pco` + `fsst-rs`!)
/// 4. Executables & numeric arrays: partial-duplicate x86-64 `.exe` (4 KiB shift -> `FastCDC` + `BCJ`) + `.f64` series (`Pcodec`)
/// 5. High-entropy incompressible MP4 stub (tests zero-copy `Store` bypass)
fn generate_phase0_corpus(root: &Path) -> Result<(), Box<dyn std::error::Error>> {
    fs::create_dir_all(root.join("photos"))?;
    fs::create_dir_all(root.join("code"))?;
    fs::create_dir_all(root.join("data"))?;
    fs::create_dir_all(root.join("builds"))?;
    fs::create_dir_all(root.join("media"))?;

    // 1. 4 Real high-resolution JPEG photos (~2.2 MB total)
    let w = 1024u16;
    let h = 768u16;
    for photo_id in 0..4u16 {
        let mut rgb = Vec::with_capacity((w as usize) * (h as usize) * 3);
        let mut rng: u32 = 0x1337_0001u32.wrapping_add((photo_id as u32) * 9973);
        for y in 0..h {
            for x in 0..w {
                rng = rng.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let grain = ((rng >> 26) as i32) - 32;
                let wave_r = ((x as i32 / 3) + (y as i32 / 4) + (photo_id as i32 * 40)) & 0xFF;
                let wave_g = (((x as i32) ^ (y as i32)) / 2 + (y as i32 / 3)) & 0xFF;
                let wave_b = (255 - (y as i32 / 3) + (x as i32 / 5)) & 0xFF;
                rgb.push((wave_r + grain / 2).clamp(0, 255) as u8);
                rgb.push((wave_g + grain / 2).clamp(0, 255) as u8);
                rgb.push((wave_b + grain / 2).clamp(0, 255) as u8);
            }
        }
        let mut jpeg_buf = Vec::new();
        Encoder::new(&mut jpeg_buf, 92).encode(&rgb, w, h, ColorType::Rgb)?;
        fs::write(root.join(format!("photos/img_{photo_id:02}.jpg")), jpeg_buf)?;
    }

    // 2. Structured data: Telemetry CSV (~4.5 MB) + Structured NDJSON logs (~2.4 MB)
    let mut csv = String::with_capacity(5_000_000);
    csv.push_str("timestamp,device_id,endpoint_url,temp_c,voltage_v,humidity_pct,status\n");
    let statuses = ["OK", "OK", "OK", "WARN", "OK", "OK", "OK", "IDLE"];
    for i in 0..60_000i64 {
        let ts = 1_735_000_000 + i * 2;
        let dev = format!("dev-{:03}", i % 32);
        let url = format!(
            "https://telemetry.baz.dev/v2/eu-west-{}/rack-{:02}/reading-{}",
            i % 4,
            (i / 8) % 24,
            i
        );
        let temp = 22.00 + ((i % 120) as f64) * 0.05;
        let volt = 3.300 + ((i % 15) as f64) * 0.002;
        let hum = 45.0 + ((i % 30) as f64) * 0.2;
        let st = statuses[(i as usize) % statuses.len()];
        csv.push_str(&format!(
            "{},{},{},{:.2},{:.3},{:.1},{}\n",
            ts, dev, url, temp, volt, hum, st
        ));
    }
    fs::write(root.join("data/telemetry.csv"), csv)?;

    let mut ndjson = String::with_capacity(2_600_000);
    let svcs = [
        "auth-gateway",
        "ingest-worker",
        "search-index",
        "edge-cache",
    ];
    let lvls = ["INFO", "INFO", "INFO", "WARN", "DEBUG"];
    for i in 0..24_000i64 {
        let ts = 1_740_000_000 + i * 3;
        let svc = svcs[(i as usize) % svcs.len()];
        let lvl = lvls[((i / 3) as usize) % lvls.len()];
        let lat = 8.25 + ((i % 90) as f64) * 0.15;
        let trace = format!("trace-eu-central-{:06}-span-{}", i, i % 16);
        ndjson.push_str(&format!(
            "{{\"ts\":{},\"level\":\"{}\",\"service\":\"{}\",\"latency_ms\":{:.2},\"trace\":\"{}\"}}\n",
            ts, lvl, svc, lat, trace
        ));
    }
    fs::write(root.join("data/events.ndjson"), ndjson)?;

    // 3. Binary f64 scientific series (~2.4 MB)
    let mut f64_buf = Vec::with_capacity(300_000 * 8);
    for i in 0..300_000u64 {
        let x = 500.0 + (i as f64) * 0.125 + ((i % 13) as f64) * 0.001;
        f64_buf.extend_from_slice(&x.to_le_bytes());
    }
    fs::write(root.join("data/waveform.f64"), f64_buf)?;

    // 4. 40 small similar source files (~1.2 MB total — Smart-Solid + Trained Dict + Neural!)
    for idx in 0..40 {
        let mut src = format!("// Module service_{idx:02}.rs\nuse std::collections::HashMap;\n\n");
        for fn_i in 0..35 {
            src.push_str(&format!(
                "pub fn handle_event_{idx}_{fn_i}(ctx: &mut HashMap<String, i64>, id: u64) -> i64 {{\n\
                 \tlet base = ctx.get(\"service_{idx}\").copied().unwrap_or(0);\n\
                 \tlet delta = (id as i64).wrapping_mul(31).wrapping_add({fn_i});\n\
                 \tctx.insert(\"last_event\".to_string(), base + delta);\n\
                 \tbase + delta\n\
                 }}\n\n"
            ));
        }
        fs::write(root.join(format!("code/service_{idx:02}.rs")), src)?;
    }

    // 5. Two 3.5 MB binaries sharing ~90% content with a 4 KiB shift insertion (FastCDC + BCJ!)
    let mut big_v1 = vec![0u8; 3_500_000];
    big_v1[0..2].copy_from_slice(b"MZ");
    let mut state: u64 = 0x1234_5678_9ABC_DEF0;
    for chunk in big_v1[2..].chunks_mut(32) {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        let pattern = state.to_le_bytes();
        for (j, b) in chunk.iter_mut().enumerate() {
            *b = pattern[j % 8] & 0x7F;
        }
        if chunk.len() >= 10 {
            chunk[4] = 0xE8;
            let rel = 0x0010_0000i32.wrapping_sub((state & 0xFFFF) as i32);
            chunk[5..9].copy_from_slice(&rel.to_le_bytes());
        }
    }
    let mut big_v2 = Vec::with_capacity(big_v1.len() + 4096);
    big_v2.extend_from_slice(b"MZ");
    big_v2.extend_from_slice(&vec![0x90u8; 4096]);
    big_v2.extend_from_slice(&big_v1[2..]);
    fs::write(root.join("builds/app_v1.exe"), &big_v1)?;
    fs::write(root.join("builds/app_v2.exe"), &big_v2)?;

    // 6. High-entropy incompressible MP4 stub (~1.5 MB)
    let mut media = Vec::with_capacity(1_500_000);
    media.extend_from_slice(b"\x00\x00\x00\x18ftypmp42");
    let mut rng: u64 = 0xDEAD_BEEF_CAFE_BABE;
    while media.len() < 1_500_000 {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        media.extend_from_slice(&rng.to_le_bytes());
    }
    media.truncate(1_500_000);
    fs::write(root.join("media/clip.mp4"), media)?;

    Ok(())
}

/// Emit 5 deterministic, reproducible, multi-category benchmark suites into `out_root`
/// for fair head-to-head comparison across `baz`, `.zip`, `.tar.gz`, `.tar.bz2`,
/// `.tar.zst`, `.tar.xz`, `.7z`, and `.rar`.
fn emit_benchmark_suites(out_root: &Path) -> Result<(), Box<dyn std::error::Error>> {
    fs::create_dir_all(out_root)?;

    // Suite 1: Mixed PC Corpus (real JPEG + real PNG + source code + CSV/NDJSON + f64 + shifted EXEs + MP4)
    let s1 = out_root.join("01_mixed_pc");
    generate_phase0_corpus(&s1)?;
    // Add 3 realistic RGBA/RGB PNG screenshots/photos to the Mixed PC corpus
    for idx in 0..3u32 {
        let png_bytes = make_realistic_png(512, 512, idx, idx % 2 == 0)?;
        fs::write(s1.join(format!("photos/screen_{idx:02}.png")), png_bytes)?;
    }

    // Suite 2: Photography & Media (JPEGs + PNGs + 16-bit Bayer RAW DNG + PDF with embedded JPEGs)
    let s2 = out_root.join("02_media_photo");
    fs::create_dir_all(s2.join("jpeg"))?;
    fs::create_dir_all(s2.join("png"))?;
    fs::create_dir_all(s2.join("raw_dng"))?;
    fs::create_dir_all(s2.join("pdf_docs"))?;
    for photo_id in 0..8u16 {
        let jpg = make_realistic_jpeg(1024, 768, photo_id, 91)?;
        fs::write(s2.join(format!("jpeg/dsc_{photo_id:04}.jpg")), jpg)?;
    }
    for png_id in 0..6u32 {
        let (w, h) = if png_id < 3 { (768, 512) } else { (640, 480) };
        let png_bytes = make_realistic_png(w, h, 100 + png_id, png_id % 2 == 0)?;
        fs::write(s2.join(format!("png/capture_{png_id:02}.png")), png_bytes)?;
    }
    // 2 realistic 16-bit Bayer RGGB RAW (.dng) sensor frames (~4 MiB each)
    for raw_id in 0..2u32 {
        let mut raw = Vec::with_capacity(4 * 1024 * 1024);
        // Little-endian TIFF/DNG magic header
        raw.extend_from_slice(b"II*\x00\x08\x00\x00\x00");
        let mut rng: u32 = 0xCAFE_1000u32.wrapping_add(raw_id * 17_389);
        let samples = (4 * 1024 * 1024 - 8) / 4;
        for i in 0..samples {
            rng = rng.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let nr = ((rng >> 29) as i32) - 4;
            let ng = (((rng >> 25) & 7) as i32) - 4;
            let x = i % 1024;
            let y = i / 1024;
            let r_val = (1400 + x * 2 + y + nr).clamp(0, 4095) as u16;
            let g_val = (2400 + (x * 3) / 2 + (y * 2) + ng).clamp(0, 4095) as u16;
            raw.extend_from_slice(&r_val.to_le_bytes());
            raw.extend_from_slice(&g_val.to_le_bytes());
        }
        fs::write(s2.join(format!("raw_dng/frame_{raw_id:02}.dng")), raw)?;
    }
    // 2 PDF reports with embedded high-res JPEG /DCTDecode streams
    for pdf_id in 0..2u16 {
        let mut pdf = Vec::new();
        pdf.extend_from_slice(b"%PDF-1.7\n");
        for page in 0..3u16 {
            let jpg = make_realistic_jpeg(640, 480, 50 + pdf_id * 10 + page, 90)?;
            pdf.extend_from_slice(
                format!(
                    "{} 0 obj << /Type /XObject /Subtype /Image /Filter /DCTDecode /Length {} >>\nstream\n",
                    page + 1,
                    jpg.len()
                )
                .as_bytes(),
            );
            pdf.extend_from_slice(&jpg);
            pdf.extend_from_slice(b"\nendstream\nendobj\n");
        }
        pdf.extend_from_slice(b"%%EOF\n");
        fs::write(s2.join(format!("pdf_docs/brochure_{pdf_id:02}.pdf")), pdf)?;
    }

    // Suite 3: Structured Data & Scientific Numerics (CSV + NDJSON + f64 + i32)
    let s3 = out_root.join("03_structured_data");
    fs::create_dir_all(&s3)?;
    let mut csv = String::with_capacity(7_500_000);
    csv.push_str("timestamp,device_id,endpoint_url,temp_c,voltage_v,humidity_pct,status\n");
    let statuses = ["OK", "OK", "OK", "WARN", "OK", "OK", "OK", "IDLE"];
    for i in 0..85_000i64 {
        let ts = 1_735_000_000 + i * 2;
        let dev = format!("dev-{:03}", i % 32);
        let url = format!(
            "https://telemetry.baz.dev/v2/eu-west-{}/rack-{:02}/reading-{}",
            i % 4,
            (i / 8) % 24,
            i
        );
        let temp = 22.00 + ((i % 120) as f64) * 0.05;
        let volt = 3.300 + ((i % 15) as f64) * 0.002;
        let hum = 45.0 + ((i % 30) as f64) * 0.2;
        let st = statuses[(i as usize) % statuses.len()];
        csv.push_str(&format!(
            "{ts},{dev},{url},{temp:.2},{volt:.3},{hum:.1},{st}\n"
        ));
    }
    fs::write(s3.join("telemetry_85k.csv"), csv)?;

    let mut ndjson = String::with_capacity(4_000_000);
    let svcs = [
        "auth-gateway",
        "ingest-worker",
        "search-index",
        "edge-cache",
    ];
    let lvls = ["INFO", "INFO", "INFO", "WARN", "DEBUG"];
    for i in 0..35_000i64 {
        let ts = 1_740_000_000 + i * 3;
        let svc = svcs[(i as usize) % svcs.len()];
        let lvl = lvls[((i / 3) as usize) % lvls.len()];
        let lat = 8.25 + ((i % 90) as f64) * 0.15;
        let trace = format!("trace-eu-central-{i:06}-span-{}", i % 16);
        ndjson.push_str(&format!(
            "{{\"ts\":{ts},\"level\":\"{lvl}\",\"service\":\"{svc}\",\"latency_ms\":{lat:.2},\"trace\":\"{trace}\"}}\n"
        ));
    }
    fs::write(s3.join("events_35k.ndjson"), ndjson)?;

    let mut f64_buf = Vec::with_capacity(400_000 * 8);
    for i in 0..400_000u64 {
        let x = 500.0 + (i as f64) * 0.125 + ((i % 13) as f64) * 0.001;
        f64_buf.extend_from_slice(&x.to_le_bytes());
    }
    fs::write(s3.join("waveform_400k.f64"), f64_buf)?;

    let mut i32_buf = Vec::with_capacity(600_000 * 4);
    for i in 0..600_000i32 {
        let v = 100_000 + i * 3 + ((i * 7) % 19) - 9;
        i32_buf.extend_from_slice(&v.to_le_bytes());
    }
    fs::write(s3.join("counters_600k.i32"), i32_buf)?;

    // Suite 4: Real Source Code + Homogeneous Small JSON Configs (tests NeuralInt8 & ZstdDict)
    let s4 = out_root.join("04_code_and_text");
    fs::create_dir_all(s4.join("rust_src"))?;
    fs::create_dir_all(s4.join("configs"))?;
    let mut copied_real = 0usize;
    let repo_crates = Path::new("crates");
    if repo_crates.is_dir() {
        for entry in WalkDir::new(repo_crates)
            .follow_links(false)
            .into_iter()
            .flatten()
        {
            if entry.file_type().is_file()
                && entry.path().extension().and_then(|e| e.to_str()) == Some("rs")
            {
                if let Ok(rel) = entry.path().strip_prefix(repo_crates) {
                    let dst = s4.join("rust_src").join(rel);
                    if let Some(p) = dst.parent() {
                        let _ = fs::create_dir_all(p);
                    }
                    if fs::copy(entry.path(), &dst).is_ok() {
                        copied_real += 1;
                    }
                }
            }
        }
    }
    if copied_real == 0 {
        for idx in 0..40 {
            let mut src = format!("// Module mod_{idx:02}.rs\nuse std::collections::HashMap;\n\n");
            for fn_i in 0..40 {
                src.push_str(&format!(
                    "pub fn process_{idx}_{fn_i}(m: &mut HashMap<String, i64>, k: u64) -> i64 {{\n\
                     \tlet v = m.get(\"k_{idx}\").copied().unwrap_or(0) + (k as i64).wrapping_mul(17) + {fn_i};\n\
                     \tm.insert(\"last\".to_string(), v);\n\
                     \tv\n}}\n\n"
                ));
            }
            fs::write(s4.join(format!("rust_src/mod_{idx:02}.rs")), src)?;
        }
    }
    for i in 0..120 {
        let mut doc = String::from("{\n");
        doc.push_str(&format!(
            "  \"service_name\": \"bestazip-edge-gateway-{i:03}\",\n\
             \"datacenter_region\": \"eu-central-frankfurt-{}\",\n\
             \"telemetry_endpoint\": \"https://ingest.bestazip.dev/v3/metrics/cluster-{}\",\n\
             \"retry_policy\": {{\"max_attempts\": 5, \"backoff_ms\": {}, \"jitter\": true}},\n\
             \"routes\": [\n",
            i % 4,
            i % 6,
            100 + (i % 10) * 25
        ));
        for r in 0..16 {
            let comma = if r + 1 < 16 { "," } else { "" };
            doc.push_str(&format!(
                "    {{\"path\": \"/api/v3/node-{i:03}/endpoint-{r:02}\", \"timeout_ms\": {}, \"auth\": \"bearer_ed25519\"}}{comma}\n",
                250 + r * 10
            ));
        }
        doc.push_str("  ]\n}\n");
        fs::write(s4.join(format!("configs/svc_{i:03}.json")), doc)?;
    }

    // Suite 5: Deduplication & Shifted Build Artifacts (4 versions of a 5 MiB x86-64 binary with shifts)
    let s5 = out_root.join("05_dedup_builds");
    fs::create_dir_all(&s5)?;
    let mut base_bin = vec![0u8; 5_000_000];
    base_bin[0..2].copy_from_slice(b"MZ");
    let mut state: u64 = 0x51A7_1234_9ABC_DEF0;
    for chunk in base_bin[2..].chunks_mut(32) {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        let pattern = state.to_le_bytes();
        for (j, b) in chunk.iter_mut().enumerate() {
            *b = pattern[j % 8] & 0x7F;
        }
        if chunk.len() >= 10 {
            chunk[4] = 0xE8;
            let rel = 0x0020_0000i32.wrapping_sub((state & 0xFFFF) as i32);
            chunk[5..9].copy_from_slice(&rel.to_le_bytes());
        }
    }
    fs::write(s5.join("release_v1.0.exe"), &base_bin)?;
    fs::write(s5.join("release_v1.0_mirror.exe"), &base_bin)?;
    for (ver, shift) in [("v1.1", 4096usize), ("v1.2", 16384usize)] {
        let mut shifted = Vec::with_capacity(base_bin.len() + shift);
        shifted.extend_from_slice(b"MZ");
        shifted.extend_from_slice(&vec![0x90u8; shift]);
        shifted.extend_from_slice(&base_bin[2..]);
        fs::write(s5.join(format!("release_{ver}.exe")), shifted)?;
    }

    println!(
        "Emitted 5 deterministic benchmark suites to '{}'",
        out_root.display()
    );
    Ok(())
}

fn make_realistic_jpeg(
    w: u16,
    h: u16,
    seed_id: u16,
    quality: u8,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut rgb = Vec::with_capacity((w as usize) * (h as usize) * 3);
    let mut rng: u32 = 0x1337_0001u32.wrapping_add((seed_id as u32) * 9973);
    for y in 0..h {
        for x in 0..w {
            rng = rng.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let grain = ((rng >> 26) as i32) - 32;
            let wave_r = ((x as i32 / 3) + (y as i32 / 4) + (seed_id as i32 * 37)) & 0xFF;
            let wave_g = (((x as i32) ^ (y as i32)) / 2 + (y as i32 / 3)) & 0xFF;
            let wave_b = (255 - (y as i32 / 3) + (x as i32 / 5)) & 0xFF;
            rgb.push((wave_r + grain / 2).clamp(0, 255) as u8);
            rgb.push((wave_g + grain / 2).clamp(0, 255) as u8);
            rgb.push((wave_b + grain / 2).clamp(0, 255) as u8);
        }
    }
    let mut jpeg_buf = Vec::new();
    Encoder::new(&mut jpeg_buf, quality).encode(&rgb, w, h, ColorType::Rgb)?;
    Ok(jpeg_buf)
}

fn make_realistic_png(
    w: u32,
    h: u32,
    seed_id: u32,
    with_alpha: bool,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let channels = if with_alpha { 4usize } else { 3usize };
    let mut pixels = Vec::with_capacity((w as usize) * (h as usize) * channels);
    let mut rng: u32 = 0x9E37_79B9u32.wrapping_mul(seed_id.wrapping_add(1));
    let cx = (w / 2) as i32;
    let cy = (h / 2) as i32;
    for y in 0..h {
        for x in 0..w {
            rng = rng.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let grain = ((rng >> 29) as i32) - 4;
            let dx = x as i32 - cx;
            let dy = y as i32 - cy;
            let dist = (dx * dx + dy * dy) / 512;
            let base = (225 - dist + grain).clamp(18, 240);
            let r = (base + 14 - dy / 16).clamp(0, 255) as u8;
            let g = (base + dx / 24).clamp(0, 255) as u8;
            let b = (base - 16 + dy / 14).clamp(0, 255) as u8;
            pixels.push(r);
            pixels.push(g);
            pixels.push(b);
            if with_alpha {
                let a = if x < 16 || y < 16 || x + 16 >= w || y + 16 >= h {
                    210u8
                } else {
                    255u8
                };
                pixels.push(a);
            }
        }
    }
    let mut png_out = Vec::new();
    {
        let mut enc = png::Encoder::new(&mut png_out, w, h);
        enc.set_color(if with_alpha {
            png::ColorType::Rgba
        } else {
            png::ColorType::Rgb
        });
        enc.set_depth(png::BitDepth::Eight);
        enc.set_compression(png::Compression::Default);
        enc.set_filter(png::FilterType::Paeth);
        let mut writer = enc.write_header()?;
        writer.write_image_data(&pixels)?;
    }
    Ok(png_out)
}

fn fmt_bytes(b: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let f = b as f64;
    if f >= GIB {
        format!("{:.2} GiB", f / GIB)
    } else if f >= MIB {
        format!("{:.2} MiB", f / MIB)
    } else if f >= KIB {
        format!("{:.1} KiB", f / KIB)
    } else {
        format!("{} B", b)
    }
}
