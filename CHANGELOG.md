# Changelog — BESTAZIP (`baz` / `.baz`)

All notable changes to this project are documented in this file.

## [1.0.0] — 2026-12-26

First public open-source release of **BESTAZIP (`baz` / `.baz`)** under **GPL-3.0-or-later**.

### Highlights
- **Smart-Solid + Format-Aware `.baz` v1 Container (`baz-format`, `baz-engine`)**:
  - Seekable Central Directory + 32-byte EOF footer (`BAZ!` / `BAZEND!!`) for **O(1) single-file random access** (even when AEAD-encrypted or over HTTP Range requests).
  - Global shift-resilient **FastCDC + BLAKE3 deduplication**, plus **8 MiB Smart-Solid Super-Blocks** in `Max` profile preserving 128 KiB dedup spans via `ChunkSpan`.
  - STARLIT-lite similarity sorting for small-file micro-blocks + trained shared Zstd dictionaries (`CodecId::ZstdDict`).
  - Parallel multi-core Rayon **pack** & **wave-parallel unpack** with cached directory symlink verification.
  - Streaming row-group chunking for multi-GB CSV/NDJSON, `--exclude <glob>`, and `--skip-locked`.
- **15 Lossless Format-Aware Codecs (`baz-codecs`, `baz-codecs-native`, `baz-neural`)**:
  - **JPEG**: Bit-exact lossless recompression via pure-Rust `lepton_jpeg` (`-20% to -23%` savings) + optional `libjxl` `jbrd` (`--features jxl-encode`) + embedded-JPEG container pass (`EmbeddedJpegZstd`) for PDF/Office.
  - **PNG (`--lossless-media` opt-in)**: Pixel-exact Sub-Green RCT + adaptive row predictors + channel planes (`PngPixelLossless`, `-25% to -38%` vs PNG/ZIP, disabled by default).
  - **16-bit Bayer RAW `.dng` & Audio/Tensors**: Multi-channel `Delta16 + ByteShuffle` (`-24%+` vs ZIP) & `Pcodec` (`pco`) numeric compression.
  - **Tabular CSV/TSV & NDJSON/Logs**: Reversible bit-exact columnar engine (`pco` + `fsst-rs` + dictionary + Zstd, up to `120×` on structured telemetry).
  - **Source Code & Executables**: 100% Pure-Rust **SA-IS BWT + MTF + Bijective RLE0 + Multi-Table EM 8-Way SIMD rANS (`BwtRans`)**, 100% Pure-Rust **`lzma-rust2` (`Lzma2`, zero `unsafe`)** + reversible `BCJ x86-64` / `ARM64` filters, and optional **16-model integer-only (`i8`/`i32`, zero floats) neural predictor (`--ultra-neural`)**.
  - **Sacred Bit-Exact Verifier**: Every specialized transform is `BLAKE3` round-trip verified before commit with silent fallback to Zstd/Store.
- **Incremental Backups (`baz diff` & `baz append`)**:
  - O(N) `(size, mtime)` stat-cache with 2-second racy-clean guard (`--strict-hash` optional) for 100×–1000× faster incremental syncs.
  - Crash-safe append strictly past previous EOF with zero recompression of existing chunks.
- **Security Hardening**:
  - `#![forbid(unsafe_code)]` across all 8 crates; `--safe-decode` runs 100% Pure Rust zero-C decoding (default in `baz-gui` and `baz-wasm`).
  - `Argon2id` (`Standard` / `--kdf-strong`) + `ChaCha20-Poly1305` AEAD with per-chunk nonces, fresh random directory nonces, **AAD v2 (`BAZ-DIR-V2`)**, `zeroize` key wiping, and `--password-stdin` / `BAZ_PASSWORD`.
  - Strict anti-zip-bomb pre-allocation caps, dedup expansion guard, Windows reserved-name/control-char/collision rejection, and symlink-safe extraction.
- **Zero-Friction Interop & Desktop Experience**:
  - **Native GUI (`baz-gui`)**: Drag-and-drop desktop app (`egui`/`eframe`) with O(1) archive browser and `--safe-decode` enabled by default.
  - **Windows Explorer Context Menu**: No-admin HKCU install/uninstall scripts (`scripts/`).
  - **Browser WASM Extractor (`baz-wasm` + `web/index.html`)**: 100% Pure Rust (`259.8 KiB` gzipped), supports local drag-and-drop and **HTTP `206 Partial Content` Split-Fetch** (`~0.11%` bandwidth to browse encrypted archives).
  - **`.zip` Export**: `baz export-zip` converts any `.baz` archive to standard `.zip`.
- **Open-Source Release & CI**:
  - Multi-platform GitHub Actions CI (Windows x86_64, Linux x86_64, macOS ARM64 + WASM budget + RustSec audit + cross-platform golden neural determinism), CodeQL, automated Releases with `SHA256SUMS.txt`, and GitHub Pages web deployment.
