# BESTAZIP (`baz` / `.baz`)

[![License: GPL-3.0-or-later](https://img.shields.io/badge/license-GPL--3.0--or--later-blue.svg)](LICENSE)
[![Rust: #![forbid(unsafe_code)]](https://img.shields.io/badge/rust-forbid(unsafe__code)-orange.svg)](SECURITY.md)
[![WASM: 260 KiB gzipped](https://img.shields.io/badge/WASM-260%20KiB%20gzipped-38bdf8.svg)](web/index.html)

**BESTAZIP (`baz`)** is a memory-safe (`#![forbid(unsafe_code)]`), Smart-Solid, format-aware next-generation file archiver written in **Rust** (licensed under **GPL-3.0-or-later**).

It combines **`.7z`/`.tar.xz`-beating compression** on mixed PC workloads, **faster bulk extraction than `.tar.zst` and `.zip`**, **O(1) single-file random access** (even when AEAD-encrypted or streamed over HTTP), **instant incremental backups**, and a **260 KiB Pure-Rust WebAssembly browser extractor** — with zero `unsafe` code anywhere in the workspace.

---

## Headline Benchmark Summary (Median of 3 Runs, SHA-256 Verified)

Reproducible on any machine via `python benches/run_benchmarks.py --runs 3` — see the full 8-suite report in [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

| Benchmark Suite | `.zip` (DEFLATE) | `.tar.zst` (L3 MT) | `.7z` (LZMA2) | `.rar` (Solid Max) | **BESTAZIP (`baz`)** |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **1. Mixed PC (21.3 MiB)** | 8.01 MiB · 346 ms | 7.68 MiB · 341 ms | 4.85 MiB · 467 ms | 5.16 MiB · 467 ms | **4.04 MiB** (`Max +LM`, **-49.6%**) · **199 ms** unpack (`Balanced`, **#1**) |
| **2. Photo & Media (13.2 MiB)** | 8.96 MiB | 8.97 MiB | 6.69 MiB | 6.53 MiB | **5.10 MiB** (`Max +LM`, **-43.1%**) · **5.74 MiB** bit-exact (**#1**) |
| **3. Structured CSV/NDJSON/f64 (17.5 MiB)** | 2.57 MiB | 2.80 MiB | 788.7 KiB | 1.27 MiB | **149.2 KiB** (**120×**, **5.3× smaller than `.7z`**, **#1**) |
| **4. Rust Source + 139 JSON (768 KiB)** | 206.5 KiB · 296 ms | 134.9 KiB · 287 ms | 104.6 KiB · 307 ms | 120.4 KiB · 446 ms | **107.7 KiB** · **80 ms** unpack (**3.6× faster**, **#1**) |
| **5. Shifted Builds & Dedup (19.1 MiB)** | 9.10 MiB · 86 ms | 9.08 MiB · 76 ms | 1.36 MiB · 126 ms | 1.79 MiB · 152 ms | **1.36 MiB** (`14.01×`, **#1**) · **31 ms** unpack (`Fast`, **619 MiB/s**, **#1**) |
| **6. Single-File O(1) Extract** | 24.7 ms | 41.1 ms (solid) | 144.5 ms (solid) | 129.3 ms (solid) | **18.7 ms** (**7.7× faster than `.7z`**, **#1**) |
| **7. Incremental Backup (100 MiB, 1 file)** | 153.4 ms (re-pack) | 73.2 ms (re-pack) | — | 761.7 ms (re-pack) | **15.8 ms** `diff` · **20.3 ms** crash-safe `append` (**#1**) |
| **8. Encrypted Browser HTTP Range** | Full download | Full download | Full download | Full download | **5.8 KiB (`0.11%`)** via 3 HTTP 206 requests in **260 KiB WASM** |

---

## Core Capabilities

- **Format-Aware Lossless Routing (15 Codecs)**:
  - **JPEG (`.jpg`/`.jpeg`) & Embedded JPEGs (PDF/Office)**: bit-exact `lepton_jpeg` (`-20% to -23%`) + optional `libjxl` `jbrd` (`--features jxl-encode`).
  - **16-bit Bayer RAW (`.dng`) & Audio/Tensors**: multi-channel `Delta16 + ByteShuffle` and `Pcodec` (`pco`).
  - **Tabular CSV/TSV & NDJSON/Logs**: reversible bit-exact columnar split (`pco` + `fsst-rs` + dictionary + Zstd) with streaming row-groups for multi-GB files.
  - **Source Code & Executables**: 100% Pure-Rust linear-time **SA-IS `BwtRans`** (multi-table EM + 8-way SIMD rANS), 100% Pure-Rust **`lzma-rust2` (zero `unsafe`)** + `BCJ x86-64/ARM64`, plus optional **16-model integer-only neural mode (`--ultra-neural`, zero floats, bit-exact cross-platform)**.
  - **PNG (`--lossless-media`, opt-in)**: pixel-exact Sub-Green RCT + adaptive 2D filters (`-25% to -38%` vs PNG; disabled by default to preserve 100% bit-exactness).
  - **High-Entropy Media (`.mp4`, encrypted, etc.)**: zero-copy `Store` bypass.
- **Smart-Solid + Global Shift-Resilient Deduplication**: `FastCDC` + `BLAKE3` deduplication combined with 4–8 MiB Smart-Solid blocks and trained shared Zstd dictionaries.
- **Hardened Security by Default**: `#![forbid(unsafe_code)]`, `--safe-decode` (100% Pure Rust zero-C decoder), `Argon2id` (`Standard` / `--kdf-strong`) + `ChaCha20-Poly1305` AEAD with **AAD v2 (`BAZ-DIR-V2`)**, `zeroize` key wiping, strict anti-zip-bomb caps, symlink-safe extraction, and crash-safe `append`. See [SECURITY.md](SECURITY.md).
- **Zero-Friction Access**: CLI (`baz`), native drag-and-drop GUI (`baz-gui`), Windows Explorer right-click menu (`scripts/`), `baz export-zip`, and 100% client-side WebAssembly browser extractor (`web/index.html`).

---

## Workspace Architecture (8 Modular Crates)

| Crate | Pure Rust / WASM | Role |
| :--- | :---: | :--- |
| [`crates/baz-format`](crates/baz-format) | Yes | `.baz` v1 binary container (`BAZ!` / `BAZEND!!`), AEAD header, Central Directory, path sanitizer, anti-zip-bomb caps |
| [`crates/baz-codecs`](crates/baz-codecs) | Yes | Pure-Rust codecs (`ruzstd`, `pco`, `fsst-rs`, `lepton_jpeg`, `ryg-rans-rs`, `bwt_rans`, `lzma-rust2`, `png_codec`, `chacha20poly1305` + `argon2`) |
| [`crates/baz-codecs-native`](crates/baz-codecs-native) | Desktop only | Isolated C/C++ native encoders (`libzstd` fast encode & dict training, optional `--features jxl-encode`) |
| [`crates/baz-neural`](crates/baz-neural) | Yes | 100% deterministic integer-only (`i8`/`i32`/`u128`, zero floats) 16-model neural predictor (`--ultra-neural`) |
| [`crates/baz-engine`](crates/baz-engine) | Desktop | Classifier, STARLIT-lite sorter, Smart-Solid + FastCDC builder, Bit-Exact Verifier, `rayon` parallel pack/unpack, AEAD, `append`/`diff`, `.zip` export |
| [`crates/baz-cli`](crates/baz-cli) | Desktop | `baz` CLI binary + built-in benchmark generator |
| [`crates/baz-gui`](crates/baz-gui) | Desktop | `baz-gui` native drag-and-drop desktop GUI (`egui`/`eframe`, `--safe-decode` enabled by default) |
| [`crates/baz-wasm`](crates/baz-wasm) | Yes | 260 KiB gzipped Pure-Rust WebAssembly decoder powering `web/index.html` (local & HTTP 206 Range streaming) |

---

## Quick Start

### Build from Source

```bash
# Release CLI + GUI (native CPU SIMD)
RUSTFLAGS="-C target-cpu=native" cargo build --release --bin baz --bin baz-gui

# Optional: Pure-Rust WebAssembly decoder for web/index.html
RUSTFLAGS="" cargo build --profile wasm-release --target wasm32-unknown-unknown -p baz-wasm
wasm-bindgen --target web --out-dir web/pkg target/wasm32-unknown-unknown/wasm-release/baz_wasm.wasm
```

### Everyday CLI Usage

```bash
# Pack a folder (fast / balanced / max)
baz pack ./my_folder -o archive.baz --level balanced

# Maximum compression + opt-in pixel-exact PNG mode + AEAD encryption (password from stdin)
echo "my-strong-secret" | baz pack ./photos -o backup.baz -l max --lossless-media --password-stdin --kdf-strong

# Instant O(1) inspect & single-file extraction (zero full-archive decompression)
baz list archive.baz
baz info archive.baz
baz extract archive.baz path/inside/file.txt -o ./file.txt

# Full parallel unpack with 100% Pure-Rust zero-C decoding (--safe-decode)
baz unpack archive.baz -o ./restored --safe-decode

# Incremental backup (O(N) metadata stat-cache + crash-safe append with zero recompression)
baz diff backup.baz ./my_folder
baz append backup.baz ./my_folder

# Convert any .baz archive to standard .zip
baz export-zip archive.baz -o standard.zip
```

### Windows Explorer Context Menu (No Admin Needed)

```powershell
# Adds right-click "Comprimi con baz (.baz)", "Apri con BESTAZIP GUI", "Estrai qui", "Verifica", "Converti in .zip" in HKCU
.\scripts\install-context-menu.ps1
```

---

## Documentation

- [docs/FORMAT_SPEC.md](docs/FORMAT_SPEC.md) — Open `.baz` v1 binary specification
- [docs/BENCHMARKS.md](docs/BENCHMARKS.md) — Full 8-suite cross-competitor benchmark report
- [benches/README.md](benches/README.md) — Benchmark methodology & reproduction guide
- [SECURITY.md](SECURITY.md) — Threat model, security guarantees & vulnerability disclosure
- [CONTRIBUTING.md](CONTRIBUTING.md) — Engineering invariants & development workflow
- [CHANGELOG.md](CHANGELOG.md) — Release history

## License

Licensed under the **GNU General Public License v3.0 or later** — see [LICENSE](LICENSE).
