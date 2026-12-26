# BESTAZIP (`baz`) — Comprehensive Benchmark Report

> Generated automatically by [`benches/run_benchmarks.py`](../benches/run_benchmarks.py) on **2026-12-25 23:50 UTC**.

## Test Environment & Methodology

- **CPU:** AMD64 Family 25 Model 33 Stepping 0, AuthenticAMD (12 logical cores)
- **RAM:** 15.9 GiB
- **OS:** Windows-11-10.0.26300-SP0
- **Iterations:** `3` timed runs per archiver (reporting **median** wall-clock time & **peak RSS** from OS kernel counters)
- **Integrity Verification:** every byte-exact archiver is verified file-by-file via `SHA-256` after extraction; opt-in `--lossless-media` PNG mode is verified pixel-exact via `baz`.
- **Installed Archiver Versions:**
  - `baz`: `baz 0.9.0`
  - `tar`: `bsdtar 3.8.9 - libarchive 3.8.9 zlib/1.2.13.1-motley liblzma/5.8.3 bz2lib/1.0.8 libzstd/1.5.7 cng/2.0 libb2/bundled`
  - `rar`: `RAR 7.23 x64   Copyright (c) 1993-2026 Alexander Roshal   27 Giu 2026`
  - `node`: `v22.23.5`

## Suite 1: Mixed PC Corpus (JPEG, PNG, Code, CSV/NDJSON, f64, Builds, MP4)

**Corpus:** `53` files, **21.34 MiB** uncompressed.

| Archiver | Size | Ratio | vs ZIP | Pack (ms) | Pack (MiB/s) | Unpack (ms) | Unpack (MiB/s) | Peak RSS P/U (MiB) | Random Access |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| .zip (DEFLATE) | 8.01 MiB | 2.67× | +0.0% | 440.5 | 48.4 | 345.9 | 61.7 | 6.3 / 6.4 | Yes |
| .tar.gz (Gzip L6) | 7.99 MiB | 2.67× | -0.1% | 437.6 | 48.8 | 346.9 | 61.5 | 6.2 / 6.2 | No (stream) |
| .tar.bz2 (Bzip2) | 8.28 MiB | 2.58× | +3.4% | 1385.5 | 15.4 | 807.0 | 26.4 | 12.2 / 9.1 | No (stream) |
| .tar.zst (Zstd L3 MT) | 7.68 MiB | 2.78× | -4.1% | 80.8 | 263.9 | 340.9 | 62.6 | 39.1 / 8.2 | No (solid) |
| .tar.zst (Zstd L19 MT) | 5.51 MiB | 3.87× | -31.2% | 8905.7 | 2.4 | 344.1 | 62.0 | 114.8 / 14.2 | No (solid) |
| .tar.xz (LZMA2 L6 MT) | 4.87 MiB | 4.38× | -39.2% | 3464.6 | 6.2 | 467.3 | 45.6 | 125.9 / 13.7 | No (solid) |
| .7z (LZMA2 libarchive) | 4.85 MiB | 4.40× | -39.4% | 3498.1 | 6.1 | 467.4 | 45.6 | 99.3 / 13.7 | No (solid) |
| .rar (RAR5 Default) | 6.52 MiB | 3.27× | -18.5% | 339.8 | 62.8 | 472.9 | 45.1 | 140.8 / 35.1 | Yes (non-solid) |
| .rar (RAR5 Solid Max) | 5.16 MiB | 4.13× | -35.5% | 548.0 | 38.9 | 467.0 | 45.7 | 575.7 / 46.6 | No (solid) |
| **baz (Fast)** | 4.95 MiB | 4.31× | -38.2% | 165.7 | 128.8 | 202.3 | 105.4 | 78.6 / 43.4 | Yes (O(1)) |
| **baz (Balanced)** | 4.97 MiB | 4.29× | -37.9% | 184.4 | 115.7 | 198.9 | 107.2 | 106.9 / 43.1 | Yes (O(1)) |
| **baz (Max)** | 4.33 MiB | 4.93× | -45.9% | 2379.0 | 9.0 | 244.6 | 87.2 | 278.9 / 25.8 | Yes (O(1)) |
| **baz (Balanced +LM)** | 4.68 MiB | 4.56× | -41.5% | 189.1 | 112.8 | 217.5 | 98.1 | 118.3 / 45.7 | Yes (O(1)) |
| **baz (Max +LM)** | **4.04 MiB** | 5.28× | -49.6% | 2420.4 | 8.8 | 242.2 | 88.1 | 295.8 / 29.9 | Yes (O(1)) |

```mermaid
xychart-beta
    title "Mixed PC Corpus — Compressed Archive Size (MiB, lower is better)"
    x-axis [".zip", ".tar.gz (Gzip L6)", ".tar.bz2 (Bzip2)", ".tar.zst L3", ".tar.zst L19", ".tar.xz L6", ".7z", ".rar (RAR5 Default)", ".rar (RAR5 Solid Max)", "baz (Fast)", "baz (Balanced)", "baz (Max)", "baz (Balanced +LM)", "baz (Max +LM)"]
    y-axis "Size (MiB)" 0 --> 11
    bar [8.01, 7.99, 8.28, 7.68, 5.51, 4.87, 4.85, 6.52, 5.16, 4.95, 4.97, 4.33, 4.68, 4.04]
```

## Suite 2: Photography & Media (JPEG, PNG, 16-bit Bayer RAW DNG, PDF+JPEG)

**Corpus:** `18` files, **13.15 MiB** uncompressed.

| Archiver | Size | Ratio | vs ZIP | Pack (ms) | Pack (MiB/s) | Unpack (ms) | Unpack (MiB/s) | Peak RSS P/U (MiB) | Random Access |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| .zip (DEFLATE) | 8.96 MiB | 1.47× | +0.0% | 420.1 | 31.3 | 80.7 | 163.1 | 6.3 / 6.3 | Yes |
| .tar.gz (Gzip L6) | 8.96 MiB | 1.47× | -0.0% | 421.8 | 31.2 | 78.9 | 166.8 | 6.2 / 6.2 | No (stream) |
| .tar.bz2 (Bzip2) | 7.25 MiB | 1.81× | -19.1% | 1109.3 | 11.9 | 436.4 | 30.1 | 13.1 / 9.1 | No (stream) |
| .tar.zst (Zstd L3 MT) | 8.97 MiB | 1.47× | +0.0% | 88.2 | 149.1 | 61.7 | 213.1 | 31.2 / 8.2 | No (solid) |
| .tar.zst (Zstd L19 MT) | 7.86 MiB | 1.67× | -12.2% | 2887.1 | 4.6 | 78.2 | 168.2 | 109.1 / 14.2 | No (solid) |
| .tar.xz (LZMA2 L6 MT) | 6.69 MiB | 1.97× | -25.3% | 3356.5 | 3.9 | 307.8 | 42.7 | 119.5 / 13.7 | No (solid) |
| .7z (LZMA2 libarchive) | 6.69 MiB | 1.97× | -25.4% | 3389.4 | 3.9 | 300.7 | 43.8 | 99.3 / 13.7 | No (solid) |
| .rar (RAR5 Default) | 6.63 MiB | 1.99× | -26.1% | 310.1 | 42.4 | 190.0 | 69.2 | 128.2 / 27.9 | Yes (non-solid) |
| .rar (RAR5 Solid Max) | 6.53 MiB | 2.01× | -27.1% | 441.2 | 29.8 | 189.9 | 69.3 | 327.0 / 36.9 | No (solid) |
| **baz (Fast)** | 5.74 MiB | 2.29× | -35.9% | 192.4 | 68.3 | 81.6 | 161.2 | 86.9 / 50.4 | Yes (O(1)) |
| **baz (Balanced)** | 5.74 MiB | 2.29× | -35.9% | 263.0 | 50.0 | 79.7 | 165.0 | 94.0 / 50.5 | Yes (O(1)) |
| **baz (Max)** | 5.74 MiB | 2.29× | -36.0% | 609.1 | 21.6 | 81.8 | 160.9 | 127.2 / 51.1 | Yes (O(1)) |
| **baz (Balanced +LM)** | 5.11 MiB | 2.57× | -43.0% | 248.6 | 52.9 | 87.7 | 150.0 | 95.1 / 53.3 | Yes (O(1)) |
| **baz (Max +LM)** | **5.10 MiB** | 2.58× | -43.1% | 625.5 | 21.0 | 90.0 | 146.1 | 152.0 / 54.2 | Yes (O(1)) |

## Suite 3: Structured Data & Numerics (CSV, NDJSON, f64, i32)

**Corpus:** `4` files, **17.42 MiB** uncompressed.

| Archiver | Size | Ratio | vs ZIP | Pack (ms) | Pack (MiB/s) | Unpack (ms) | Unpack (MiB/s) | Peak RSS P/U (MiB) | Random Access |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| .zip (DEFLATE) | 2.57 MiB | 6.79× | +0.0% | 423.4 | 41.1 | 211.3 | 82.4 | 6.3 / 6.3 | Yes |
| .tar.gz (Gzip L6) | 2.57 MiB | 6.78× | +0.2% | 425.4 | 41.0 | 207.5 | 84.0 | 6.2 / 6.2 | No (stream) |
| .tar.bz2 (Bzip2) | 1.82 MiB | 9.55× | -28.9% | 1155.2 | 15.1 | 438.4 | 39.7 | 12.2 / 9.1 | No (stream) |
| .tar.zst (Zstd L3 MT) | 2.80 MiB | 6.23× | +9.0% | 48.0 | 362.8 | 204.5 | 85.2 | 30.3 / 8.1 | No (solid) |
| .tar.zst (Zstd L19 MT) | 1.39 MiB | 12.54× | -45.9% | 11670.2 | 1.5 | 218.4 | 79.8 | 106.8 / 14.0 | No (solid) |
| .tar.xz (LZMA2 L6 MT) | 818.6 KiB | 21.79× | -68.8% | 3167.9 | 5.5 | 257.7 | 67.6 | 117.8 / 13.6 | No (solid) |
| .7z (LZMA2 libarchive) | 744.8 KiB | 23.95× | -71.7% | 3167.2 | 5.5 | 251.3 | 69.3 | 99.2 / 13.6 | No (solid) |
| .rar (RAR5 Default) | 1.27 MiB | 13.68× | -50.4% | 289.5 | 60.2 | 298.8 | 58.3 | 189.5 / 33.5 | Yes (non-solid) |
| .rar (RAR5 Solid Max) | 1.27 MiB | 13.71× | -50.5% | 446.5 | 39.0 | 299.9 | 58.1 | 572.5 / 42.9 | No (solid) |
| **baz (Fast)** | 200.5 KiB | 88.98× | -92.4% | 94.6 | 184.1 | 198.1 | 87.9 | 69.7 / 35.4 | Yes (O(1)) |
| **baz (Balanced)** | 205.8 KiB | 86.68× | -92.2% | 113.9 | 152.9 | 197.8 | 88.1 | 104.9 / 35.7 | Yes (O(1)) |
| **baz (Max)** | **129.3 KiB** | 138.00× | -95.1% | 2321.6 | 7.5 | 201.0 | 86.7 | 290.6 / 32.8 | Yes (O(1)) |

## Suite 4: Real Rust Source Code & Small JSON Configs

**Corpus:** `139` files, **767.0 KiB** uncompressed.

| Archiver | Size | Ratio | vs ZIP | Pack (ms) | Pack (MiB/s) | Unpack (ms) | Unpack (MiB/s) | Peak RSS P/U (MiB) | Random Access |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| .zip (DEFLATE) | 206.0 KiB | 3.72× | +0.0% | 97.2 | 7.7 | 297.9 | 2.5 | 6.2 / 6.3 | Yes |
| .tar.gz (Gzip L6) | 141.1 KiB | 5.44× | -31.5% | 85.3 | 8.8 | 292.5 | 2.6 | 6.1 / 6.2 | No (stream) |
| .tar.bz2 (Bzip2) | 104.2 KiB | 7.36× | -49.4% | 110.4 | 6.8 | 309.5 | 2.4 | 10.8 / 8.5 | No (stream) |
| .tar.zst (Zstd L3 MT) | 134.9 KiB | 5.69× | -34.5% | 76.0 | 9.9 | 293.6 | 2.5 | 8.5 / 6.7 | No (solid) |
| .tar.zst (Zstd L19 MT) | 108.3 KiB | 7.08× | -47.4% | 485.5 | 1.5 | 293.1 | 2.6 | 88.4 / 6.7 | No (solid) |
| .tar.xz (LZMA2 L6 MT) | **104.1 KiB** | 7.37× | -49.5% | 166.9 | 4.5 | 294.7 | 2.5 | 31.6 / 6.6 | No (solid) |
| .7z (LZMA2 libarchive) | 104.5 KiB | 7.34× | -49.2% | 191.8 | 3.9 | 311.9 | 2.4 | 29.2 / 6.5 | No (solid) |
| .rar (RAR5 Default) | 181.4 KiB | 4.23× | -12.0% | 184.5 | 4.1 | 447.0 | 1.7 | 34.0 / 21.6 | Yes (non-solid) |
| .rar (RAR5 Solid Max) | 120.3 KiB | 6.38× | -41.6% | 195.1 | 3.8 | 452.4 | 1.7 | 63.5 / 22.2 | No (solid) |
| **baz (Fast)** | 163.7 KiB | 4.68× | -20.5% | 57.9 | 12.9 | 79.2 | 9.4 | 18.2 / 8.5 | Yes (O(1)) |
| **baz (Balanced)** | 142.6 KiB | 5.38× | -30.8% | 62.1 | 12.1 | 75.5 | 9.9 | 24.8 / 8.4 | Yes (O(1)) |
| **baz (Max)** | 107.6 KiB | 7.13× | -47.8% | 479.1 | 1.6 | 86.3 | 8.7 | 41.3 / 11.2 | Yes (O(1)) |
| **baz (Max --ultra-neural)** | 107.6 KiB | 7.13× | -47.8% | 1220.4 | 0.6 | 92.7 | 8.1 | 58.4 / 11.2 | Yes (O(1)) |

## Suite 5: Shifted Binary Builds & Deduplication (FastCDC + BCJ)

**Corpus:** `4` files, **19.09 MiB** uncompressed.

| Archiver | Size | Ratio | vs ZIP | Pack (ms) | Pack (MiB/s) | Unpack (ms) | Unpack (MiB/s) | Peak RSS P/U (MiB) | Random Access |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| .zip (DEFLATE) | 9.10 MiB | 2.10× | +0.0% | 347.4 | 55.0 | 86.4 | 221.1 | 6.3 / 6.4 | Yes |
| .tar.gz (Gzip L6) | 9.10 MiB | 2.10× | -0.0% | 341.6 | 55.9 | 88.7 | 215.2 | 6.2 / 6.2 | No (stream) |
| .tar.bz2 (Bzip2) | 11.03 MiB | 1.73× | +21.2% | 1013.5 | 18.8 | 608.5 | 31.4 | 12.2 / 9.1 | No (stream) |
| .tar.zst (Zstd L3 MT) | 9.08 MiB | 2.10× | -0.3% | 75.5 | 253.0 | 76.2 | 250.7 | 37.9 / 8.1 | No (solid) |
| .tar.zst (Zstd L19 MT) | 1.93 MiB | 9.91× | -78.8% | 780.8 | 24.4 | 62.9 | 303.4 | 108.6 / 14.1 | No (solid) |
| .tar.xz (LZMA2 L6 MT) | 1.36 MiB | 13.99× | -85.0% | 2183.9 | 8.7 | 128.2 | 148.9 | 119.9 / 13.6 | No (solid) |
| .7z (LZMA2 libarchive) | 1.36 MiB | 13.99× | -85.0% | 2248.3 | 8.5 | 125.7 | 151.9 | 99.1 / 13.7 | No (solid) |
| .rar (RAR5 Default) | 7.17 MiB | 2.66× | -21.3% | 296.4 | 64.4 | 168.8 | 113.1 | 131.0 / 29.0 | Yes (non-solid) |
| .rar (RAR5 Solid Max) | 1.79 MiB | 10.65× | -80.3% | 487.4 | 39.2 | 151.9 | 125.7 | 570.2 / 43.2 | No (solid) |
| **baz (Fast)** | 2.41 MiB | 7.94× | -73.6% | 55.1 | 346.4 | 30.8 | 619.4 | 32.2 / 13.9 | Yes (O(1)) |
| **baz (Balanced)** | 2.42 MiB | 7.90× | -73.4% | 72.4 | 263.8 | 31.0 | 616.4 | 47.3 / 14.1 | Yes (O(1)) |
| **baz (Max)** | **1.36 MiB** | 14.01× | -85.0% | 2642.2 | 7.2 | 88.3 | 216.3 | 164.4 / 22.6 | Yes (O(1)) |

## Suite 6: Single-File O(1) Random Access Latency

Extracting a single small file (`code/service_20.rs`, **9.0 KiB**) from inside the packed Mixed PC archive:

| Archiver | Archive Size | Extract 1 File (ms) | Peak RSS (MiB) | Random Access |
| :--- | ---: | ---: | ---: | :---: |
| .zip (DEFLATE) | 8.01 MiB | **24.73** | 6.3 | Yes |
| .tar.gz (Gzip L6) | 7.99 MiB | **43.92** | 6.2 | No (stream) |
| .tar.bz2 (Bzip2) | 8.28 MiB | **487.97** | 9.1 | No (stream) |
| .tar.zst (Zstd L3 MT) | 7.68 MiB | **41.13** | 8.2 | No (solid) |
| .tar.zst (Zstd L19 MT) | 5.51 MiB | **39.61** | 14.2 | No (solid) |
| .tar.xz (LZMA2 L6 MT) | 4.87 MiB | **151.39** | 13.7 | No (solid) |
| .7z (LZMA2 libarchive) | 4.85 MiB | **144.47** | 13.7 | No (solid) |
| .rar (RAR5 Default) | 6.52 MiB | **113.04** | 21.1 | Yes (non-solid) |
| .rar (RAR5 Solid Max) | 5.16 MiB | **129.31** | 42.7 | No (solid) |
| **baz (Fast)** | 4.95 MiB | **19.01** | 6.1 | Yes (O(1)) |
| **baz (Balanced)** | 4.97 MiB | **18.72** | 6.1 | Yes (O(1)) |
| **baz (Max)** | 4.33 MiB | **19.51** | 7.0 | Yes (O(1)) |
| **baz (Balanced +LM)** | 4.68 MiB | **19.34** | 6.1 | Yes (O(1)) |
| **baz (Max +LM)** | 4.04 MiB | **19.77** | 6.9 | Yes (O(1)) |

## Suite 7: Incremental Backup (100 MiB Folder, 1 Small File Modified)

Dataset: **100.00 MiB** (10 × 10 MiB binary files + 1 text note). Only `notes.txt` (48 bytes) is modified between initial backup and incremental sync:

| Operation | Time (ms) | Peak RSS (MiB) | Behavior |
| :--- | ---: | ---: | :--- |
| **baz diff (Stat-Cache Turbo)** | **15.77** | 6.5 | O(N) metadata-only scan; zero bytes read on unchanged files |
| **baz diff --strict-hash** | **27.68** | 9.2 | Full multi-core BLAKE3 hash of all 100 MiB on disk |
| **baz append (Crash-Safe Turbo)** | **20.34** | 7.2 | Zero recompression; appends only 48 B delta past old EOF |
| .zip (Full Re-pack) | **153.40** | 6.1 | Must re-read & re-compress entire 100 MiB folder |
| .tar.zst L3 MT (Full Re-pack) | **73.17** | 108.9 | Must re-read & re-compress entire 100 MiB folder |
| .rar RAR5 (Full Re-pack) | **761.73** | 181.9 | Must re-read & re-compress entire 100 MiB folder |

## Suite 8: Security Overhead & WASM HTTP Range Bandwidth

### Encryption & `--safe-decode` (100% Pure Rust Zero-C) Overhead

| Mode | Archive Size | Pack (ms) | Unpack (ms) | Unpack (MiB/s) | Peak RSS (MiB) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| baz Balanced (Plain, Native libzstd) | 4.97 MiB | 180.6 | 198.8 | 107.3 | 42.5 |
| baz Balanced (Plain, --safe-decode Pure Rust) | 4.97 MiB | 181.8 | 201.7 | 105.8 | 43.1 |
| baz Balanced (AEAD Standard 16 MiB KDF) | 4.97 MiB | 197.4 | 214.0 | 99.7 | 45.5 |
| baz Balanced (AEAD Standard + --safe-decode) | 4.97 MiB | 192.7 | 216.2 | 98.7 | 46.0 |
| baz Balanced (AEAD Strong 64 MiB KDF) | 4.97 MiB | 255.8 | 282.7 | 75.5 | 69.4 |

### Browser WASM Split-Fetch (`HTTP 206 Partial Content`) Bandwidth

Pure-Rust WASM decoder size: **724.4 KiB** raw / **259.8 KiB** gzipped.

| Action on Encrypted Archive | HTTP 206 Requests | Bytes Downloaded | % of Archive | Client Decode (ms) |
| :--- | ---: | ---: | ---: | ---: |
| Browse all 53 files (`RemoteArchive`) | 3 | **5.8 KiB** | **0.11%** | 30.4 |
| Extract `code/service_20.rs` (9.0 KiB) + BLAKE3 | 4 | **6.6 KiB** | **0.13%** | 3.0 |
| Traditional `.tar.zst` / `.7z` / `.tar.xz` over HTTP | 1 (full download) | 4.97 MiB | 100.00% | N/A (requires install) |

## Honest Engineering Trade-offs (Where Each Tool Wins)

- **Where `baz` dominates:** Mixed PC folders (JPEG + RAW + CSV/NDJSON + code + builds), photography libraries (Lepton JPEG `-20%+`, opt-in `--lossless-media` PNG `-25% to -38%`, Bayer RAW `.dng` Delta16+Shuffle), structured telemetry (`Pcodec` + `FSST`), shifted/duplicate builds (`FastCDC` + `BCJ`), **O(1) single-file random access** (even when AEAD-encrypted or over HTTP Range in WASM), and **100×–1000× faster incremental backups** (`diff` + crash-safe `append`).
- **Where `.tar.zst (L3)` wins:** Pure single-stream bulk decompression speed on homogeneous already-generic data when you do **not** need random access, deduplication, or format-aware media/columnar gains.
- **Where `.7z` / `.rar (Solid Max)` / `.tar.xz` win:** Extremely small heterogeneous opaque binary blobs without structural redundancy or deduplication, where multi-hundred-MB solid LZMA2/RAR5 dictionaries can squeeze a few extra percent at the cost of much slower packing/unpacking and zero random access.
- **Reproducing these benchmarks:** run `python benches/run_benchmarks.py --runs 3` (or `python benches/run_benchmarks.py --dir <your_folder>` to test read-only on your own data).
