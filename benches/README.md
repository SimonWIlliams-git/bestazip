# BESTAZIP (`baz`) Benchmark Suite

Reproducible, zero-dependency benchmark harness comparing **BESTAZIP (`baz`)** head-to-head against:
- **`.zip`** (DEFLATE)
- **`.tar.gz`** (Gzip L6)
- **`.tar.bz2`** (Bzip2 L9)
- **`.tar.zst`** (Zstd L3 & L19, multi-threaded)
- **`.tar.xz`** (LZMA2 L6, multi-threaded)
- **`.7z`** (LZMA2 Solid — uses `7z` CLI if installed, otherwise `bsdtar`/`libarchive`)
- **`.rar`** (RAR5 Default & Solid Max — automatically enabled if `WinRAR`/`rar` is installed)

## Usage

First build `baz` in release mode:

```bash
cargo build --release --bin baz
```

Run the full 8-suite benchmark (3 iterations, median wall-clock time, OS kernel Peak RSS, SHA-256 verification):

```bash
python benches/run_benchmarks.py --runs 3
```

Run on **any real local directory** (strictly read-only; never modifies your files):

```bash
python benches/run_benchmarks.py --dir "C:\Path\To\Your\Folder" --runs 3
```

Run a subset of suites (e.g. only Mixed PC + Random Access + Incremental):

```bash
python benches/run_benchmarks.py --suites 1,6,7 --runs 3
```

## Outputs
- [`docs/BENCHMARKS.md`](../docs/BENCHMARKS.md): Full Markdown report with tables, Mermaid charts, and trade-off analysis.
- [`benches/results.json`](results.json): Raw machine-readable JSON metrics.
