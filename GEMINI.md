# BESTAZIP (`baz` / `.baz`) — Project Instructions

## Architecture (8-Crate Rust Workspace, GPL-3.0-or-later)
- `crates/baz-format`: 100% Pure Rust `.baz` v1 container spec (`BAZ!` / `BAZEND!!`), AEAD header, Central Directory, anti-zip-bomb bounds.
- `crates/baz-codecs`: 100% Pure Rust WASM-ready codecs (`ruzstd`, `pco`, `fsst-rs`, `lepton_jpeg`, `ryg-rans-rs`, `bwt_rans`, `lzma-rust2`, `png_codec`, `chacha20poly1305` + `argon2`).
- `crates/baz-codecs-native`: Desktop-only C/C++ FFI isolation (`libzstd` fast encode/dict training, optional `jxl-encode`).
- `crates/baz-neural`: 100% deterministic integer-only (`i8`/`i32`/`u128`, zero floats) 16-model neural predictor (`--ultra-neural`).
- `crates/baz-engine`: Classifier, STARLIT-lite sorter, FastCDC dedup + Smart-Solid super-blocks, Bit-Exact Verifier, `rayon` MT, AEAD, `append`/`diff`.
- `crates/baz-cli` (`baz`), `crates/baz-gui` (`baz-gui`), `crates/baz-wasm` (`web/pkg` browser HTTP Range decoder).

## Non-Negotiable Invariants
1. `#![forbid(unsafe_code)]` in EVERY crate (and `lzma-rust2` MUST keep `default-features = false` so zero `unsafe` enters deps).
2. `baz-format`, `baz-codecs`, `baz-neural`, and `baz-wasm` MUST stay 100% Pure Rust (zero C/C++ toolchains for clean WASM).
3. `baz-neural` MUST NEVER use `f32`/`f64` — exact integer arithmetic only for bit-exact cross-platform determinism (golden BLAKE3 test).
4. Every specialized transform MUST pass `BLAKE3` round-trip verification before commit with automatic safe fallback to Zstd/Store.
5. Never weaken path sanitization, symlink checks, `zeroize` key wiping, AEAD AAD v2, or pre-allocation bounds.

## Build, Lint & Verify
On Windows, prefix Cargo commands with MSVC `vcvars64.bat` (`cmd /c '"C:\Program Files (x86)\Microsoft Visual Studio\2019\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul && ...'`).
- Format & Lint: `cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings`
- Tests: `cargo test --workspace`
- Desktop Release: `set RUSTFLAGS=-C target-cpu=native && cargo build --release --bin baz --bin baz-gui`
- WASM Bundle: `set RUSTFLAGS= && cargo build --profile wasm-release --target wasm32-unknown-unknown -p baz-wasm && wasm-bindgen --target web --out-dir web/pkg target/wasm32-unknown-unknown/wasm-release/baz_wasm.wasm`
- Benchmarks: `python benches/run_benchmarks.py --runs 3`
