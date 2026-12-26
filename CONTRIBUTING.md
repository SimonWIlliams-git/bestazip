# Contributing to BESTAZIP (`baz` / `.baz`)

Thank you for your interest in contributing to **BESTAZIP**! All contributions are licensed under **GPL-3.0-or-later**.

## Core Engineering Invariants

Before opening a pull request, make sure your changes respect all non-negotiable invariants:

1. **`#![forbid(unsafe_code)]`** in every crate (no `unsafe` blocks anywhere in the workspace, and keep `lzma-rust2` on `default-features = false`).
2. **Pure-Rust WASM Boundary**: `baz-format`, `baz-codecs`, `baz-neural`, and `baz-wasm` MUST compile cleanly to `wasm32-unknown-unknown` with zero C/C++ toolchains. Native C/C++ encoders belong strictly in `baz-codecs-native`.
3. **Bit-Exact Determinism in `baz-neural`**: NEVER introduce `f32` or `f64` arithmetic into `baz-neural`. Exact integer arithmetic (`i8`/`i32`/`i64`/`u128`) only — CI enforces identical `BLAKE3` output across Windows x86_64, Linux x86_64, and macOS ARM64.
4. **Sacred Bit-Exact Verifier**: Every specialized codec/transform must preserve bit-exact round-trip integrity (`BLAKE3` verified) with automatic fallback to Zstd/Store. Opt-in pixel-exact transformations (`--lossless-media`) must remain disabled by default.
5. **Security & Bounds**: Validate every untrusted length/offset before allocation (`checked_add` / `checked_mul` for 32-bit WASM safety) and add regression tests for malformed inputs.

## Local Development & Verification

```bash
# Format check
cargo fmt --all -- --check

# Strict lint (0 warnings allowed)
cargo clippy --workspace --all-targets -- -W dead_code -W unused -W unreachable_pub -D warnings

# Run full workspace test suite
cargo test --workspace

# Build native release binaries (CLI + GUI)
RUSTFLAGS="-C target-cpu=native" cargo build --release --bin baz --bin baz-gui

# Build Pure-Rust WebAssembly decoder
RUSTFLAGS="" cargo build --profile wasm-release --target wasm32-unknown-unknown -p baz-wasm
wasm-bindgen --target web --out-dir web/pkg target/wasm32-unknown-unknown/wasm-release/baz_wasm.wasm

# Run 8-suite cross-competitor benchmark harness (requires Python 3.10+)
python benches/run_benchmarks.py --runs 3
```

## Pull Request Checklist

- [ ] Code formatted with `cargo fmt --all`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` passes with 0 warnings
- [ ] `cargo test --workspace` passes (including property tests and golden determinism test)
- [ ] `wasm32-unknown-unknown` target compiles cleanly for `baz-wasm`
- [ ] New codecs/features include round-trip, malformed-input, and security boundary tests
- [ ] Benchmark changes include reproducible `python benches/run_benchmarks.py --runs 3` numbers
