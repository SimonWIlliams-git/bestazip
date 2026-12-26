# Security Policy — BESTAZIP (`baz` / `.baz`)

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `1.0.x` | Yes |
| `< 1.0.0` | No (upgrade to `1.0.0`) |

## Security Architecture & Guarantees

BESTAZIP is designed from the ground up to safely handle untrusted archives:

1. **Memory Safety (`#![forbid(unsafe_code)]`)**:
   - Every crate in the workspace (`baz-format`, `baz-codecs`, `baz-codecs-native`, `baz-neural`, `baz-engine`, `baz-cli`, `baz-gui`, `baz-wasm`) enforces `#![forbid(unsafe_code)]`.
   - Use `--safe-decode` on CLI (enabled **by default** in `baz-gui` when browsing untrusted archives, and always active in `baz-wasm`) to execute **100% Pure Rust** decoding (`ruzstd`, `lzma-rust2` with `optimization` disabled, `lepton_jpeg`, `pco`, `fsst-rs`, `ryg-rans-rs`) with **zero C/C++ code** in the attack surface.
2. **Authenticated Encryption (AEAD) & Key Hygiene**:
   - Optional password protection uses **Argon2id** (`Standard`: 16 MiB / `t=2`, or `--kdf-strong`: 64 MiB / `t=3`) + **ChaCha20-Poly1305** with per-chunk nonces, chunk metadata AAD, fresh random 12-byte directory nonces per `append`, and **AAD v2** (`BAZ-DIR-V2`) binding header version, flags, and directory offset against rollback and flag spoofing.
   - Derived symmetric keys and GUI password buffers are automatically wiped from memory via `zeroize`.
   - CLI supports `--password-stdin` and `BAZ_PASSWORD` to avoid leaking secrets in process command-line arguments.
3. **Anti-Zip-Bomb & Allocation Bounds**:
   - Strict pre-allocation bounds on header, Central Directory, chunk sizes (`MAX_CHUNK_RAW_SIZE` / `MAX_CHUNK_COMP_SIZE`), `pco` page decoding, `lzma-rust2` dictionary sizes, `BwtRans` symbol counts, `NeuralInt8` block counts, and deduplication "billion-laughs" expansion ratios (`--max-extract-bytes`).
   - Browser WASM enforces strict Argon2id RAM caps (`<= 128 MiB`) and single-file RAM caps (`<= 512 MiB`).
4. **Path Traversal, Symlink & Crash Safety**:
   - Rejects `..`, drive letters, absolute paths, NUL/control bytes, Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`), duplicate paths, case collisions, and file/directory prefix collisions.
   - `unpack` refuses to traverse or overwrite pre-existing symlinks/junctions.
   - `append` writes new chunks strictly past old EOF so a crash or power loss never corrupts the existing archive snapshot.

## Reporting a Vulnerability

If you discover a security vulnerability (panic/DoS on malformed `.baz`, path traversal, cryptographic flaw, memory exhaustion, or codec round-trip mismatch):

1. **Do NOT open a public GitHub issue** with exploit payloads before coordinated disclosure.
2. Use GitHub **Private Vulnerability Reporting** (Security tab → *Report a vulnerability*) on the repository, or contact the maintainer privately with:
   - Affected version & platform (OS, CPU, CLI/GUI/WASM)
   - Minimal reproducing `.baz` input or test case
   - Expected vs. actual behavior
3. We aim to acknowledge reports within **72 hours** and release a verified fix with regression tests as soon as possible.
