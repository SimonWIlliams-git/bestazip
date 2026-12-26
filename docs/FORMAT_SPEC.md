# BESTAZIP Binary Format Specification (`.baz` v1)

## 1. Design Goals
- **O(1) Random Access**: Central Directory at the end of the archive with a fixed 32-byte footer (like `.zip`), enabling instant listing and single-file extraction without decompressing unrelated data — even over HTTP Range Requests or when encrypted.
- **Smart-Solid Efficiency**: Small files (`<= 2 MiB`) are grouped by detected class, extension, and content similarity (STARLIT-lite) into homogeneous micro-blocks (4 MiB) for cross-file compression while preserving fast single-file extraction and optional shared trained Zstd dictionaries.
- **Global Deduplication**: Large files are split with `FastCDC` content-defined chunking and deduplicated globally by `BLAKE3` hash (immune to byte shifts).
- **Format-Aware Lossless Codecs**: Every chunk carries its own `CodecId` (`Store`, `Zstd`, `ZstdDict`, `ByteShuffleZstd`, `BcjX86Zstd`, `ColumnarCsv`, `ColumnarNdjson`, `PcoNumeric`, `JpegLossless`, `RansGraph`, `NeuralInt8`).
- **Bit-Exact Guarantee & Safety**: Every file stores a full 32-byte `BLAKE3` hash; every chunk stores an `XXH3-64` checksum and strict pre-allocation size limits (anti-zip-bomb). Optional AEAD encryption uses `Argon2id` + `ChaCha20-Poly1305` with per-chunk nonces.

## 2. File Layout (Little-Endian)

```text
+----------------------------------------------------------------------+
| Header (12 bytes)                                                    |
|   magic:       [u8; 4] = b"BAZ!"                                     |
|   version:     u16     = 1                                           |
|   flags:       u16     (bit 0: ENCRYPTED, bit 1: HAS_DICTS, bit 2: LOSSLESS_MEDIA, bit 3: DIR_NONCE_PREFIX, bit 4: DIR_AAD_V2)|
|   header_crc:  u32     = xxh3_64(header[0..8]) as u32                |
+----------------------------------------------------------------------+
| Optional Crypto Header (44 bytes, present iff FLAG_ENCRYPTED != 0)   |
|   salt:         [u8; 16] (Argon2id salt)                             |
|   argon2_m_kib: u32      (memory cost in KiB, capped at 512 MiB)     |
|   argon2_t_cost:u32      (iterations, 1..=16)                        |
|   argon2_p_cost:u32      (parallelism lanes, 1..=16)                 |
|   base_nonce:   [u8; 12] (XORed with chunk_index for per-chunk AEAD) |
|   crypto_crc:   u32      = xxh3_64(crypto_header[0..40]) as u32      |
+----------------------------------------------------------------------+
| Chunk Payload Area (variable)                                        |
|   Concatenation of compressed (and optionally ChaCha20-Poly1305      |
|   AEAD-sealed) chunk bytes, addressed by (offset, comp_len) in CD.   |
+----------------------------------------------------------------------+
| Central Directory (Zstd compressed, optionally AEAD-sealed)          |
|   Serialized binary encoding of:                                     |
|     - chunk_count: u32                                               |
|     - chunks: [ChunkEntry; chunk_count]                              |
|     - file_count:  u32                                               |
|     - files:  [FileEntry; file_count]                                |
|     - (if FLAG_HAS_DICTS): dict_count: u16 + [len: u32, bytes]       |
+----------------------------------------------------------------------+
| Footer (32 bytes, fixed at EOF)                                      |
|   dir_offset:    u64   (byte offset where compressed directory begins)|
|   dir_comp_len:  u64   (byte length of compressed/sealed directory)  |
|   dir_raw_len:   u32   (uncompressed directory length, capped)       |
|   dir_xxh3:      u32   (low 32 bits of xxh3_64 of stored directory)  |
|   magic_end:     [u8; 8] = b"BAZEND!!"                               |
+----------------------------------------------------------------------+
```

## 3. Codec Identifiers (`u8`)

| ID | Name | Description |
| :---: | :--- | :--- |
| `0` | `Store` | Raw uncompressed bytes (zero-copy bypass for high-entropy data) |
| `1` | `Zstd` | Standard Zstandard frame (`libzstd` encode, pure-Rust `ruzstd` WASM decode) |
| `2` | `ByteShuffleZstd` | Byte-stride (`2/4/8B`), Bit-Shuffle (`16/32/64-bit`), or multi-channel Delta+Shuffle (`101..105`: Bayer RAW `.dng` / RGB16 / WAV / RGB8) + Zstd |
| `3` | `BcjX86Zstd` | Reversible executable branch filter (`param=0`: x86/x86-64, `param=1`: ARM64) + Zstd |
| `4` | `ColumnarCsv` | Reversible bit-exact CSV/TSV columnar split (`Pco` numeric, `FSST` strings, Dict+`Pco`, Zstd) |
| `5` | `PcoNumeric` | Direct `Pcodec` lossless numeric compression (f64/f32/i64/i32) |
| `6` | `ColumnarNdjson` | Reversible bit-exact NDJSON / structured log columnar split (`Pco` + `FSST` + Zstd) |
| `7` | `ZstdDict` | Zstandard frame compressed with shared trained dictionary `dicts[codec_param]` |
| `8` | `JpegLossless` | Bit-exact lossless JPEG recompression (`param=0`: pure-Rust Lepton, `param=1`: JXL `jbrd`) |
| `9` | `RansGraph` | Pure-Rust universal rANS mini-graph (`ryg-rans-rs`: static/delta/shuffle + rANS) |
| `10` | `NeuralInt8` | Deterministic integer-only (`i8`/`i32`) linear predictor + logistic mixer + SSE + rANS (`--ultra-neural`) |
| `11` | `EmbeddedJpegZstd` | Bit-exact container-aware Embedded-JPEG (`lepton_jpeg`) + Zstd shell (PDF / Office / stored ZIPs) |
| `12` | `PngPixelLossless` | Opt-in (`--lossless-media`) pixel-exact PNG codec (Sub-Green RCT + per-row adaptive prediction + channel-plane split + Zstd) |
| `13` | `BwtRans` | 100% Pure-Rust linear-time SA-IS BWT + MTF (active alphabet) + Bijective Zero-RLE + Multi-Table EM + 8-Way SIMD rANS |
| `14` | `Lzma2` | 100% Pure-Rust `lzma-rust2` (zero `unsafe`) with optional reversible pre-filter (`param=0`: raw, `1`: BCJ x86-64, `2`: BCJ ARM64, `3/4`: Delta16+Shuffle2) |

## 4. Security Invariants
- `#![forbid(unsafe_code)]` across all 8 workspace crates (`baz-format`, `baz-codecs`, `baz-codecs-native`, `baz-neural`, `baz-engine`, `baz-cli`, `baz-gui`, `baz-wasm`).
- All archive paths MUST be relative UTF-8 using `/` separators and MUST NOT contain `..`, drive letters, NUL/control bytes, Windows reserved names, duplicate paths, case collisions, or prefix collisions.
- `raw_len` per chunk is hard-capped (`MAX_CHUNK_RAW_SIZE = 64 MiB`), `comp_len` (`MAX_CHUNK_COMP_SIZE = 64 MiB + 64 KiB`), `dir_raw_len` (`256 MiB`), `MAX_DICTS = 64`, `MAX_DICT_SIZE = 1 MiB`, and Argon2id parameters are bounded against DoS.
- Every extracted file is verified against its stored 32-byte `BLAKE3` digest; encrypted archives authenticate every chunk and the Central Directory with `ChaCha20-Poly1305` AAD (`BAZ-DIR-V2` binding version, flags, and `dir_offset` against rollback/flag spoofing).
