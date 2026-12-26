# BESTAZIP (`baz`) — Roadmap Evolutiva (`v0.4` → `v1.0`)

Piano operativo step-by-step per portare **BESTAZIP (`baz`)** da `v0.3.0` (prototipo avanzato completo e verificato) a **prodotto di livello produzione & release open-source `v1.0`**.
Ogni passo è **autosufficiente, misurabile e verificabile** con `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, build `--release` + `wasm32-unknown-unknown` e reinstallazione in `%USERPROFILE%\.cargo\bin\baz.exe`.

---

## Step 1 — Hardening & Uso Quotidiano (`v0.4.0`)
**Obiettivo:** rendere `baz` affidabile al 100% su cartelle reali enormi (20–100+ GB) su Windows/macOS/Linux.

- **1.1 Streaming anche in `baz bench`**: sostituire `Vec` `concat` + `zstd::bulk::compress` con `zstd::stream::Encoder`/`Decoder` in `crates/baz-cli/src/main.rs` così anche `baz bench` su cartelle da 18+ GB resta sotto ~200 MB di RAM.
- **1.2 Row-group streaming per CSV / NDJSON enormi**: spezzare file `.csv`/`.tsv`/`.ndjson` > 4 MiB in row-group indipendenti da 4–8 MiB di righe allineate a `\n` in `crates/baz-engine/src/lib.rs`, ottenendo parallelismo `rayon` multi-core e RAM costante anche su file tabellari da 10 GB.
- **1.3 Filtri CLI & resilienza file bloccati**: aggiungere `--exclude <glob>` (ripetibile, es. `--exclude "*.mp4" --exclude "target/**"`) e `--skip-locked` (salta con warning i file bloccati dal SO su Windows senza abortire un backup da 50 GB).
- **Criteri di verifica:** test unitari/E2E per row-group CSV/NDJSON multi-chunk, `--exclude`, `--skip-locked` e `baz bench` in streaming con RAM costante.

---

## Step 2 — Accelerazione SIMD su `baz-neural` (`v0.4.5`)
**Obiettivo:** velocizzare `--ultra-neural` di **2×–3×** mantenendo **determinismo bit-identico al 100%** cross-platform (`#![forbid(unsafe_code)]`, zero float).

- **2.1 Dot-product & SGD vettorizzati (`wide`)**: vettorizzare il prodotto scalare dei 12 pesi `i32` del Logistic Mixer e l'aggiornamento dei pesi SGD in `crates/baz-neural/src/lib.rs` usando `wide::i32x4` / `i32x8` (compila in AVX2/SSE/NEON/WASM SIMD128 senza `unsafe`).
- **2.2 Golden Determinism Test**: aggiungere test con hash `BLAKE3` fisso sull'output di `compress_neural()` per garantire parità bit-esatta tra scalar, SIMD, x86_64, ARM64 e WASM32.
- **Criteri di verifica:** `BLAKE3` identico prima/dopo la vettorizzazione + miglioramento misurato in MB/s sul benchmark `crates/`.

---

## Step 3 — Modalità `--lossless-media` per PNG & Immagini (`v0.5.0`)
**Obiettivo:** comprimere del **15–35% in più** anche cartelle piene di `.png` (es. screenshot, grafiche, asset UI) mantenendo **pixel 100% identici**, senza compromettere la garanzia bit-exact di default.

- **3.1 Codec `PngPixelLossless` (opt-in `--lossless-media`)**: decodifica PNG in pixel grezzi (preservando metadati essenziali/dimensioni/colore), applica filtri adattivi + Byte-Shuffle + Zstd/rANS e ricostruisce un PNG valido pixel-identico (verificato tramite hash `BLAKE3` sui pixel decodificati!).
- **3.2 Separazione netta**: disattivo di default (il default resta sempre **100% bit-exact sul file originale**); attivabile solo esplicitamente con `--lossless-media` e segnalato chiaramente in `baz info`.
- **Criteri di verifica:** test su PNG reali/sintetici RGB/RGBA con verifica pixel-per-pixel `BLAKE3` e guadagno misurato > 15% vs `.zip` e PNG originali.

---

## Step 4 — Backup Incrementali & Deduplicazione Cross-Archive (`v0.6.0`)
**Obiettivo:** trasformare `.baz` in uno strumento di backup incrementale stile Borg/Restic mantenendo O(1) random access.

- **4.1 `baz append <archivio.baz> <cartella_o_file>`**: carica la `Chunk Table` (`BLAKE3 → chunk_index`) dell'archivio esistente, accoda solo i chunk nuovi non ancora presenti, e riscrive la Central Directory + Footer in fondo — **zero ricompressione dei dati già archiviati!**
- **4.2 `baz diff <archivio.baz> <cartella>`**: confronta in secondi `BLAKE3` e `mtime` locali contro la Central Directory dell'archivio per mostrare file aggiunti, modificati o rimossi.
- **Criteri di verifica:** test E2E `pack` → modifica 1 file su 100 → `append` (tempo e crescita dimensione proporzionali al solo delta) → `verify` + `unpack`.

---

## Step 5 — Streaming HTTP Range Requests nel Browser WASM (`v0.7.0`)
**Obiettivo:** aprire archivi `.baz` da **10+ GB** ospitati online (S3, Cloudflare R2, GitHub Releases, server locale) direttamente dal browser scaricando **solo pochi KB**.

- **5.1 API Split-Fetch in `crates/baz-wasm`**: esporre funzioni granulari `parse_footer(last_32_bytes)`, `parse_directory(dir_bytes, flags, crypto_hdr, password)` e `decode_single_chunk(chunk_bytes, meta, dicts, crypto)` in `baz-wasm`.
- **5.2 Supporto URL + Range Request in `web/index.html`**: oltre al drag-and-drop locale, permettere di incollare un URL `.baz`, leggere `Range: bytes=-32` → Central Directory → scaricare ed estrarre **1 solo file** on-demand con verifica `BLAKE3` client-side!
- **Criteri di verifica:** rebuild `web/pkg/` (< 250 KiB gzipped) + test end-to-end contro server HTTP locale con header `Range`.

---

## Step 6 — Integrazione Desktop Windows & Mini-GUI (`v0.8.0`)
**Obiettivo:** rendere `baz` comodo da usare ogni giorno quanto 7-Zip / WinRAR.

- **6.1 Script di integrazione menu contestuale Windows** (`scripts/install-context-menu.ps1` / `uninstall-context-menu.ps1`, chiavi `HKCU` senza bisogno di privilegi Admin):
  - Tasto destro su qualsiasi cartella/file → **"Comprimi con baz (.baz)"**
  - Tasto destro su qualsiasi `.baz` → **"Estrai qui con baz"** / **"Verifica integrità baz"** / **"Converti in .zip"**
- **6.2 Mini-GUI Desktop (opzionale Tauri / egui)**: finestra drag-and-drop nativa collegata direttamente a `baz-engine` con grafico dei codec, progress bar, ricerca O(1) e cifratura con password.
- **Criteri di verifica:** test installazione/disinstallazione pulita su `HKCU` + pack/unpack dal menu contestuale.

---

## Step 7 — Release Open-Source `v1.0` & CI Multi-Piattaforma (`v1.0.0`)
**Obiettivo:** pubblicare `baz` come progetto open-source GPL-3.0 solido, auditabile e scaricabile con 1 click.

- **7.1 Licenza & Scaffolding Open-Source**: testo completo **GPL-3.0** in `LICENSE`, `CONTRIBUTING.md`, `SECURITY.md`, `.coderabbit.yaml` e badge in `README.md`.
- **7.2 GitHub Actions CI + Golden Determinism Matrix**:
  - `cargo clippy -- -D warnings` + `cargo test --workspace` su **Windows x86_64**, **Linux x86_64**, **macOS ARM64** e **`wasm32-unknown-unknown`**.
  - Verifica automatica che `baz-neural` generi lo stesso identico hash `BLAKE3` su tutte le architetture.
  - Job `CodeQL` + fuzzing `cargo-fuzz` su `baz-format` e decoder.
- **7.3 Release Automatizzate + GitHub Pages**:
  - Build automatica dei binari pronti al tag `v1.0.0` (`baz-windows-x64.exe`, `baz-linux-x64`, `baz-macos-arm64`).
  - Deploy automatico di `web/` (con `web/pkg/`) su GitHub Pages come estrattore `.baz` ufficiale 100% client-side.

---

## Stato Attuale

| Step | Versione | Stato |
| :--- | :---: | :--- |
| Base (Fasi 0–3 + RAW `.dng` + Neural v2 + SWAR/Dicts + Progress/WASM/PATH) | `v0.3.0` | **Completato** |
| Step 1 — Hardening (`bench` streaming, CSV/NDJSON row-groups, `--exclude`, `--skip-locked`) | `v0.4.0` | **Completato** |
| Step 2 — SIMD `wide` su `baz-neural` + Golden Determinism | `v0.4.5` | **Completato** |
| Step 3 — `--lossless-media` per PNG | `v0.5.0` | **Completato** |
| Step 4 — Backup incrementali (`append` & `diff`) | `v0.6.0` | **Completato** |
| Step 5 — HTTP Range Requests nel browser WASM | `v0.7.0` | **Completato** |
| Step 6 — Menu tasto destro Windows & Mini-GUI | `v0.8.0` | **Completato** |
| Step 7 — Release Open-Source `v1.0` + CI Multi-Piattaforma + GitHub Pages | `v1.0.0` | **Completato** |
