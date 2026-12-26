//! Phase 3 optional `--ultra-neural` lossless byte compressor (`baz-neural`).
//!
//! Design guarantees:
//! - `#![forbid(unsafe_code)]` and **ZERO floating-point arithmetic** (`f32`/`f64`) anywhere.
//! - 100% bit-exact cross-platform determinism (x86_64, ARM64, WASM32; single-thread & `rayon` parallel produce byte-identical streams).
//! - Architecture (CMix / PAQ8px-inspired integer-only context mixing):
//!   1. **12 integer-only predictors**:
//!      - Order-0, Order-1, Order-2, Order-3, Order-4, **Order-6** adaptive Stationary Maps
//!      - **2 Sparse Context models**: `(prev2, prev4)` and `(prev1, prev3)`
//!      - **Word / Identifier context model** (`cur_word_hash`, `prev_word_hash`, `prev1`)
//!      - **Indirect Context Model (ICM)**: hashes context to a compact bit-history state byte -> shared adaptive probability map
//!      - **3-tier LZ Match model** (12-byte, 8-byte, and 4-byte history hashes)
//!      - **Int8 Linear State-Space / Micro-RNN** (`i8`/`i32` gated exponential decay recurrence)
//!   2. **Stage 1: Context-Selected Integer Logistic Mixer** (`STRETCH`/`SQUASH` via exact `u128` Q32 `exp`)
//!   3. **Stage 2: Dual Cascaded Integer SSE (`SSE1 -> SSE2`)** with 33-knot linear interpolation
//!   4. **Entropy Routing**: high-entropy sub-blocks bypass neural coding into raw store
//!   5. **rANS Entropy Coder**: pure-Rust `ryg-rans-rs` (12-bit binary rANS)
//!   6. **Parallel Sub-Blocks**: optional `parallel` feature (`rayon`) encodes/decodes 256 KiB sub-blocks across all cores.

#![forbid(unsafe_code)]

use ryg_rans_rs::byte::{
    rans_byte_dec_advance, rans_byte_dec_get, rans_byte_dec_init, rans_byte_enc_flush,
    rans_byte_enc_put, BackwardByteWriter, ByteReader, RansByteState,
};
use std::cell::RefCell;
use std::sync::OnceLock;
use thiserror::Error;
use wide::{i32x4, i32x8};

const SCALE_BITS: u32 = 12;
const PROB_SCALE: i32 = 1 << SCALE_BITS; // 4096
const MIN_PROB: u16 = 1;
const MAX_PROB: u16 = 4095;

/// Independent sub-block size (1 MiB) for deep context history without cold-start resets
/// on typical source/config micro-blocks while preserving parallel multi-core coding on large files.
const SUBBLOCK_SIZE: usize = 1024 * 1024;

const MODE_RAW: u8 = 0;
const MODE_NEURAL_RANS: u8 = 1;

const LOGIT_MIN: i32 = -2048;
const LOGIT_MAX: i32 = 2047;
const LOGIT_RANGE: usize = 4096;

/// Packed Stationary Map cell:
/// - Upper 22 bits: probability in `[0 .. 4_194_303]` (initialized to midpoint `2_097_152`)
/// - Lower 10 bits: adaptation count `0..=1023`
const STAT_INIT: u32 = (1u32 << 21) << 10;
const STAT_MAX_COUNT: u32 = 1023;
const STAT_PROB_ONE: i64 = (1i64 << 22) - 1;

#[derive(Debug, Error)]
pub enum NeuralError {
    #[error("neural encode failed: {0}")]
    Encode(String),
    #[error("neural decode failed: {0}")]
    Decode(String),
    #[error("neural decompressed size mismatch: expected {expected}, got {actual}")]
    LengthMismatch { expected: usize, actual: usize },
}

pub type Result<T> = std::result::Result<T, NeuralError>;

struct LogisticTables {
    /// Maps `(logit - LOGIT_MIN) in 0..4096` -> `p1 in 1..=4095`.
    squash: [u16; LOGIT_RANGE],
    /// Maps `p1 in 0..4096` -> `logit in -2048..=2047`.
    stretch: [i16; LOGIT_RANGE],
    /// Exact integer learning-rate table `dt[c] = round(1024 / (c + 2))` for `c in 0..=1023`.
    dt: [i64; 1024],
    /// Indirect Context Model (ICM) bit-history state transition table `[state][bit] -> next_state`.
    icm_next: [[u8; 2]; 256],
}

fn tables() -> &'static LogisticTables {
    static TABLES: OnceLock<LogisticTables> = OnceLock::new();
    TABLES.get_or_init(build_logistic_tables)
}

/// Exact integer Q32 fixed-point `exp(k / 256)` for `k in 0..=2048` using `u128`.
/// `e^(1/256) * 2^32 = 4311776754.236... -> 4311776754`.
fn exp_q32_integer(mut k: u32) -> u128 {
    let mut base: u128 = 4_311_776_754;
    let mut acc: u128 = 1u128 << 32;
    while k > 0 {
        if (k & 1) != 0 {
            acc = (acc * base) >> 32;
        }
        base = (base * base) >> 32;
        k >>= 1;
    }
    acc
}

/// Build deterministic 256-state bit-history transition table for ICM:
/// Encodes `(n0 in 0..7, n1 in 0..7, last_bit in 0..2)` -> compact `u8` state (128 active states).
/// When an opposite bit arrives after a long run, the opposite count halves (PAQ8-style fast adaptation).
fn build_icm_transitions() -> [[u8; 2]; 256] {
    let mut next = [[0u8; 2]; 256];
    for (state, slot) in next.iter_mut().enumerate().take(128) {
        let n0 = (state >> 1) & 7;
        let n1 = (state >> 4) & 7;

        // Bit 0 transition
        let (n0_0, n1_0) = if n0 < 7 {
            (n0 + 1, if n1 > 2 { n1 / 2 + 1 } else { n1 })
        } else {
            (7, if n1 > 1 { n1 / 2 } else { n1 })
        };
        slot[0] = ((n1_0 << 4) | (n0_0 << 1)) as u8;

        // Bit 1 transition
        let (n0_1, n1_1) = if n1 < 7 {
            (if n0 > 2 { n0 / 2 + 1 } else { n0 }, n1 + 1)
        } else {
            (if n0 > 1 { n0 / 2 } else { n0 }, 7)
        };
        slot[1] = ((n1_1 << 4) | (n0_1 << 1) | 1) as u8;
    }
    next
}

fn build_logistic_tables() -> LogisticTables {
    let mut squash = [2048u16; LOGIT_RANGE];
    for (idx, slot) in squash.iter_mut().enumerate() {
        let logit = (idx as i32) + LOGIT_MIN;
        let p = if logit >= 0 {
            let e = exp_q32_integer(logit as u32);
            let num = (PROB_SCALE as u128) * e;
            let den = e + (1u128 << 32);
            ((num + (den >> 1)) / den) as u16
        } else {
            let e = exp_q32_integer((-logit) as u32);
            let num = (PROB_SCALE as u128) << 32;
            let den = e + (1u128 << 32);
            ((num + (den >> 1)) / den) as u16
        };
        *slot = p.clamp(MIN_PROB, MAX_PROB);
    }

    let mut stretch = [0i16; LOGIT_RANGE];
    stretch[0] = LOGIT_MIN as i16;
    for (p, slot) in stretch.iter_mut().enumerate().skip(1) {
        let target = p as u16;
        let mut lo = 0usize;
        let mut hi = LOGIT_RANGE - 1;
        while lo < hi {
            let mid = (lo + hi) >> 1;
            if squash[mid] < target {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        *slot = ((lo as i32) + LOGIT_MIN) as i16;
    }

    let mut dt = [0i64; 1024];
    for (c, slot) in dt.iter_mut().enumerate() {
        *slot = (1024 / ((c as i64) + 2)).max(2);
    }

    LogisticTables {
        squash,
        stretch,
        dt,
        icm_next: build_icm_transitions(),
    }
}

#[inline]
fn squash_logit(tbl: &LogisticTables, logit: i32) -> u16 {
    let clamped = logit.clamp(LOGIT_MIN, LOGIT_MAX);
    tbl.squash[(clamped - LOGIT_MIN) as usize]
}

#[inline]
fn stretch_prob(tbl: &LogisticTables, p: u16) -> i32 {
    tbl.stretch[(p.clamp(MIN_PROB, MAX_PROB)) as usize] as i32
}

#[inline]
fn stat_prob_q12(cell: u32) -> u16 {
    ((cell >> 20) as u16).clamp(MIN_PROB, MAX_PROB)
}

#[inline]
fn stat_update(cell: &mut u32, bit: u8, tbl: &LogisticTables, max_count: u32) {
    let p = (*cell >> 10) as i64;
    let count = *cell & STAT_MAX_COUNT;
    let target = if bit != 0 { STAT_PROB_ONE } else { 0 };
    let rate = tbl.dt[count as usize];
    let p_new = (p + (((target - p) * rate) >> 10)).clamp(1 << 10, STAT_PROB_ONE - (1 << 10));
    let next_count = if count < max_count { count + 1 } else { count };
    *cell = ((p_new as u32) << 10) | next_count;
}

/// Deterministic integer-only linear state-space / micro-RNN (`i8`/`i32`) predictor,
/// SIMD-accelerated with `wide::i32x8` (AVX2/SSE2/NEON/WASM SIMD128) and 100% bit-identical to scalar math.
struct Int8LinearRnn {
    state: i32x8,
    decay: i32x8,
    /// Pre-shifted `i8` embeddings `(emb[b][k] as i32) << 4` packed into `i32x8`.
    embed: [i32x8; 256],
    w_out: [i32x8; 8],
    bias: [i32; 8],
}

impl Int8LinearRnn {
    fn reset(&mut self) {
        self.state = i32x8::ZERO;
        self.w_out = [i32x8::ZERO; 8];
        self.bias = [0; 8];
    }

    fn new() -> Self {
        let mut seed: u32 = 0x51A7_9E37;
        let mut embed = [i32x8::ZERO; 256];
        for slot in &mut embed {
            let mut row = [0i32; 8];
            for v in &mut row {
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let q8 = (((seed >> 24) as i32) - 128).clamp(-64, 63) as i8;
                *v = (q8 as i32) << 4;
            }
            *slot = i32x8::from_array(row);
        }
        Self {
            state: i32x8::ZERO,
            decay: i32x8::from_array([96, 144, 176, 196, 212, 224, 236, 246]),
            embed,
            w_out: [i32x8::ZERO; 8],
            bias: [0; 8],
        }
    }

    #[inline]
    fn predict_logit(&self, bit_pos: usize) -> i32 {
        // Max product per lane <= 4096*4096 = 16.7M, sum of 8 <= 134M + bias<<8 (2M) << i32::MAX (exact!)
        let acc = (self.bias[bit_pos] << 8) + (self.state * self.w_out[bit_pos]).reduce_add();
        (acc >> 13).clamp(LOGIT_MIN, LOGIT_MAX)
    }

    #[inline]
    fn update_bit(&mut self, bit_pos: usize, bit: u8, pred_prob: u16) {
        let err = (if bit != 0 { PROB_SCALE } else { 0 }) - (pred_prob as i32);
        self.bias[bit_pos] = (self.bias[bit_pos] + (err >> 7)).clamp(-8192, 8192);
        // Max |err * state[k]| <= 4095 * 4096 = 16.7M << i32::MAX (exact arithmetic shift >> 19!)
        let grad = (self.state * i32x8::splat(err)) >> 19i32;
        self.w_out[bit_pos] = (self.w_out[bit_pos] + grad)
            .max(i32x8::splat(-4096))
            .min(i32x8::splat(4096));
    }

    #[inline]
    fn step_byte(&mut self, byte: u8) {
        let decayed = (self.state * self.decay) >> 8i32;
        self.state = (decayed + self.embed[byte as usize])
            .max(i32x8::splat(-4096))
            .min(i32x8::splat(4095));
    }
}

/// Configurable Integer SSE (Secondary Symbol Estimation): `num_ctx` contexts x 33 probability knots.
struct IntegerSse {
    bins: Vec<[u32; 33]>,
    init_row: [u32; 33],
    max_count: u32,
}

impl IntegerSse {
    fn new(num_ctx: usize, init_weight: u32, max_count: u32, tbl: &LogisticTables) -> Self {
        let mut init_row = [0u32; 33];
        for (i, slot) in init_row.iter_mut().enumerate() {
            let logit = LOGIT_MIN + ((i as i32) * 128).min(LOGIT_RANGE as i32 - 1);
            let p12 = squash_logit(tbl, logit) as u32;
            *slot = (p12 << 20) | init_weight;
        }
        Self {
            bins: vec![init_row; num_ctx],
            init_row,
            max_count,
        }
    }

    fn reset(&mut self) {
        self.bins.fill(self.init_row);
    }

    #[inline]
    fn predict(&self, ctx: usize, logit: i32) -> (u16, usize, usize, u32) {
        let shifted = (logit.clamp(LOGIT_MIN, LOGIT_MAX) - LOGIT_MIN) as u32;
        let bin = (shifted >> 7) as usize;
        let frac = shifted & 127;
        let row = &self.bins[ctx];
        let p_lo = stat_prob_q12(row[bin]) as u32;
        let p_hi = stat_prob_q12(row[bin + 1]) as u32;
        let interp = ((p_lo * (128 - frac) + p_hi * frac + 64) >> 7) as u16;
        (interp.clamp(MIN_PROB, MAX_PROB), ctx, bin, frac)
    }

    #[inline]
    fn update(&mut self, ctx: usize, bin: usize, frac: u32, bit: u8, tbl: &LogisticTables) {
        let row = &mut self.bins[ctx];
        if frac < 64 {
            stat_update(&mut row[bin], bit, tbl, self.max_count);
        } else {
            stat_update(&mut row[bin + 1], bit, tbl, self.max_count);
        }
    }
}

/// Classify a byte into 8 coarse ASCII/structural buckets for mixer & SSE2 context conditioning.
#[inline]
fn byte_class(b: u8) -> usize {
    match b {
        b'a'..=b'z' => 0,
        b'A'..=b'Z' => 1,
        b'0'..=b'9' => 2,
        b' ' | b'\t' => 3,
        b'\n' | b'\r' => 4,
        b'(' | b')' | b'{' | b'}' | b'[' | b']' | b'<' | b'>' => 5,
        b'!'..=b'/' | b':'..=b'@' | b'\\' | b'^' | b'_' | b'`' | b'|' | b'~' => 6,
        _ => 7,
    }
}

/// Cached per-bit indices so `update_bit` never recomputes hashes.
struct BitContext {
    h2: usize,
    h3: usize,
    h4: usize,
    h6: usize,
    h8: usize,
    h_sp13: usize,
    h_sp24: usize,
    hw: usize,
    h_icm: usize,
    h_col: usize,
    h_pline: usize,
    h_w2: usize,
    icm_state: u8,
    mixer_ctx: usize,
    mixed_p1: u16,
    inputs: [i32x4; 4],
    rnn_p1: u16,
    sse1_meta: (usize, usize, u32),
    sse2_meta: (usize, usize, u32),
}

/// Byte-invariant precomputed hash/context bases hoisted once per byte in `begin_byte()`
/// (100% bit-identical to per-bit recomputation, eliminating 8× redundant byte packing & hashing).
#[derive(Default, Clone, Copy)]
struct ByteCache {
    o1_base: usize,
    o2_base: u32,
    o3_base: u32,
    o4_base: u32,
    o6_lo: u32,
    o6_hi_base: u32,
    o8_lo: u32,
    o8_hi: u32,
    sp13_base: u32,
    sp24_base: u32,
    word_base: u32,
    word2_base: u32,
    col_base: u32,
    pline_base: u32,
    prev1_sh8: u32,
    icm_lo: u32,
    icm_p11: u32,
    mixer_base: usize,
    sse1_base: usize,
    sse2_base: usize,
    match_expected: Option<(u8, i32)>,
}

/// Complete deterministic integer-only 16-model + ICM + Logistic Mixer + Dual SSE predictor.
struct NeuralPredictor {
    o0: [u32; 256],
    o1: Vec<u32>,        // 65_536
    o2: Vec<u32>,        // 131_072
    o3: Vec<u32>,        // 262_144
    o4: Vec<u32>,        // 524_288
    o6: Vec<u32>,        // 1_048_576
    o8: Vec<u32>,        // 1_048_576 (Order-8 long identifier/key context)
    sp13: Vec<u32>,      // 131_072 (prev1, prev3)
    sp24: Vec<u32>,      // 131_072 (prev2, prev4)
    word: Vec<u32>,      // 262_144
    word2: Vec<u32>,     // 262_144 (word bigram + bracket nesting depth)
    col_ctx: Vec<u32>,   // 262_144 (column/indentation + prev1)
    pline_ctx: Vec<u32>, // 262_144 (previous line same-column byte + prev1)
    icm_ht: Vec<u8>,     // 524_288 bit-history states
    icm_map: [u32; 256],
    icm_map_init: [u32; 256],
    /// 3-tier LZ match tables: 12-byte, 8-byte, and 4-byte history hashes.
    match12_ht: Vec<u32>,
    match8_ht: Vec<u32>,
    match4_ht: Vec<u32>,
    history: Vec<u8>,
    match_pos: usize,
    match_len: u32,
    rnn: Int8LinearRnn,
    /// Context-selected logistic mixer weights `[mixer_ctx][4 x i32x4]` (16 models), Q12 scale.
    mixer_w: Vec<[i32x4; 4]>,
    init_w: [i32x4; 4],
    sse1: IntegerSse,
    sse2: IntegerSse,
    prev: [u8; 12],
    cur_word_hash: u32,
    prev_word_hash: u32,
    prev2_word_hash: u32,
    brace_depth: u8,
    col_pos: usize,
    cur_line: [u8; 256],
    prev_line: [u8; 256],
    prev_line_len: usize,
    byte_cache: ByteCache,
}

impl NeuralPredictor {
    fn new(cap_hint: usize, tbl: &LogisticTables) -> Self {
        let init_w = [
            i32x4::from_array([192, 512, 768, 896]),   // o0, o1, o2, o3
            i32x4::from_array([1024, 1152, 512, 384]), // o4, o6, sp13, sp24
            i32x4::from_array([896, 768, 1600, 160]),  // word, icm, LZ match, int8 RNN
            i32x4::from_array([1152, 512, 640, 640]),  // o8, col_ctx, pline_ctx, word2+brace
        ];

        // Initialize ICM probability map analytically from (n0, n1) encoded in each state byte
        let mut icm_map = [STAT_INIT; 256];
        for (st, slot) in icm_map.iter_mut().enumerate().take(128) {
            let n0 = ((st >> 1) & 7) as i64;
            let n1 = ((st >> 4) & 7) as i64;
            let p_q22 =
                (((n1 + 1) << 22) / (n0 + n1 + 2)).clamp(1 << 10, STAT_PROB_ONE - (1 << 10)) as u32;
            *slot = (p_q22 << 10) | 4;
        }

        Self {
            o0: [STAT_INIT; 256],
            o1: vec![STAT_INIT; 256 * 256],
            o2: vec![STAT_INIT; 131_072],
            o3: vec![STAT_INIT; 262_144],
            o4: vec![STAT_INIT; 524_288],
            o6: vec![STAT_INIT; 1_048_576],
            o8: vec![STAT_INIT; 1_048_576],
            sp13: vec![STAT_INIT; 131_072],
            sp24: vec![STAT_INIT; 131_072],
            word: vec![STAT_INIT; 262_144],
            word2: vec![STAT_INIT; 262_144],
            col_ctx: vec![STAT_INIT; 262_144],
            pline_ctx: vec![STAT_INIT; 262_144],
            icm_ht: vec![0u8; 524_288],
            icm_map,
            icm_map_init: icm_map,
            match12_ht: vec![0; 131_072],
            match8_ht: vec![0; 131_072],
            match4_ht: vec![0; 65_536],
            history: Vec::with_capacity(cap_hint.min(SUBBLOCK_SIZE)),
            match_pos: 0,
            match_len: 0,
            rnn: Int8LinearRnn::new(),
            mixer_w: vec![init_w; 256 * 8],
            init_w,
            sse1: IntegerSse::new(256, 8, 512, tbl),
            sse2: IntegerSse::new(512, 12, 384, tbl),
            prev: [0; 12],
            cur_word_hash: 0,
            prev_word_hash: 0,
            prev2_word_hash: 0,
            brace_depth: 0,
            col_pos: 0,
            cur_line: [0; 256],
            prev_line: [0; 256],
            prev_line_len: 0,
            byte_cache: ByteCache::default(),
        }
    }

    /// Reset all tables in-place so a thread-local `NeuralPredictor` is reused
    /// across sub-blocks with zero OS `VirtualAlloc`/`VirtualFree` churn.
    fn reset(&mut self) {
        self.o0.fill(STAT_INIT);
        self.o1.fill(STAT_INIT);
        self.o2.fill(STAT_INIT);
        self.o3.fill(STAT_INIT);
        self.o4.fill(STAT_INIT);
        self.o6.fill(STAT_INIT);
        self.o8.fill(STAT_INIT);
        self.sp13.fill(STAT_INIT);
        self.sp24.fill(STAT_INIT);
        self.word.fill(STAT_INIT);
        self.word2.fill(STAT_INIT);
        self.col_ctx.fill(STAT_INIT);
        self.pline_ctx.fill(STAT_INIT);
        self.icm_ht.fill(0);
        self.icm_map = self.icm_map_init;
        self.match12_ht.fill(0);
        self.match8_ht.fill(0);
        self.match4_ht.fill(0);
        self.history.clear();
        self.match_pos = 0;
        self.match_len = 0;
        self.rnn.reset();
        self.mixer_w.fill(self.init_w);
        self.sse1.reset();
        self.sse2.reset();
        self.prev = [0; 12];
        self.cur_word_hash = 0;
        self.prev_word_hash = 0;
        self.prev2_word_hash = 0;
        self.brace_depth = 0;
        self.col_pos = 0;
        self.cur_line = [0; 256];
        self.prev_line = [0; 256];
        self.prev_line_len = 0;
        self.byte_cache = ByteCache::default();
    }

    #[inline]
    fn hash_match4(p: &[u8; 12]) -> usize {
        let k = u32::from_le_bytes([p[8], p[9], p[10], p[11]]);
        ((k.wrapping_mul(0x9E37_79B1) >> 16) & 0xFFFF) as usize
    }

    #[inline]
    fn hash_match8(p: &[u8; 12]) -> usize {
        let k =
            u64::from_le_bytes(p[4..12].try_into().unwrap()).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        ((k >> 47) & 0x1_FFFF) as usize
    }

    #[inline]
    fn hash_match12(p: &[u8; 12]) -> usize {
        let a = u64::from_le_bytes(p[0..8].try_into().unwrap());
        let b = u32::from_le_bytes(p[8..12].try_into().unwrap()) as u64;
        let k = (a ^ (b.wrapping_mul(0xBF58_476D_1CE4_E5B9))).wrapping_mul(0x94D0_49BB_1331_11EB);
        ((k >> 47) & 0x1_FFFF) as usize
    }

    fn begin_byte(&mut self) {
        let len = self.history.len();
        if len >= 12 {
            let h12 = Self::hash_match12(&self.prev);
            let h8 = Self::hash_match8(&self.prev);
            let h4 = Self::hash_match4(&self.prev);
            if self.match_len == 0 {
                let c12 = self.match12_ht[h12] as usize;
                if c12 >= 12
                    && c12 < len
                    && self.history[c12 - 12..c12] == self.history[len - 12..len]
                {
                    self.match_pos = c12;
                    self.match_len = 12;
                } else {
                    let c8 = self.match8_ht[h8] as usize;
                    if c8 >= 8 && c8 < len && self.history[c8 - 8..c8] == self.history[len - 8..len]
                    {
                        self.match_pos = c8;
                        self.match_len = 8;
                    } else {
                        let c4 = self.match4_ht[h4] as usize;
                        if c4 >= 4
                            && c4 < len
                            && self.history[c4 - 4..c4] == self.history[len - 4..len]
                        {
                            self.match_pos = c4;
                            self.match_len = 4;
                        }
                    }
                }
            }
            self.match12_ht[h12] = len as u32;
            self.match8_ht[h8] = len as u32;
            self.match4_ht[h4] = len as u32;
        } else if len >= 8 {
            let h8 = Self::hash_match8(&self.prev);
            let h4 = Self::hash_match4(&self.prev);
            self.match8_ht[h8] = len as u32;
            self.match4_ht[h4] = len as u32;
        } else if len >= 4 {
            let h4 = Self::hash_match4(&self.prev);
            self.match4_ht[h4] = len as u32;
        }

        // Precompute all byte-invariant hash/context bases once for all 8 bits (100% bit-identical!)
        let p = &self.prev;
        let p11 = p[11] as usize;
        let match_flag = usize::from(self.match_len > 0);
        let match_expected = if self.match_len > 0 && self.match_pos < self.history.len() {
            let expected_byte = self.history[self.match_pos];
            let strength = (580 + (self.match_len.min(128) as i32) * 18).min(2020);
            Some((expected_byte, strength))
        } else {
            None
        };
        let col_clamped = self.col_pos.min(63) as u32;
        let pline_byte = if self.col_pos < self.prev_line_len {
            self.prev_line[self.col_pos] as u32
        } else {
            0
        };
        let pline_next = if self.col_pos + 1 < self.prev_line_len {
            self.prev_line[self.col_pos + 1] as u32
        } else {
            0
        };
        self.byte_cache = ByteCache {
            o1_base: p11 << 8,
            o2_base: ((p[10] as u32) << 16) | ((p[11] as u32) << 8),
            o3_base: (p[9] as u32) | ((p[10] as u32) << 8) | ((p[11] as u32) << 16),
            o4_base: u32::from_le_bytes([p[8], p[9], p[10], p[11]]).wrapping_mul(0x85EB_CA6B),
            o6_lo: u32::from_le_bytes([p[6], p[7], p[8], p[9]]).wrapping_mul(0x9E37_79B1),
            o6_hi_base: (p[10] as u32) | ((p[11] as u32) << 8),
            o8_lo: u32::from_le_bytes([p[4], p[5], p[6], p[7]]).wrapping_mul(0xC2B2_AE35),
            o8_hi: u32::from_le_bytes([p[8], p[9], p[10], p[11]]).wrapping_mul(0x27D4_EB2D),
            sp13_base: ((p[11] as u32) << 16) | ((p[9] as u32) << 8),
            sp24_base: ((p[10] as u32) << 16) | ((p[8] as u32) << 8),
            word_base: self
                .cur_word_hash
                .wrapping_mul(0x9E37_79B1)
                .wrapping_add(self.prev_word_hash.wrapping_mul(0x85EB_CA6B)),
            word2_base: self
                .prev_word_hash
                .wrapping_mul(0xC2B2_AE35)
                .wrapping_add(self.prev2_word_hash.wrapping_mul(0x27D4_EB2D))
                ^ ((self.brace_depth.min(15) as u32) << 20),
            col_base: (col_clamped << 16) | ((p[11] as u32) << 8),
            pline_base: ((pline_byte << 16) | (pline_next << 8) | (p[11] as u32))
                .wrapping_mul(0x9E37_79B1),
            prev1_sh8: (p[11] as u32) << 8,
            icm_lo: u32::from_le_bytes([p[7], p[8], p[9], p[10]]).wrapping_mul(0x85EB_CA6B),
            icm_p11: (p[11] as u32) << 9,
            mixer_base: ((p11 >> 1) << 4) | (match_flag << 3),
            sse1_base: (p11 >> 3) << 3,
            sse2_base: (byte_class(p[11]) << 6) | (byte_class(p[10]) << 3),
            match_expected,
        };
    }

    #[inline]
    fn predict_bit(
        &self,
        tbl: &LogisticTables,
        partial: usize,
        bit_pos: usize,
    ) -> (u16, BitContext) {
        let bc = &self.byte_cache;
        let part_u32 = partial as u32;

        let p0 = stat_prob_q12(self.o0[partial]);
        let p1 = stat_prob_q12(self.o1[bc.o1_base | partial]);

        let h2_raw = (bc.o2_base | part_u32).wrapping_mul(0x9E37_79B1);
        let h2 = ((h2_raw ^ (h2_raw >> 15)) & 0x1_FFFF) as usize;
        let p2 = stat_prob_q12(self.o2[h2]);

        let h3_k = bc.o3_base | ((partial as u8 as u32) << 24);
        let h3_raw = h3_k.wrapping_mul(0xC2B2_AE35) ^ (part_u32 << 11);
        let h3 = ((h3_raw ^ (h3_raw >> 14)) & 0x3_FFFF) as usize;
        let p3 = stat_prob_q12(self.o3[h3]);

        let h4_raw = bc.o4_base.wrapping_add(part_u32.wrapping_mul(0x9E37_79B1));
        let h4 = ((h4_raw ^ (h4_raw >> 13)) & 0x7_FFFF) as usize;
        let p4 = stat_prob_q12(self.o4[h4]);

        let o6_hi =
            bc.o6_hi_base | ((partial as u8 as u32) << 16) | (((partial >> 8) as u8 as u32) << 24);
        let h6_raw = bc.o6_lo ^ o6_hi.wrapping_mul(0xC2B2_AE35);
        let h6 = ((h6_raw ^ (h6_raw >> 12)) & 0xF_FFFF) as usize;
        let p6 = stat_prob_q12(self.o6[h6]);

        let sp13_raw = (bc.sp13_base | part_u32).wrapping_mul(0x27D4_EB2D);
        let h_sp13 = ((sp13_raw ^ (sp13_raw >> 15)) & 0x1_FFFF) as usize;
        let p_sp13 = stat_prob_q12(self.sp13[h_sp13]);

        let sp24_raw = (bc.sp24_base | part_u32).wrapping_mul(0x27D4_EB2D);
        let h_sp24 = ((sp24_raw ^ (sp24_raw >> 15)) & 0x1_FFFF) as usize;
        let p_sp24 = stat_prob_q12(self.sp24[h_sp24]);

        let hw_raw = bc.word_base ^ (bc.prev1_sh8 | part_u32);
        let hw = ((hw_raw ^ (hw_raw >> 14)) & 0x3_FFFF) as usize;
        let pw = stat_prob_q12(self.word[hw]);

        let icm_hi = bc.icm_p11 | part_u32;
        let icm_raw = bc.icm_lo ^ icm_hi.wrapping_mul(0x9E37_79B1);
        let h_icm = ((icm_raw ^ (icm_raw >> 13)) & 0x7_FFFF) as usize;
        let icm_state = self.icm_ht[h_icm];
        let p_icm = stat_prob_q12(self.icm_map[icm_state as usize]);

        let match_logit = if let Some((expected_byte, strength)) = bc.match_expected {
            let prefix_matches = if bit_pos == 0 {
                true
            } else {
                let prefix_bits = (expected_byte >> (8 - bit_pos)) as usize;
                ((1usize << bit_pos) | prefix_bits) == partial
            };
            if prefix_matches {
                let expected_bit = (expected_byte >> (7 - bit_pos)) & 1;
                if expected_bit != 0 {
                    strength
                } else {
                    -strength
                }
            } else {
                0
            }
        } else {
            0
        };

        let h8_raw = (bc.o8_lo ^ bc.o8_hi).wrapping_add(part_u32.wrapping_mul(0x9E37_79B1));
        let h8 = ((h8_raw ^ (h8_raw >> 12)) & 0xF_FFFF) as usize;
        let p8 = stat_prob_q12(self.o8[h8]);

        let h_col_raw = (bc.col_base ^ part_u32).wrapping_mul(0x85EB_CA6B);
        let h_col = ((h_col_raw ^ (h_col_raw >> 14)) & 0x3_FFFF) as usize;
        let p_col = stat_prob_q12(self.col_ctx[h_col]);

        let h_pline_raw = bc
            .pline_base
            .wrapping_add(part_u32.wrapping_mul(0xC2B2_AE35));
        let h_pline = ((h_pline_raw ^ (h_pline_raw >> 14)) & 0x3_FFFF) as usize;
        let p_pline = stat_prob_q12(self.pline_ctx[h_pline]);

        let h_w2_raw = bc.word2_base ^ (bc.prev1_sh8 | part_u32);
        let h_w2 = ((h_w2_raw ^ (h_w2_raw >> 14)) & 0x3_FFFF) as usize;
        let p_w2 = stat_prob_q12(self.word2[h_w2]);

        let rnn_logit = self.rnn.predict_logit(bit_pos);
        let rnn_p1 = squash_logit(tbl, rnn_logit);

        let inputs = [
            i32x4::from_array([
                stretch_prob(tbl, p0),
                stretch_prob(tbl, p1),
                stretch_prob(tbl, p2),
                stretch_prob(tbl, p3),
            ]),
            i32x4::from_array([
                stretch_prob(tbl, p4),
                stretch_prob(tbl, p6),
                stretch_prob(tbl, p_sp13),
                stretch_prob(tbl, p_sp24),
            ]),
            i32x4::from_array([
                stretch_prob(tbl, pw),
                stretch_prob(tbl, p_icm),
                match_logit,
                rnn_logit,
            ]),
            i32x4::from_array([
                stretch_prob(tbl, p8),
                stretch_prob(tbl, p_col),
                stretch_prob(tbl, p_pline),
                stretch_prob(tbl, p_w2),
            ]),
        ];

        let mixer_ctx = bc.mixer_base | bit_pos;
        let w = &self.mixer_w[mixer_ctx];

        // Exact SIMD dot-product: max total sum <= 16 * 16384 * 2048 = 536M << i32::MAX (bit-identical to i64!)
        let dot = (w[0] * inputs[0] + w[1] * inputs[1] + w[2] * inputs[2] + w[3] * inputs[3])
            .reduce_add();
        let mixed_logit = dot >> 12;
        let mixed_p1 = squash_logit(tbl, mixed_logit);

        // Stage 2A: Integer SSE1 (conditioned on prev1 high bits + bit_pos)
        let sse1_ctx = bc.sse1_base | bit_pos;
        let (sse1_p1, s1_ctx, s1_bin, s1_frac) = self.sse1.predict(sse1_ctx, mixed_logit);
        let p_after_sse1 = (((sse1_p1 as u32) * 3 + (mixed_p1 as u32) + 2) >> 2)
            .clamp(MIN_PROB as u32, MAX_PROB as u32) as u16;

        // Stage 2B: Cascaded Integer SSE2 (conditioned on prev1/prev2 structural class + bit_pos)
        let sse2_logit = stretch_prob(tbl, p_after_sse1);
        let sse2_ctx = bc.sse2_base | bit_pos;
        let (sse2_p1, s2_ctx, s2_bin, s2_frac) = self.sse2.predict(sse2_ctx, sse2_logit);
        let final_p1 = (((sse2_p1 as u32) * 3 + (p_after_sse1 as u32) + 2) >> 2)
            .clamp(MIN_PROB as u32, MAX_PROB as u32) as u16;

        (
            final_p1,
            BitContext {
                h2,
                h3,
                h4,
                h6,
                h8,
                h_sp13,
                h_sp24,
                hw,
                h_icm,
                h_col,
                h_pline,
                h_w2,
                icm_state,
                mixer_ctx,
                mixed_p1,
                inputs,
                rnn_p1,
                sse1_meta: (s1_ctx, s1_bin, s1_frac),
                sse2_meta: (s2_ctx, s2_bin, s2_frac),
            },
        )
    }

    #[inline]
    fn update_bit(
        &mut self,
        tbl: &LogisticTables,
        partial: usize,
        bit_pos: usize,
        bit: u8,
        ctx: &BitContext,
    ) {
        stat_update(&mut self.o0[partial], bit, tbl, 1023);
        let o1_idx = ((self.prev[11] as usize) << 8) | partial;
        stat_update(&mut self.o1[o1_idx], bit, tbl, 512);
        stat_update(&mut self.o2[ctx.h2], bit, tbl, 256);
        stat_update(&mut self.o3[ctx.h3], bit, tbl, 192);
        stat_update(&mut self.o4[ctx.h4], bit, tbl, 160);
        stat_update(&mut self.o6[ctx.h6], bit, tbl, 128);
        stat_update(&mut self.o8[ctx.h8], bit, tbl, 128);
        stat_update(&mut self.sp13[ctx.h_sp13], bit, tbl, 256);
        stat_update(&mut self.sp24[ctx.h_sp24], bit, tbl, 256);
        stat_update(&mut self.word[ctx.hw], bit, tbl, 192);
        stat_update(&mut self.col_ctx[ctx.h_col], bit, tbl, 192);
        stat_update(&mut self.pline_ctx[ctx.h_pline], bit, tbl, 192);
        stat_update(&mut self.word2[ctx.h_w2], bit, tbl, 192);

        // ICM update: adapt shared state probability map, then advance state byte
        stat_update(&mut self.icm_map[ctx.icm_state as usize], bit, tbl, 512);
        self.icm_ht[ctx.h_icm] = tbl.icm_next[ctx.icm_state as usize][bit as usize];

        self.rnn.update_bit(bit_pos, bit, ctx.rnn_p1);

        // Stage-1 Logistic Mixer exact SIMD integer SGD (max |err * input| <= 8.3M << i32::MAX)
        let err = (if bit != 0 { PROB_SCALE } else { 0 }) - (ctx.mixed_p1 as i32);
        let err_v = i32x4::splat(err);
        let min_w = i32x4::splat(-8192);
        let max_w = i32x4::splat(16384);
        let w = &mut self.mixer_w[ctx.mixer_ctx];
        w[0] = (w[0] + ((ctx.inputs[0] * err_v) >> 18i32))
            .max(min_w)
            .min(max_w);
        w[1] = (w[1] + ((ctx.inputs[1] * err_v) >> 18i32))
            .max(min_w)
            .min(max_w);
        w[2] = (w[2] + ((ctx.inputs[2] * err_v) >> 18i32))
            .max(min_w)
            .min(max_w);
        w[3] = (w[3] + ((ctx.inputs[3] * err_v) >> 18i32))
            .max(min_w)
            .min(max_w);

        // Stage-2 Dual SSE update
        self.sse1
            .update(ctx.sse1_meta.0, ctx.sse1_meta.1, ctx.sse1_meta.2, bit, tbl);
        self.sse2
            .update(ctx.sse2_meta.0, ctx.sse2_meta.1, ctx.sse2_meta.2, bit, tbl);
    }

    fn finish_byte(&mut self, byte: u8) {
        if self.match_len > 0 {
            if self.match_pos < self.history.len() && self.history[self.match_pos] == byte {
                self.match_pos += 1;
                self.match_len = self.match_len.saturating_add(1);
            } else {
                self.match_len = 0;
            }
        }
        self.history.push(byte);
        self.prev.copy_within(1..12, 0);
        self.prev[11] = byte;

        // Track column position & previous-line same-column buffer for code/JSON/CSV alignment
        if byte == b'\n' {
            self.prev_line = self.cur_line;
            self.prev_line_len = self.col_pos.min(256);
            self.col_pos = 0;
        } else {
            if self.col_pos < 256 {
                self.cur_line[self.col_pos] = byte;
            }
            self.col_pos += 1;
        }

        // Track bracket/brace nesting depth for source code & JSON grammar
        match byte {
            b'{' | b'(' | b'[' => self.brace_depth = self.brace_depth.saturating_add(1),
            b'}' | b')' | b']' => self.brace_depth = self.brace_depth.saturating_sub(1),
            _ => {}
        }

        if byte.is_ascii_alphanumeric() || byte == b'_' {
            self.cur_word_hash = self
                .cur_word_hash
                .wrapping_mul(31)
                .wrapping_add((byte | 0x20) as u32);
        } else if self.cur_word_hash != 0 {
            self.prev2_word_hash = self.prev_word_hash;
            self.prev_word_hash = self.cur_word_hash;
            self.cur_word_hash = 0;
        }

        self.rnn.step_byte(byte);
    }
}

/// Fast pure-integer entropy screening (returns true if sub-block looks incompressible).
fn looks_incompressible_int(block: &[u8]) -> bool {
    if block.len() < 1024 {
        return false;
    }
    let sample = &block[..block.len().min(4096)];
    let mut counts = [0u32; 256];
    for &b in sample {
        counts[b as usize] += 1;
    }
    let n = sample.len() as u64;
    let sum_sq: u64 = counts.iter().map(|&c| (c as u64) * (c as u64)).sum();
    let uniform_expected = n + (n * n) / 256;
    sum_sq * 100 < uniform_expected * 115
}

fn encode_one_subblock(block: &[u8], tbl: &LogisticTables) -> Result<(u8, Vec<u8>)> {
    if looks_incompressible_int(block) {
        return Ok((MODE_RAW, block.to_vec()));
    }
    let encoded = encode_subblock_rans(block, tbl)?;
    if encoded.len() + 4 < block.len() {
        Ok((MODE_NEURAL_RANS, encoded))
    } else {
        Ok((MODE_RAW, block.to_vec()))
    }
}

/// Compress a byte slice with the deterministic integer-only 12-model + ICM + Logistic Mixer + Dual SSE + rANS codec.
/// Uses `rayon` across independent 256 KiB sub-blocks when compiled with `feature = "parallel"`.
pub fn compress_neural(raw: &[u8]) -> Result<Vec<u8>> {
    let tbl = tables();
    let subblocks: Vec<&[u8]> = raw.chunks(SUBBLOCK_SIZE).collect();

    #[cfg(feature = "parallel")]
    let encoded_blocks: Vec<(u8, usize, Vec<u8>)> = {
        use rayon::prelude::*;
        subblocks
            .into_par_iter()
            .map(|b| {
                let (mode, data) = encode_one_subblock(b, tbl)?;
                Ok((mode, b.len(), data))
            })
            .collect::<Result<Vec<_>>>()?
    };

    #[cfg(not(feature = "parallel"))]
    let encoded_blocks: Vec<(u8, usize, Vec<u8>)> = subblocks
        .into_iter()
        .map(|b| {
            let (mode, data) = encode_one_subblock(b, tbl)?;
            Ok((mode, b.len(), data))
        })
        .collect::<Result<Vec<_>>>()?;

    let mut out = Vec::with_capacity(raw.len() / 2 + 16);
    out.extend_from_slice(&(raw.len() as u32).to_le_bytes());
    out.extend_from_slice(&(encoded_blocks.len() as u32).to_le_bytes());

    for (mode, block_len, data) in encoded_blocks {
        out.push(mode);
        out.extend_from_slice(&(block_len as u32).to_le_bytes());
        if mode == MODE_NEURAL_RANS {
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        }
        out.extend_from_slice(&data);
    }

    Ok(out)
}

thread_local! {
    /// Per-thread reusable ~11.8 MiB `NeuralPredictor` + scratch encode buffers
    /// (eliminates OS page-fault / VirtualAlloc churn across 256 KiB sub-blocks).
    static TLS_PREDICTOR: RefCell<Option<Box<NeuralPredictor>>> = const { RefCell::new(None) };
    static TLS_DECISIONS: RefCell<Vec<u16>> = const { RefCell::new(Vec::new()) };
    static TLS_RANS_BUF: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

fn with_tls_predictor<R, F: FnOnce(&mut NeuralPredictor) -> R>(tbl: &LogisticTables, f: F) -> R {
    TLS_PREDICTOR.with(|cell| {
        let mut slot = cell.borrow_mut();
        let pred = match slot.as_mut() {
            Some(existing) => {
                existing.reset();
                existing
            }
            None => slot.insert(Box::new(NeuralPredictor::new(SUBBLOCK_SIZE, tbl))),
        };
        f(pred)
    })
}

fn encode_subblock_rans(block: &[u8], tbl: &LogisticTables) -> Result<Vec<u8>> {
    TLS_DECISIONS.with(|dec_cell| {
        TLS_RANS_BUF.with(|buf_cell| {
            let mut decisions = dec_cell.borrow_mut();
            decisions.clear();
            decisions.reserve(block.len() * 8);

            with_tls_predictor(tbl, |predictor| {
                for &byte in block {
                    predictor.begin_byte();
                    let mut partial: usize = 1;
                    for bit_pos in 0..8 {
                        let bit = (byte >> (7 - bit_pos)) & 1;
                        let (final_p1, ctx) = predictor.predict_bit(tbl, partial, bit_pos);
                        decisions.push(((bit as u16) << 12) | final_p1);
                        predictor.update_bit(tbl, partial, bit_pos, bit, &ctx);
                        partial = (partial << 1) | (bit as usize);
                    }
                    predictor.finish_byte(byte);
                }
            });

            let needed = block.len() * 2 + 64;
            let mut rans_buf = buf_cell.borrow_mut();
            if rans_buf.len() < needed {
                rans_buf.resize(needed, 0);
            }
            let mut writer = BackwardByteWriter::new(&mut rans_buf[..needed]);
            let mut state = RansByteState::default();

            for &packed in decisions.iter().rev() {
                let bit = (packed >> 12) & 1;
                let p1 = (packed & 0x0FFF) as u32;
                let p0 = (PROB_SCALE as u32) - p1;
                let (start, freq) = if bit == 0 { (0, p0) } else { (p0, p1) };
                rans_byte_enc_put(&mut state, &mut writer, start, freq, SCALE_BITS)
                    .map_err(|e| NeuralError::Encode(format!("{e:?}")))?;
            }
            rans_byte_enc_flush(&state, &mut writer)
                .map_err(|e| NeuralError::Encode(format!("{e:?}")))?;

            Ok(writer.encoded().to_vec())
        })
    })
}

/// Decompress a `NeuralInt8` payload back into exact original bytes.
/// Uses `rayon` across independent 256 KiB sub-blocks when compiled with `feature = "parallel"`.
pub fn decompress_neural(comp: &[u8], expected_len: usize) -> Result<Vec<u8>> {
    let tbl = tables();
    if comp.len() < 8 {
        return Err(NeuralError::Decode("truncated neural header".into()));
    }
    let stored_len = u32::from_le_bytes(comp[0..4].try_into().unwrap()) as usize;
    if stored_len != expected_len {
        return Err(NeuralError::LengthMismatch {
            expected: expected_len,
            actual: stored_len,
        });
    }
    let num_blocks = u32::from_le_bytes(comp[4..8].try_into().unwrap()) as usize;
    let max_possible_blocks = (comp.len().saturating_sub(8)) / 5;
    if num_blocks > max_possible_blocks {
        return Err(NeuralError::Decode(
            "neural block count exceeds payload bounds".into(),
        ));
    }
    let mut pos = 8usize;

    // Parse sub-block slices first (fast O(num_blocks) bounds check), then decode (in parallel on desktop!)
    let mut tasks: Vec<(u8, usize, &[u8])> = Vec::with_capacity(num_blocks.min(1024));
    let mut total_expected = 0usize;
    for _ in 0..num_blocks {
        if pos.checked_add(5).is_none_or(|e| e > comp.len()) {
            return Err(NeuralError::Decode(
                "truncated neural subblock header".into(),
            ));
        }
        let mode = comp[pos];
        pos += 1;
        let block_len = u32::from_le_bytes(comp[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        total_expected = total_expected
            .checked_add(block_len)
            .ok_or_else(|| NeuralError::Decode("neural length overflow".into()))?;
        if block_len > SUBBLOCK_SIZE || total_expected > expected_len {
            return Err(NeuralError::Decode(
                "neural subblock length exceeds bounds".into(),
            ));
        }

        match mode {
            MODE_RAW => {
                let end = pos
                    .checked_add(block_len)
                    .ok_or_else(|| NeuralError::Decode("raw subblock offset overflow".into()))?;
                if end > comp.len() {
                    return Err(NeuralError::Decode("truncated raw subblock".into()));
                }
                tasks.push((MODE_RAW, block_len, &comp[pos..end]));
                pos = end;
            }
            MODE_NEURAL_RANS => {
                if pos.checked_add(4).is_none_or(|e| e > comp.len()) {
                    return Err(NeuralError::Decode("truncated neural subblock len".into()));
                }
                let comp_len = u32::from_le_bytes(comp[pos..pos + 4].try_into().unwrap()) as usize;
                pos += 4;
                let end = pos
                    .checked_add(comp_len)
                    .ok_or_else(|| NeuralError::Decode("neural rANS offset overflow".into()))?;
                if end > comp.len() {
                    return Err(NeuralError::Decode("truncated neural rANS stream".into()));
                }
                tasks.push((MODE_NEURAL_RANS, block_len, &comp[pos..end]));
                pos = end;
            }
            other => {
                return Err(NeuralError::Decode(format!(
                    "unknown neural subblock mode: {other}"
                )));
            }
        }
    }

    let decode_one = |(mode, block_len, slice): (u8, usize, &[u8])| -> Result<Vec<u8>> {
        if mode == MODE_RAW {
            Ok(slice.to_vec())
        } else {
            let mut buf = Vec::with_capacity(block_len);
            decode_subblock_rans(slice, block_len, tbl, &mut buf)?;
            Ok(buf)
        }
    };

    #[cfg(feature = "parallel")]
    let decoded_blocks: Vec<Vec<u8>> = {
        use rayon::prelude::*;
        tasks
            .into_par_iter()
            .map(decode_one)
            .collect::<Result<Vec<_>>>()?
    };

    #[cfg(not(feature = "parallel"))]
    let decoded_blocks: Vec<Vec<u8>> = tasks
        .into_iter()
        .map(decode_one)
        .collect::<Result<Vec<_>>>()?;

    let mut out = Vec::with_capacity(expected_len);
    for b in decoded_blocks {
        out.extend_from_slice(&b);
    }

    if out.len() != expected_len {
        return Err(NeuralError::LengthMismatch {
            expected: expected_len,
            actual: out.len(),
        });
    }
    Ok(out)
}

fn decode_subblock_rans(
    stream: &[u8],
    block_len: usize,
    tbl: &LogisticTables,
    out: &mut Vec<u8>,
) -> Result<()> {
    let mut reader = ByteReader::new(stream);
    let mut state =
        rans_byte_dec_init(&mut reader).map_err(|e| NeuralError::Decode(format!("{e:?}")))?;

    with_tls_predictor(tbl, |predictor| {
        for _ in 0..block_len {
            predictor.begin_byte();
            let mut partial: usize = 1;
            for bit_pos in 0..8 {
                let (final_p1, ctx) = predictor.predict_bit(tbl, partial, bit_pos);
                let p1_u32 = final_p1 as u32;
                let p0_u32 = (PROB_SCALE as u32) - p1_u32;
                let cf = rans_byte_dec_get(&state, SCALE_BITS);
                let bit: u8 = if cf < p0_u32 {
                    rans_byte_dec_advance(&mut state, &mut reader, 0, p0_u32, SCALE_BITS)
                        .map_err(|e| NeuralError::Decode(format!("{e:?}")))?;
                    0
                } else {
                    rans_byte_dec_advance(&mut state, &mut reader, p0_u32, p1_u32, SCALE_BITS)
                        .map_err(|e| NeuralError::Decode(format!("{e:?}")))?;
                    1
                };
                predictor.update_bit(tbl, partial, bit_pos, bit, &ctx);
                partial = (partial << 1) | (bit as usize);
            }
            let byte = (partial & 0xFF) as u8;
            predictor.finish_byte(byte);
            out.push(byte);
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn logistic_tables_monotonic_and_symmetric() {
        let tbl = tables();
        assert_eq!(tbl.squash[2048], 2048);
        for i in 1..LOGIT_RANGE {
            assert!(tbl.squash[i] >= tbl.squash[i - 1]);
            assert!(tbl.stretch[i] >= tbl.stretch[i - 1]);
        }
    }

    #[test]
    fn neural_beats_zstd_level19_on_real_rust_source_code() {
        let raw = include_bytes!("lib.rs");
        let neural_comp = compress_neural(raw).unwrap();
        let zstd19_comp = zstd::bulk::compress(raw, 19).unwrap();

        let dec = decompress_neural(&neural_comp, raw.len()).unwrap();
        assert_eq!(dec.as_slice(), raw);
        assert_eq!(compress_neural(raw).unwrap(), neural_comp);

        println!(
            "Real Rust source ({} B): Zstd-19 = {} B ({:.2}x), NeuralInt8 v2 = {} B ({:.2}x, {:.1}% smaller than Zstd-19!)",
            raw.len(),
            zstd19_comp.len(),
            raw.len() as f64 / zstd19_comp.len() as f64,
            neural_comp.len(),
            raw.len() as f64 / neural_comp.len() as f64,
            100.0 * (1.0 - neural_comp.len() as f64 / zstd19_comp.len() as f64),
        );
        assert!(
            neural_comp.len() < zstd19_comp.len(),
            "NeuralInt8 v2 ({} B) should beat Zstd-19 ({} B) on real Rust source code!",
            neural_comp.len(),
            zstd19_comp.len()
        );
    }

    #[test]
    fn golden_cross_platform_determinism_hash() {
        // Fixed deterministic mixed code/text payload (never changes across versions/platforms).
        // Locked to the exact v3 16-model integer-only BLAKE3 digest to guarantee 100% bit-exact parity
        // across x86_64 AVX2/SSE2, ARM64 NEON, and wasm32!
        const EXPECTED_GOLDEN_BLAKE3: &str =
            "20c65900d5535acd35a5a09e58d1deca6236185daceb196aaa79d30f009adced";
        let mut payload = Vec::with_capacity(16_384);
        for i in 0..200u32 {
            let line = format!(
                "fn item_{:03}(a: i32, b: i32) -> i32 {{ let x = a.wrapping_mul({}); x ^ b }}\n",
                i,
                (i * 31 + 7) & 0xFF
            );
            payload.extend_from_slice(line.as_bytes());
        }
        let comp = compress_neural(&payload).unwrap();
        let digest = blake3::hash(&comp).to_hex().to_string();
        assert_eq!(
            digest, EXPECTED_GOLDEN_BLAKE3,
            "SIMD baz-neural v3 MUST match exact golden BLAKE3 hash!"
        );
        assert!(
            comp.len() <= 713,
            "v3 ({} B) should be <= v2 (713 B)",
            comp.len()
        );
        let dec = decompress_neural(&comp, payload.len()).unwrap();
        assert_eq!(dec, payload);
    }

    #[test]
    fn neural_handles_empty_and_incompressible() {
        let empty = compress_neural(b"").unwrap();
        assert_eq!(decompress_neural(&empty, 0).unwrap(), b"");

        let mut noise = Vec::with_capacity(8192);
        let mut s: u64 = 0x1234_5678_9ABC_DEF0;
        for _ in 0..1024 {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            noise.extend_from_slice(&s.to_le_bytes());
        }
        let comp = compress_neural(&noise).unwrap();
        let dec = decompress_neural(&comp, noise.len()).unwrap();
        assert_eq!(dec, noise);
    }

    #[test]
    fn rejects_allocation_bomb_num_blocks() {
        let mut bomb = Vec::new();
        bomb.extend_from_slice(&1024u32.to_le_bytes()); // stored_len
        bomb.extend_from_slice(&u32::MAX.to_le_bytes()); // num_blocks = 4 billion!
        bomb.extend_from_slice(&[0u8; 16]);
        assert!(decompress_neural(&bomb, 1024).is_err());
    }

    proptest! {
        #[test]
        fn proptest_neural_bit_exact_roundtrip(data in proptest::collection::vec(any::<u8>(), 0..1024)) {
            let comp = compress_neural(&data).unwrap();
            let dec = decompress_neural(&comp, data.len()).unwrap();
            prop_assert_eq!(dec, data);
        }
    }
}
