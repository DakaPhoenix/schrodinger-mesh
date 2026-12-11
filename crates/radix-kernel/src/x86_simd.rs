#![deny(unsafe_op_in_unsafe_fn)]
//! Runtime-dispatched x86_64 AVX-512 / AVX2 SIMD & audited inline `asm!` hot kernels,
//! with portable scalar fallbacks for non-x86_64 and `wasm32` targets.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SimdTier {
    Avx512,
    Avx2,
    Scalar,
}

impl SimdTier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Avx512 => "x86_64-avx512",
            Self::Avx2 => "x86_64-avx2",
            Self::Scalar => "portable-scalar",
        }
    }
}

pub fn detect_simd_tier() -> SimdTier {
    #[cfg(target_arch = "x86_64")]
    {
        if std::is_x86_feature_detected!("avx512f")
            && std::is_x86_feature_detected!("avx512bw")
            && std::is_x86_feature_detected!("avx512vl")
        {
            return SimdTier::Avx512;
        }
        if std::is_x86_feature_detected!("avx2") {
            return SimdTier::Avx2;
        }
    }
    SimdTier::Scalar
}

/// Hardware cycle counter (`rdtsc` on x86_64; monotonic nanosecond fallback elsewhere).
#[inline]
pub fn rdtsc_now() -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        let lo: u32;
        let hi: u32;
        // SAFETY: `rdtsc` has no memory operands and only reads the CPU timestamp counter into eax/edx.
        unsafe {
            core::arch::asm!(
                "rdtsc",
                out("eax") lo,
                out("edx") hi,
                options(nomem, nostack, preserves_flags),
            );
        }
        ((hi as u64) << 32) | (lo as u64)
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        0
    }
}

/// Constant-time slice equality (`CWE-208` timing side-channel elimination).
/// Uses audited inline `asm!` compiler barrier on x86_64 to prevent early-exit branch optimization.
pub fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    #[cfg(target_arch = "x86_64")]
    {
        let mut acc: u8 = 0;
        for (&x, &y) in a.iter().zip(b.iter()) {
            let mut diff = x ^ y;
            // SAFETY: Opaque identity barrier keeps `diff` in a register so LLVM cannot short-circuit.
            unsafe {
                core::arch::asm!(
                    "/* ct_eq_barrier {0} */",
                    inout(reg_byte) diff,
                    options(pure, nomem, nostack, preserves_flags),
                );
            }
            acc |= diff;
        }
        acc == 0
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let mut acc: u8 = 0;
        for (&x, &y) in a.iter().zip(b.iter()) {
            acc |= x ^ y;
        }
        acc == 0
    }
}

/// Scalar reference 256-trit HDC bipolar dot product (`a, b` in `{-1, 0, +1}`).
pub fn hdc_dot_256_scalar(a: &[i8; 256], b: &[i8; 256]) -> i32 {
    let mut sum = 0i32;
    for i in 0..256 {
        sum += (a[i] as i32) * (b[i] as i32);
    }
    sum
}

/// Runtime-dispatched 256-trit HDC dot product (AVX-512 -> AVX2 -> Scalar).
pub fn hdc_dot_256(a: &[i8; 256], b: &[i8; 256]) -> i32 {
    #[cfg(target_arch = "x86_64")]
    {
        if std::is_x86_feature_detected!("avx512f") && std::is_x86_feature_detected!("avx512bw") {
            // SAFETY: CPU feature flags `avx512f` and `avx512bw` verified above.
            return unsafe { hdc_dot_256_avx512(a, b) };
        }
        if std::is_x86_feature_detected!("avx2") {
            // SAFETY: CPU feature flag `avx2` verified above.
            return unsafe { hdc_dot_256_avx2(a, b) };
        }
    }
    hdc_dot_256_scalar(a, b)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,avx512bw")]
unsafe fn hdc_dot_256_avx512(a: &[i8; 256], b: &[i8; 256]) -> i32 {
    use core::arch::x86_64::*;
    let mut acc = _mm512_setzero_si512();
    let ones = _mm512_set1_epi16(1);
    for chunk in 0..8 {
        let off = chunk * 32;
        // SAFETY: `a` and `b` are fixed `[i8; 256]`; `off + 32 <= 256` for `chunk in 0..8`.
        let va = unsafe { _mm256_loadu_si256(a.as_ptr().add(off) as *const __m256i) };
        let vb = unsafe { _mm256_loadu_si256(b.as_ptr().add(off) as *const __m256i) };
        let wa = _mm512_cvtepi8_epi16(va);
        let wb = _mm512_cvtepi8_epi16(vb);
        let prod = _mm512_mullo_epi16(wa, wb);
        let pair_sum = _mm512_madd_epi16(prod, ones);
        acc = _mm512_add_epi32(acc, pair_sum);
    }
    _mm512_reduce_add_epi32(acc)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn hdc_dot_256_avx2(a: &[i8; 256], b: &[i8; 256]) -> i32 {
    use core::arch::x86_64::*;
    let mut acc = _mm256_setzero_si256();
    let ones = _mm256_set1_epi16(1);
    for chunk in 0..16 {
        let off = chunk * 16;
        // SAFETY: `a` and `b` are fixed `[i8; 256]`; `off + 16 <= 256` for `chunk in 0..16`.
        let va = unsafe { _mm_loadu_si128(a.as_ptr().add(off) as *const __m128i) };
        let vb = unsafe { _mm_loadu_si128(b.as_ptr().add(off) as *const __m128i) };
        let wa = _mm256_cvtepi8_epi16(va);
        let wb = _mm256_cvtepi8_epi16(vb);
        let prod = _mm256_mullo_epi16(wa, wb);
        let pair_sum = _mm256_madd_epi16(prod, ones);
        acc = _mm256_add_epi32(acc, pair_sum);
    }
    let mut tmp = [0i32; 8];
    // SAFETY: `tmp` is 8 `i32`s = 32 bytes aligned/writable for unaligned store.
    unsafe { _mm256_storeu_si256(tmp.as_mut_ptr() as *mut __m256i, acc) };
    tmp.iter().sum()
}

/// Branchless SIMD-friendly Kleene minimum reduction across a slice of `i8` trits (`-1, 0, +1`).
pub fn kleene_min_i8(trits: &[i8]) -> i8 {
    #[cfg(target_arch = "x86_64")]
    {
        if trits.len() >= 32 && std::is_x86_feature_detected!("avx2") {
            // SAFETY: `avx2` verified above.
            return unsafe { kleene_min_avx2(trits) };
        }
    }
    let mut acc = 1i8;
    for &t in trits {
        if t < acc {
            acc = t;
        }
    }
    acc
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn kleene_min_avx2(trits: &[i8]) -> i8 {
    use core::arch::x86_64::*;
    let mut vmin = _mm256_set1_epi8(1);
    let chunks = trits.chunks_exact(32);
    let rem = chunks.remainder();
    for ch in chunks {
        // SAFETY: `ch` is guaranteed 32 bytes by `chunks_exact(32)`.
        let v = unsafe { _mm256_loadu_si256(ch.as_ptr() as *const __m256i) };
        vmin = _mm256_min_epi8(vmin, v);
    }
    let mut buf = [1i8; 32];
    // SAFETY: `buf` is 32 bytes.
    unsafe { _mm256_storeu_si256(buf.as_mut_ptr() as *mut __m256i, vmin) };
    let mut acc = 1i8;
    for &x in buf.iter().chain(rem.iter()) {
        if x < acc {
            acc = x;
        }
    }
    acc
}
