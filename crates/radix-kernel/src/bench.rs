#![deny(unsafe_op_in_unsafe_fn)]
//! Microbenchmark harness measuring nanosecond & ops/sec performance for all radix primitives.

use crate::photonic_mzi::{MziState, mzi_interference_pass};
use crate::radix::{
    QuadLane, Trit, kleene_fleet_verdict, morton_quadkey, pack_quads, pack_trits,
    tropical_relax_step, unpack_trits,
};
use crate::x86_simd::{ct_eq_bytes, detect_simd_tier, hdc_dot_256, hdc_dot_256_scalar};
use std::time::Instant;

#[derive(Debug, Clone)]
pub struct KernelBenchReport {
    pub simd_tier: &'static str,
    pub iterations: usize,
    pub ternary_ns_op: f64,
    pub quaternary_ns_op: f64,
    pub kleene_ns_op: f64,
    pub tropical_ns_op: f64,
    pub hdc_simd_ns_op: f64,
    pub hdc_scalar_ns_op: f64,
    pub mzi_photonic_ns_op: f64,
    pub ct_eq_ns_op: f64,
    pub hdc_speedup: f64,
}

pub fn run_kernel_bench(iters: usize) -> KernelBenchReport {
    let n = iters.max(1000);
    let trits = [Trit::Pos; 32];
    let quads = [QuadLane::Q0AiBot, QuadLane::Q1SelfMesh, QuadLane::Q2SovereignMatrix, QuadLane::Q3HumanGate11];
    let mut acc: i64 = 0;

    let t0 = Instant::now();
    for _ in 0..n {
        let p = pack_trits(&trits);
        let u = unpack_trits(&p, trits.len());
        acc = acc.wrapping_add(u.len() as i64);
    }
    let ternary_ns = (t0.elapsed().as_nanos() as f64) / (n as f64);

    let t1 = Instant::now();
    for i in 0..n {
        let p = pack_quads(&quads);
        let qk = morton_quadkey(2, (i & 3) as u16, 4);
        acc = acc.wrapping_add((p.len() + qk.len()) as i64);
    }
    let quad_ns = (t1.elapsed().as_nanos() as f64) / (n as f64);

    let t2 = Instant::now();
    for _ in 0..n {
        let (v, _) = kleene_fleet_verdict(&trits);
        acc = acc.wrapping_add((v as i8) as i64);
    }
    let kleene_ns = (t2.elapsed().as_nanos() as f64) / (n as f64);

    let dist = std::hint::black_box([10.0f64; 16]);
    let weights = std::hint::black_box([1.5f64; 16]);
    let mut out = [0.0f64; 16];
    let t3 = Instant::now();
    for _ in 0..n {
        tropical_relax_step(4, std::hint::black_box(&dist), std::hint::black_box(&weights), &mut out);
        acc = acc.wrapping_add(std::hint::black_box(out[0]) as i64);
    }
    let tropical_ns = (t3.elapsed().as_nanos() as f64) / (n as f64);

    let a = std::hint::black_box([1i8; 256]);
    let b = std::hint::black_box([-1i8; 256]);
    let t4 = Instant::now();
    for _ in 0..n {
        acc = acc.wrapping_add(hdc_dot_256(std::hint::black_box(&a), std::hint::black_box(&b)) as i64);
    }
    let hdc_simd_ns = (t4.elapsed().as_nanos() as f64) / (n as f64);

    let t5 = Instant::now();
    for _ in 0..n {
        acc = acc.wrapping_add(hdc_dot_256_scalar(std::hint::black_box(&a), std::hint::black_box(&b)) as i64);
    }
    let hdc_scalar_ns = (t5.elapsed().as_nanos() as f64) / (n as f64);

    let r_state = MziState::uniform_nominal();
    let t6 = Instant::now();
    for _ in 0..n {
        let (coh, _) = mzi_interference_pass(r_state, &r_state);
        acc = acc.wrapping_add((coh * 100.0) as i64);
    }
    let mzi_ns = (t6.elapsed().as_nanos() as f64) / (n as f64);

    let tok_a = [0x5Au8; 32];
    let tok_b = [0x5Au8; 32];
    let t7 = Instant::now();
    for _ in 0..n {
        acc = acc.wrapping_add(ct_eq_bytes(&tok_a, &tok_b) as i64);
    }
    let ct_eq_ns = (t7.elapsed().as_nanos() as f64) / (n as f64);

    std::hint::black_box(acc);

    let round2 = |v: f64| (v * 100.0).round() / 100.0;
    KernelBenchReport {
        simd_tier: detect_simd_tier().as_str(),
        iterations: n,
        ternary_ns_op: round2(ternary_ns),
        quaternary_ns_op: round2(quad_ns),
        kleene_ns_op: round2(kleene_ns),
        tropical_ns_op: round2(tropical_ns),
        hdc_simd_ns_op: round2(hdc_simd_ns),
        hdc_scalar_ns_op: round2(hdc_scalar_ns),
        mzi_photonic_ns_op: round2(mzi_ns),
        ct_eq_ns_op: round2(ct_eq_ns),
        hdc_speedup: round2((hdc_scalar_ns / hdc_simd_ns.max(0.01)).max(0.01)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::photonic_mzi::verify_mzi_vector;
    use crate::radix::{hdc_similarity_pct, unpack_quads};
    use crate::x86_simd::hdc_dot_256_scalar;

    #[test]
    fn avx_and_scalar_hdc_match_bit_for_bit() {
        let mut a = [0i8; 256];
        let mut b = [0i8; 256];
        for i in 0..256 {
            a[i] = match i % 3 { 0 => 1, 1 => -1, _ => 0 };
            b[i] = match (i * 7) % 3 { 0 => -1, 1 => 1, _ => 0 };
        }
        assert_eq!(hdc_dot_256(&a, &b), hdc_dot_256_scalar(&a, &b));
    }

    #[test]
    fn ternary_quaternary_and_kleene_roundtrips() {
        let trits = vec![Trit::Neg, Trit::Zero, Trit::Pos, Trit::Pos, Trit::Neg, Trit::Zero];
        assert_eq!(unpack_trits(&pack_trits(&trits), trits.len()), trits);
        let quads = vec![QuadLane::Q0AiBot, QuadLane::Q1SelfMesh, QuadLane::Q2SovereignMatrix, QuadLane::Q3HumanGate11];
        assert_eq!(unpack_quads(&pack_quads(&quads), quads.len()), quads);
        assert!(QuadLane::Q0AiBot.allows_auto_send());
        assert!(!QuadLane::Q3HumanGate11.allows_auto_send());
        assert_eq!(kleene_fleet_verdict(&[Trit::Pos; 64]).0, Trit::Pos);
        assert_eq!(kleene_fleet_verdict(&[Trit::Pos, Trit::Zero, Trit::Pos]).0, Trit::Zero);
        assert_eq!(kleene_fleet_verdict(&[Trit::Pos, Trit::Neg, Trit::Pos]).0, Trit::Neg);
    }

    #[test]
    fn photonic_mzi_constructs_nominal_and_collapses_tampered() {
        let nom = [0x3Au8; 32];
        let bad = [0xC1u8; 32];
        let (coh_good, verdict_good) = verify_mzi_vector(&nom, &nom);
        let (coh_bad, verdict_bad) = verify_mzi_vector(&bad, &nom);
        assert!((coh_good - 1.0).abs() < 1e-3);
        assert_eq!(verdict_good, Trit::Pos);
        assert!(coh_bad < coh_good);
        assert_ne!(verdict_bad, Trit::Pos);
        assert!(hdc_similarity_pct(&[("a", Trit::Pos), ("b", Trit::Neg)]) < 100.0);
    }

    #[test]
    fn ct_eq_matches_exact() {
        assert!(ct_eq_bytes(b"schrodinger-token", b"schrodinger-token"));
        assert!(!ct_eq_bytes(b"schrodinger-token", b"schrodinger-tokeN"));
        assert!(!ct_eq_bytes(b"short", b"longer"));
    }
}
