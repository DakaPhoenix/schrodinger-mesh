#![deny(unsafe_op_in_unsafe_fn)]
//! Multi-radix silicon compute kernel (`radix-kernel`).

pub mod bench;
pub mod photonic_mzi;
pub mod radix;
pub mod x86_simd;

pub use bench::{KernelBenchReport, run_kernel_bench};
pub use photonic_mzi::{MziState, mzi_interference_pass, verify_mzi_vector};
pub use radix::{
    QuadLane, Trit, classify_account, hdc_fingerprint_256, hdc_similarity_pct,
    kleene_and, kleene_fleet_verdict, kleene_not, kleene_or, morton_quadkey, pack_quads,
    pack_quads_hex, pack_trits, pack_trits_hex, tropical_relax_step, unpack_quads, unpack_trits,
};
pub use x86_simd::{SimdTier, ct_eq_bytes, detect_simd_tier, hdc_dot_256, rdtsc_now};
