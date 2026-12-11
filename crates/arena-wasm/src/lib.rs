#![deny(unsafe_op_in_unsafe_fn)]
//! Compact WASM32 exports for interactive MZI photonic interference and ternary/quaternary telemetry.

use radix_kernel::{Trit, verify_mzi_vector};

#[unsafe(no_mangle)]
pub extern "C" fn mzi_coherence_score(seed_a: u32, seed_b: u32) -> f64 {
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    for i in 0..32 {
        a[i] = ((seed_a.wrapping_mul((i as u32) + 31)) ^ (i as u32 * 17)) as u8;
        b[i] = ((seed_b.wrapping_mul((i as u32) + 31)) ^ (i as u32 * 17)) as u8;
    }
    let (coh, _) = verify_mzi_vector(&a, &b);
    coh
}

#[unsafe(no_mangle)]
pub extern "C" fn mzi_collapse_trit(seed_a: u32, seed_b: u32) -> i32 {
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    for i in 0..32 {
        a[i] = ((seed_a.wrapping_mul((i as u32) + 31)) ^ (i as u32 * 17)) as u8;
        b[i] = ((seed_b.wrapping_mul((i as u32) + 31)) ^ (i as u32 * 17)) as u8;
    }
    let (_, trit) = verify_mzi_vector(&a, &b);
    match trit {
        Trit::Pos => 1,
        Trit::Zero => 0,
        Trit::Neg => -1,
    }
}
