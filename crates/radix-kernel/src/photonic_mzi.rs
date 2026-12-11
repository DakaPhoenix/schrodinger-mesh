#![deny(unsafe_op_in_unsafe_fn)]
//! Photonic-inspired Mach-Zehnder Interferometer (MZI) 2x2 Unitary Phase-Mesh.
//!
//! Cascades unitary beam-splitter rotations over a 16-channel complex amplitude state vector.
//! Nominal fleet/request phase signatures interfere constructively (+1), whereas tampered or
//! adversarial inputs shift relative phases and collapse destructively (-1).

use crate::radix::Trit;

pub const MZI_CHANNELS: usize = 16;

#[derive(Debug, Clone, Copy)]
pub struct MziState {
    pub re: [f64; MZI_CHANNELS],
    pub im: [f64; MZI_CHANNELS],
}

impl MziState {
    pub fn uniform_nominal() -> Self {
        let amp = 1.0 / (MZI_CHANNELS as f64).sqrt();
        Self {
            re: [amp; MZI_CHANNELS],
            im: [0.0; MZI_CHANNELS],
        }
    }

    pub fn from_digest_bytes(digest: &[u8; 32]) -> Self {
        let mut re = [0.0f64; MZI_CHANNELS];
        let mut im = [0.0f64; MZI_CHANNELS];
        let mut norm_sq = 0.0f64;
        for i in 0..MZI_CHANNELS {
            let phase = (digest[i] as f64 / 255.0) * core::f64::consts::TAU * ((i + 1) as f64 * 0.37);
            let mag = 0.5 + (digest[16 + i] as f64 / 510.0);
            re[i] = mag * phase.cos();
            im[i] = mag * phase.sin();
            norm_sq += re[i] * re[i] + im[i] * im[i];
        }
        let inv = if norm_sq > 1e-12 { 1.0 / norm_sq.sqrt() } else { 1.0 };
        for i in 0..MZI_CHANNELS {
            re[i] *= inv;
            im[i] *= inv;
        }
        Self { re, im }
    }
}

/// Applies one 2x2 Clements-style MZI unitary rotation `(theta, phi)` on adjacent pair `(i, j)`.
#[inline]
fn apply_mzi_coupler(state: &mut MziState, i: usize, j: usize, theta: f64, phi: f64) {
    let (st, ct) = (theta.sin(), theta.cos());
    let (sp, cp) = (phi.sin(), phi.cos());

    // Apply internal phase shift e^{i*phi} to channel i
    let ai_re = state.re[i] * cp - state.im[i] * sp;
    let ai_im = state.re[i] * sp + state.im[i] * cp;
    let aj_re = state.re[j];
    let aj_im = state.im[j];

    // 50/50 + phase-modulated directional coupler unitary matrix:
    // [ e^{i*phi} cos(theta), -sin(theta) ]
    // [ e^{i*phi} sin(theta),  cos(theta) ]
    state.re[i] = ai_re * ct - aj_re * st;
    state.im[i] = ai_im * ct - aj_im * st;
    state.re[j] = ai_re * st + aj_re * ct;
    state.im[j] = ai_im * st + aj_im * ct;
}

/// Runs a 4-layer unitary interferometer pass and returns `(coherence_0_to_1, collapsed_trit)`.
pub fn mzi_interference_pass(mut probe: MziState, reference: &MziState) -> (f64, Trit) {
    // Cascade unitary interferometer layers
    for layer in 0..4 {
        let offset = layer & 1;
        let mut idx = offset;
        while idx + 1 < MZI_CHANNELS {
            let theta = 0.35 + (layer as f64) * 0.17;
            let phi = 0.21 * ((idx + 1) as f64);
            apply_mzi_coupler(&mut probe, idx, idx + 1, theta, phi);
            idx += 2;
        }
    }

    let mut ref_transformed = *reference;
    for layer in 0..4 {
        let offset = layer & 1;
        let mut idx = offset;
        while idx + 1 < MZI_CHANNELS {
            let theta = 0.35 + (layer as f64) * 0.17;
            let phi = 0.21 * ((idx + 1) as f64);
            apply_mzi_coupler(&mut ref_transformed, idx, idx + 1, theta, phi);
            idx += 2;
        }
    }

    // Inner product |<ref | probe>|^2 measures constructive optical port coherence [0.0 .. 1.0]
    let mut dot_re = 0.0f64;
    let mut dot_im = 0.0f64;
    for i in 0..MZI_CHANNELS {
        // conj(ref) * probe
        dot_re += ref_transformed.re[i] * probe.re[i] + ref_transformed.im[i] * probe.im[i];
        dot_im += ref_transformed.re[i] * probe.im[i] - ref_transformed.im[i] * probe.re[i];
    }
    let coherence = (dot_re * dot_re + dot_im * dot_im).clamp(0.0, 1.0);
    let verdict = if coherence >= 0.85 {
        Trit::Pos
    } else if coherence >= 0.40 {
        Trit::Zero
    } else {
        Trit::Neg
    };
    ((coherence * 10_000.0).round() / 10_000.0, verdict)
}

/// Evaluates a 32-byte digest against a reference digest through the MZI unitary mesh.
pub fn verify_mzi_vector(probe_digest: &[u8; 32], ref_digest: &[u8; 32]) -> (f64, Trit) {
    let p = MziState::from_digest_bytes(probe_digest);
    let r = MziState::from_digest_bytes(ref_digest);
    mzi_interference_pass(p, &r)
}
