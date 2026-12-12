#![deny(unsafe_op_in_unsafe_fn)]
//! Balanced Ternary, Kleene K3, Quaternary Gate-11, Tropical (min, +), and 256-trit HDC primitives.

use crate::x86_simd::{hdc_dot_256, kleene_min_i8};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(i8)]
pub enum Trit {
    Neg = -1,
    Zero = 0,
    Pos = 1,
}

impl Trit {
    pub fn to_digit(self) -> u8 {
        match self {
            Self::Neg => 0,
            Self::Zero => 1,
            Self::Pos => 2,
        }
    }

    pub fn from_digit(d: u8) -> Self {
        match d {
            0 => Self::Neg,
            1 => Self::Zero,
            _ => Self::Pos,
        }
    }

    pub fn from_i8(v: i8) -> Self {
        if v < 0 {
            Self::Neg
        } else if v == 0 {
            Self::Zero
        } else {
            Self::Pos
        }
    }
}

pub fn kleene_and(a: Trit, b: Trit) -> Trit {
    if a <= b { a } else { b }
}

pub fn kleene_or(a: Trit, b: Trit) -> Trit {
    if a >= b { a } else { b }
}

pub fn kleene_not(a: Trit) -> Trit {
    match a {
        Trit::Neg => Trit::Pos,
        Trit::Zero => Trit::Zero,
        Trit::Pos => Trit::Neg,
    }
}

pub fn kleene_fleet_verdict(trits: &[Trit]) -> (Trit, &'static str) {
    let raw: Vec<i8> = trits.iter().map(|t| *t as i8).collect();
    let acc = Trit::from_i8(kleene_min_i8(&raw));
    let label = match acc {
        Trit::Pos => "ALLOW_NOMINAL",
        Trit::Zero => "SUPERPOSED_DEFER",
        Trit::Neg => "COLLAPSE_DENY",
    };
    (acc, label)
}

/// Packs 5 balanced trits per byte (`3^5 = 243 < 256`).
pub fn pack_trits(trits: &[Trit]) -> Vec<u8> {
    let mut out = Vec::with_capacity(trits.len().div_ceil(5));
    for ch in trits.chunks(5) {
        let mut b = 0u8;
        let mut w = 1u8;
        for &t in ch {
            b += t.to_digit() * w;
            w = w.saturating_mul(3);
        }
        out.push(b);
    }
    out
}

pub fn unpack_trits(bytes: &[u8], len: usize) -> Vec<Trit> {
    let mut out = Vec::with_capacity(len);
    for &b in bytes {
        let mut rem = b;
        for _ in 0..5 {
            if out.len() >= len {
                break;
            }
            out.push(Trit::from_digit(rem % 3));
            rem /= 3;
        }
    }
    out
}

pub fn pack_trits_hex(trits: &[Trit]) -> String {
    hex_encode(&pack_trits(trits))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum QuadLane {
    Q0AiBot = 0,
    Q1SelfMesh = 1,
    Q2SovereignMatrix = 2,
    Q3HumanGate11 = 3,
}

impl QuadLane {
    pub fn from_u8(v: u8) -> Self {
        match v & 0b11 {
            0 => Self::Q0AiBot,
            1 => Self::Q1SelfMesh,
            2 => Self::Q2SovereignMatrix,
            _ => Self::Q3HumanGate11,
        }
    }

    pub fn code(self) -> &'static str {
        match self {
            Self::Q0AiBot => "Q0_AI_BOT",
            Self::Q1SelfMesh => "Q1_SELF_MESH",
            Self::Q2SovereignMatrix => "Q2_SOVEREIGN_MATRIX",
            Self::Q3HumanGate11 => "Q3_HUMAN_GATE11",
        }
    }

    pub fn allows_auto_send(self) -> bool {
        matches!(self, Self::Q0AiBot | Self::Q1SelfMesh)
    }
}

pub fn pack_quads(lanes: &[QuadLane]) -> Vec<u8> {
    let mut out = Vec::with_capacity(lanes.len().div_ceil(4));
    for ch in lanes.chunks(4) {
        let mut b = 0u8;
        for (i, &q) in ch.iter().enumerate() {
            b |= (q as u8) << (i * 2);
        }
        out.push(b);
    }
    out
}

pub fn unpack_quads(bytes: &[u8], len: usize) -> Vec<QuadLane> {
    let mut out = Vec::with_capacity(len);
    for &b in bytes {
        for i in 0..4 {
            if out.len() >= len {
                break;
            }
            out.push(QuadLane::from_u8((b >> (i * 2)) & 0b11));
        }
    }
    out
}

pub fn pack_quads_hex(lanes: &[QuadLane]) -> String {
    hex_encode(&pack_quads(lanes))
}

pub fn morton_quadkey(ring: u16, lane: u16, depth: u8) -> String {
    let d = depth.clamp(1, 16);
    let mut out = String::with_capacity(d as usize);
    for shift in (0..d).rev() {
        let r = ((ring >> shift) & 1) as u8;
        let l = ((lane >> shift) & 1) as u8;
        out.push((b'0' + ((r << 1) | l)) as char);
    }
    out
}

pub fn classify_account(account_id: &str, network: &str) -> QuadLane {
    let s = format!("{} {}", account_id.to_ascii_lowercase(), network.to_ascii_lowercase());
    if s.contains("chatgpt-dots") || s.contains("claude-duet") || s.contains("grokbot") || s.contains("muse") {
        QuadLane::Q0AiBot
    } else if s.contains("mesh") || s.contains("ntfy") {
        QuadLane::Q1SelfMesh
    } else if s.contains("tuwunel") || s.contains("sovereign") {
        QuadLane::Q2SovereignMatrix
    } else {
        QuadLane::Q3HumanGate11
    }
}

/// Tropical Semiring `(min, +)` distance matrix relaxation step (`D'[i][j] = min_k (D[i][k] + W[k][j])`).
pub fn tropical_relax_step(n: usize, dist: &[f64], weights: &[f64], out: &mut [f64]) {
    for i in 0..n {
        for j in 0..n {
            let mut best = dist[i * n + j];
            for k in 0..n {
                let cand = dist[i * n + k] + weights[k * n + j];
                if cand < best {
                    best = cand;
                }
            }
            out[i * n + j] = best;
        }
    }
}

/// Deterministic FNV-1a expanded 256-trit HDC basis vector for `(id, trit)` pairs.
pub fn hdc_fingerprint_256(states: &[(&str, Trit)]) -> [i8; 256] {
    let mut acc = [0i32; 256];
    for (id, trit) in states {
        let v = *trit as i32;
        if v == 0 {
            continue;
        }
        let mut h: u64 = 0xcbf29ce484222325;
        for &b in id.as_bytes() {
            h ^= b as u64;
            h = h.wrapping_mul(0x100000001b3);
        }
        for (i, slot) in acc.iter_mut().enumerate() {
            h ^= (i as u64).wrapping_add(0x9e3779b97f4a7c15);
            h = h.wrapping_mul(0xbf58476d1ce4e5b9);
            let basis = if (h >> 63) == 1 { 1 } else { -1 };
            *slot += v * basis;
        }
    }
    let mut fp = [0i8; 256];
    for (dst, &src) in fp.iter_mut().zip(acc.iter()) {
        *dst = if src > 0 {
            1
        } else if src < 0 {
            -1
        } else {
            0
        };
    }
    fp
}

pub fn hdc_similarity_pct(states: &[(&str, Trit)]) -> f64 {
    if states.is_empty() {
        return 100.0;
    }
    let nom_in: Vec<(&str, Trit)> = states.iter().map(|(id, _)| (*id, Trit::Pos)).collect();
    let live = hdc_fingerprint_256(states);
    let nom = hdc_fingerprint_256(&nom_in);
    let dot = hdc_dot_256(&live, &nom);
    let live_norm = hdc_dot_256(&live, &live);
    let nom_norm = hdc_dot_256(&nom, &nom);
    if live_norm == 0 || nom_norm == 0 {
        return 0.0;
    }
    let sim = (dot as f64) / ((live_norm as f64).sqrt() * (nom_norm as f64).sqrt());
    ((sim.clamp(-1.0, 1.0) + 1.0) * 50.0 * 100.0).round() / 100.0
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0xf) as usize] as char);
    }
    s
}
