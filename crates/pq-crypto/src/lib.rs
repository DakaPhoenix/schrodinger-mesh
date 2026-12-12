#![forbid(unsafe_code)]
//! Post-Quantum hybrid cryptography, Ed25519/PKCS#8 persistence, Merkle proofs, and replay guard.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ed25519_dalek::pkcs8::{
    DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey, spki::der::pem::LineEnding,
};
use ed25519_dalek::{Signature as EdSig, Signer as _, SigningKey, Verifier as _, VerifyingKey};
use fips203::ml_kem_768;
use fips203::traits::{Decaps as _, Encaps as _, KeyGen as _, SerDes as _};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes as _, Signer as _, Verifier as _};
use radix_kernel::ct_eq_bytes;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs;
use std::path::Path;
use x25519_dalek::{PublicKey as X25519Pub, StaticSecret as X25519Sec};

pub const GENESIS_PREV: &str = "0000000000000000000000000000000000000000000000000000000000000000";

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex_encode(&sha256_bytes(data))
}

/// Domain-separated SHA-256 leaf hash (`0x00 || payload`), matching `validator-server.mjs`.
pub fn hash_leaf(canonical_payload: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update([0x00u8]);
    h.update(canonical_payload);
    hex_encode(&h.finalize())
}

/// Domain-separated SHA-256 internal node hash (`0x01 || left || right`), matching `validator-server.mjs`.
pub fn hash_node(left_hex: &str, right_hex: &str) -> Result<String, String> {
    let left = hex_decode(left_hex)?;
    let right = hex_decode(right_hex)?;
    let mut h = Sha256::new();
    h.update([0x01u8]);
    h.update(&left);
    h.update(&right);
    Ok(hex_encode(&h.finalize()))
}

pub fn build_merkle_root(leaf_hashes: &[String]) -> Result<String, String> {
    if leaf_hashes.is_empty() {
        return Ok(GENESIS_PREV.to_string());
    }
    let mut cur = leaf_hashes.to_vec();
    while cur.len() > 1 {
        let mut next = Vec::with_capacity(cur.len().div_ceil(2));
        let mut i = 0;
        while i < cur.len() {
            let l = &cur[i];
            let r = if i + 1 < cur.len() { &cur[i + 1] } else { &cur[i] };
            next.push(hash_node(l, r)?);
            i += 2;
        }
        cur = next;
    }
    Ok(cur.into_iter().next().unwrap_or_else(|| GENESIS_PREV.to_string()))
}

#[derive(Debug, Clone)]
pub struct MerkleStep {
    pub sibling: String,
    pub is_left: bool,
}

pub fn build_merkle_proof(leaf_hashes: &[String], index: usize) -> Result<(String, Vec<MerkleStep>), String> {
    if leaf_hashes.is_empty() || index >= leaf_hashes.len() {
        return Err("invalid leaf index for Merkle proof".to_string());
    }
    let mut idx = index;
    let mut cur = leaf_hashes.to_vec();
    let mut steps = Vec::new();
    while cur.len() > 1 {
        let mut next = Vec::with_capacity(cur.len().div_ceil(2));
        let mut i = 0;
        while i < cur.len() {
            let l = &cur[i];
            let r = if i + 1 < cur.len() { &cur[i + 1] } else { &cur[i] };
            if i == idx {
                steps.push(MerkleStep {
                    sibling: r.clone(),
                    is_left: false,
                });
            } else if i + 1 == idx {
                steps.push(MerkleStep {
                    sibling: l.clone(),
                    is_left: true,
                });
            }
            next.push(hash_node(l, r)?);
            i += 2;
        }
        idx /= 2;
        cur = next;
    }
    Ok((cur[0].clone(), steps))
}

pub fn verify_merkle_proof(leaf_hash: &str, root: &str, steps: &[MerkleStep]) -> Result<bool, String> {
    let mut acc = leaf_hash.to_ascii_lowercase();
    for s in steps {
        acc = if s.is_left {
            hash_node(&s.sibling, &acc)?
        } else {
            hash_node(&acc, &s.sibling)?
        };
    }
    Ok(ct_eq_bytes(acc.as_bytes(), root.to_ascii_lowercase().as_bytes()))
}

/// Persistent validator dual identity: existing Ed25519 PKCS#8/SPKI PEM + FIPS 204 ML-DSA-65.
pub struct HybridIdentity {
    pub ed_signing: SigningKey,
    pub ed_verifying: VerifyingKey,
    pub ed_pub_pem: String,
    pub ed_spki_b64: String,
    pub pub_fingerprint: String,
    pub mldsa_sk: ml_dsa_65::PrivateKey,
    pub mldsa_pk: ml_dsa_65::PublicKey,
    pub mldsa_pub_b64: String,
}

impl HybridIdentity {
    pub fn load_or_create(data_dir: &Path) -> Result<Self, String> {
        fs::create_dir_all(data_dir).map_err(|e| format!("mkdir {}: {e}", data_dir.display()))?;
        let ed_priv_path = data_dir.join("validator.priv.pem");
        let ed_pub_path = data_dir.join("validator.pub.pem");

        let (ed_signing, ed_verifying, ed_pub_pem) = if ed_priv_path.exists() && ed_pub_path.exists() {
            let priv_pem = fs::read_to_string(&ed_priv_path)
                .map_err(|e| format!("read {}: {e}", ed_priv_path.display()))?;
            let pub_pem = fs::read_to_string(&ed_pub_path)
                .map_err(|e| format!("read {}: {e}", ed_pub_path.display()))?;
            let sk = SigningKey::from_pkcs8_pem(&priv_pem)
                .map_err(|e| format!("parse pkcs8 pem: {e}"))?;
            let vk = VerifyingKey::from_public_key_pem(&pub_pem)
                .map_err(|e| format!("parse spki pem: {e}"))?;
            (sk, vk, pub_pem)
        } else {
            let mut csprng = rand_core::OsRng;
            let sk = SigningKey::generate(&mut csprng);
            let vk = sk.verifying_key();
            let priv_pem = sk
                .to_pkcs8_pem(LineEnding::LF)
                .map_err(|e| format!("encode pkcs8: {e}"))?;
            let pub_pem = vk
                .to_public_key_pem(LineEnding::LF)
                .map_err(|e| format!("encode spki: {e}"))?;
            fs::write(&ed_priv_path, priv_pem.as_bytes())
                .map_err(|e| format!("write priv pem: {e}"))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&ed_priv_path, fs::Permissions::from_mode(0o600));
            }
            fs::write(&ed_pub_path, pub_pem.as_bytes())
                .map_err(|e| format!("write pub pem: {e}"))?;
            (sk, vk, pub_pem)
        };

        let spki_der = ed_verifying
            .to_public_key_der()
            .map_err(|e| format!("spki der: {e}"))?;
        let pub_fingerprint = sha256_hex(spki_der.as_bytes());
        let ed_spki_b64 = B64.encode(spki_der.as_bytes());

        // Persistent ML-DSA-65 (FIPS 204) identity alongside existing Ed25519 files
        let pq_sk_path = data_dir.join("validator.mldsa65.sk");
        let pq_pk_path = data_dir.join("validator.mldsa65.pk");
        let (mldsa_pk, mldsa_sk) = if pq_sk_path.exists() && pq_pk_path.exists() {
            let sk_raw = fs::read(&pq_sk_path).map_err(|e| format!("read mldsa sk: {e}"))?;
            let pk_raw = fs::read(&pq_pk_path).map_err(|e| format!("read mldsa pk: {e}"))?;
            let sk_arr: [u8; ml_dsa_65::SK_LEN] = sk_raw
                .try_into()
                .map_err(|_| "invalid mldsa65 sk length".to_string())?;
            let pk_arr: [u8; ml_dsa_65::PK_LEN] = pk_raw
                .try_into()
                .map_err(|_| "invalid mldsa65 pk length".to_string())?;
            let sk = ml_dsa_65::PrivateKey::try_from_bytes(sk_arr)
                .map_err(|e| format!("mldsa sk decode: {e:?}"))?;
            let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_arr)
                .map_err(|e| format!("mldsa pk decode: {e:?}"))?;
            (pk, sk)
        } else {
            let (pk, sk) = ml_dsa_65::try_keygen().map_err(|e| format!("mldsa keygen: {e:?}"))?;
            fs::write(&pq_sk_path, sk.clone().into_bytes())
                .map_err(|e| format!("write mldsa sk: {e}"))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&pq_sk_path, fs::Permissions::from_mode(0o600));
            }
            fs::write(&pq_pk_path, pk.clone().into_bytes())
                .map_err(|e| format!("write mldsa pk: {e}"))?;
            (pk, sk)
        };

        let mldsa_pub_b64 = B64.encode(mldsa_pk.clone().into_bytes());
        Ok(Self {
            ed_signing,
            ed_verifying,
            ed_pub_pem,
            ed_spki_b64,
            pub_fingerprint,
            mldsa_sk,
            mldsa_pk,
            mldsa_pub_b64,
        })
    }

    pub fn sign_ed25519_b64(&self, msg: &[u8]) -> String {
        let sig = self.ed_signing.sign(msg);
        B64.encode(sig.to_bytes())
    }

    pub fn sign_mldsa65_b64(&self, msg: &[u8]) -> Result<String, String> {
        let sig = self
            .mldsa_sk
            .try_sign(msg, &[])
            .map_err(|e| format!("mldsa sign: {e:?}"))?;
        Ok(B64.encode(sig))
    }
}

pub fn verify_ed25519_spki_b64(spki_b64: &str, msg: &[u8], sig_b64: &str) -> Result<bool, String> {
    let spki = B64.decode(spki_b64).map_err(|e| format!("spki b64: {e}"))?;
    let vk = VerifyingKey::from_public_key_der(&spki).map_err(|e| format!("spki der: {e}"))?;
    let sig_raw = B64.decode(sig_b64).map_err(|e| format!("sig b64: {e}"))?;
    let sig_arr: [u8; 64] = sig_raw.try_into().map_err(|_| "bad ed25519 sig len".to_string())?;
    let sig = EdSig::from_bytes(&sig_arr);
    Ok(vk.verify(msg, &sig).is_ok())
}

pub fn verify_mldsa65_b64(pk_b64: &str, msg: &[u8], sig_b64: &str) -> Result<bool, String> {
    let pk_raw = B64.decode(pk_b64).map_err(|e| format!("mldsa pk b64: {e}"))?;
    let pk_arr: [u8; ml_dsa_65::PK_LEN] = pk_raw
        .try_into()
        .map_err(|_| "bad mldsa65 pk len".to_string())?;
    let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_arr)
        .map_err(|e| format!("mldsa pk decode: {e:?}"))?;
    let sig_raw = B64.decode(sig_b64).map_err(|e| format!("mldsa sig b64: {e}"))?;
    let sig_arr: [u8; ml_dsa_65::SIG_LEN] = sig_raw
        .try_into()
        .map_err(|_| "bad mldsa65 sig len".to_string())?;
    Ok(pk.verify(msg, &sig_arr, &[]))
}

/// Real NIST FIPS 203 ML-KEM-768 + X25519 Hybrid Key Encapsulation roundtrip.
pub fn hybrid_kem_roundtrip_test() -> Result<[u8; 32], String> {
    let (kem_ek, kem_dk) = ml_kem_768::KG::try_keygen().map_err(|e| format!("mlkem keygen: {e:?}"))?;
    let (ss_kem_a, kem_ct) = kem_ek.try_encaps().map_err(|e| format!("mlkem encaps: {e:?}"))?;
    let ss_kem_b = kem_dk.try_decaps(&kem_ct).map_err(|e| format!("mlkem decaps: {e:?}"))?;

    let mut sec_bytes_a = [0u8; 32];
    let mut sec_bytes_b = [0u8; 32];
    getrandom::getrandom(&mut sec_bytes_a).map_err(|e| format!("rng: {e}"))?;
    getrandom::getrandom(&mut sec_bytes_b).map_err(|e| format!("rng: {e}"))?;
    let x_a = X25519Sec::from(sec_bytes_a);
    let x_b = X25519Sec::from(sec_bytes_b);
    let pub_a = X25519Pub::from(&x_a);
    let pub_b = X25519Pub::from(&x_b);
    let shared_x_a = x_a.diffie_hellman(&pub_b);
    let shared_x_b = x_b.diffie_hellman(&pub_a);

    let mut h_a = Sha256::new();
    h_a.update(b"schrodinger-hybrid-kem-v1");
    h_a.update(ss_kem_a.into_bytes());
    h_a.update(shared_x_a.as_bytes());
    let out_a: [u8; 32] = h_a.finalize().into();

    let mut h_b = Sha256::new();
    h_b.update(b"schrodinger-hybrid-kem-v1");
    h_b.update(ss_kem_b.into_bytes());
    h_b.update(shared_x_b.as_bytes());
    let out_b: [u8; 32] = h_b.finalize().into();

    if !ct_eq_bytes(&out_a, &out_b) {
        return Err("hybrid KEM mismatch".to_string());
    }
    Ok(out_a)
}

/// Sliding replay-window guard (`CWE-294`) rejecting duplicate or stale nonces.
pub struct ReplayGuard {
    seen: HashSet<String>,
    max_seq: u64,
    cap: usize,
}

impl ReplayGuard {
    pub fn new(cap: usize) -> Self {
        Self {
            seen: HashSet::new(),
            max_seq: 0,
            cap: cap.max(64),
        }
    }

    pub fn check_and_insert(&mut self, nonce: &str, seq: u64) -> Result<(), &'static str> {
        if nonce.trim().is_empty() {
            return Err("EMPTY_NONCE");
        }
        if self.seen.contains(nonce) {
            return Err("REPLAY_NONCE_REJECTED");
        }
        if seq + 1024 < self.max_seq {
            return Err("STALE_SEQUENCE_REJECTED");
        }
        if self.seen.len() >= self.cap {
            self.seen.clear();
        }
        self.seen.insert(nonce.to_string());
        if seq > self.max_seq {
            self.max_seq = seq;
        }
        Ok(())
    }
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0xf) as usize] as char);
    }
    s
}

pub fn hex_decode(hex: &str) -> Result<Vec<u8>, String> {
    let b = hex.as_bytes();
    if !b.len().is_multiple_of(2) {
        return Err("odd hex length".to_string());
    }
    let mut out = Vec::with_capacity(b.len() / 2);
    for pair in b.as_chunks::<2>().0 {
        let s = std::str::from_utf8(pair).map_err(|_| "utf8 hex".to_string())?;
        let v = u8::from_str_radix(s, 16).map_err(|_| format!("bad hex '{s}'"))?;
        out.push(v);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_kem_and_mldsa_ed25519_work() {
        let ss = hybrid_kem_roundtrip_test().expect("hybrid kem");
        assert_ne!(ss, [0u8; 32]);

        let tmp = std::env::temp_dir().join(format!("schrodinger_pq_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let id = HybridIdentity::load_or_create(&tmp).expect("load_or_create");
        let msg = b"0f9a864f8f58d510fbdb27cbdecffc81c56cc4575c5419ba95554c50b6602edf";
        let ed_sig = id.sign_ed25519_b64(msg);
        let pq_sig = id.sign_mldsa65_b64(msg).expect("mldsa sign");
        assert!(verify_ed25519_spki_b64(&id.ed_spki_b64, msg, &ed_sig).expect("ed verify"));
        assert!(verify_mldsa65_b64(&id.mldsa_pub_b64, msg, &pq_sig).expect("pq verify"));

        // Reloading from disk preserves exact fingerprint & keys
        let id2 = HybridIdentity::load_or_create(&tmp).expect("reload");
        assert_eq!(id.pub_fingerprint, id2.pub_fingerprint);
        assert_eq!(id.mldsa_pub_b64, id2.mldsa_pub_b64);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn merkle_proof_and_replay_guard() {
        let leaves = vec![
            hash_leaf(b"tx0"),
            hash_leaf(b"tx1"),
            hash_leaf(b"tx2"),
        ];
        let root = build_merkle_root(&leaves).expect("root");
        let (p_root, steps) = build_merkle_proof(&leaves, 1).expect("proof");
        assert_eq!(root, p_root);
        assert!(verify_merkle_proof(&leaves[1], &root, &steps).expect("verify"));
        assert!(!verify_merkle_proof(&leaves[0], &root, &steps).expect("tamper fail"));

        let mut rg = ReplayGuard::new(128);
        assert!(rg.check_and_insert("nonce-1", 10).is_ok());
        assert_eq!(rg.check_and_insert("nonce-1", 11), Err("REPLAY_NONCE_REJECTED"));
        assert!(rg.check_and_insert("nonce-2", 2000).is_ok());
        assert_eq!(rg.check_and_insert("nonce-3", 100), Err("STALE_SEQUENCE_REJECTED"));
    }
}
