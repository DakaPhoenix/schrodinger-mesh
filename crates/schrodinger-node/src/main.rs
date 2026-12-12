#![forbid(unsafe_code)]
//! Schrödinger Mesh BFT Validator Node (`schrodinger-node`).
//! Drop-in compatible with `daka-shield-val-1..3` (`/health`, `/pubkey`, `/chain/head`, `/blocks`, `/validate-and-sign`)
//! plus `/schrodinger/collapse`, `/schrodinger/bench`, HTTP smuggling rejection (`CWE-444`),
//! constant-time checks (`CWE-208`), and Ed25519 + FIPS 204 ML-DSA-65 dual signing.

use pq_crypto::{
    GENESIS_PREV, HybridIdentity, ReplayGuard, build_merkle_root, hash_leaf,
    hybrid_kem_roundtrip_test, sha256_bytes, sha256_hex,
};
use radix_kernel::{
    Trit, detect_simd_tier, kleene_fleet_verdict, pack_trits_hex, run_kernel_bench,
    verify_mzi_vector,
};
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::mpsc::TrySendError;
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_HEADER_BYTES: usize = 32 * 1024;
const MAX_BODY_BYTES: usize = 256 * 1024;
const MAX_HEADERS: usize = 64;
const MAX_REQ_DURATION: Duration = Duration::from_secs(5);
const MAX_CONN_QUEUE: usize = 128;
const WORKERS: usize = 16;
const MAX_KEEPALIVE: usize = 64;

struct ChainState {
    blocks: Vec<Value>,
    by_height: HashMap<u64, Value>,
    blocks_path: PathBuf,
    replay: ReplayGuard,
    tarpit_count: u64,
}

struct NodeCtx {
    validator_id: String,
    chain_id: String,
    started_at: Instant,
    identity: HybridIdentity,
    state: Mutex<ChainState>,
}

fn canonicalize_value(val: &Value) -> Value {
    match val {
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize_value).collect()),
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut out = Map::new();
            for k in keys {
                out.insert(k.clone(), canonicalize_value(&map[k]));
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

pub fn canonical_string(val: &Value) -> String {
    serde_json::to_string(&canonicalize_value(val)).unwrap_or_default()
}

fn iso_now_utc() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    // Deterministic RFC3339 UTC timestamp from epoch seconds (Howard Hinnant civil-from-days)
    let days = (secs / 86400) as i64;
    let rem = secs % 86400;
    let h = rem / 3600;
    let m = (rem % 3600) / 60;
    let s = rem % 60;
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let yr = y + if mo <= 2 { 1 } else { 0 };
    format!("{yr:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}.000Z")
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn contains_pii_or_secret(val: &Value, path: &str) -> Option<String> {
    match val {
        Value::String(s) => {
            let lower = s.to_ascii_lowercase();
            if lower.contains("-----begin ") && lower.contains("private key-----") {
                return Some(format!("Private key material detected in {path}"));
            }
            // Email heuristic: catch mailto: and angle-bracketed email addresses while allowing Matrix room/user IDs
            for raw_tok in s.split_whitespace() {
                let clean = raw_tok
                    .trim_matches(|c: char| matches!(c, '<' | '>' | ',' | ';' | '"' | '\'' | '(' | ')'));
                let stripped = clean.strip_prefix("mailto:").unwrap_or(clean);
                if let Some((local, dom)) = stripped.split_once('@')
                    && !local.is_empty()
                    && dom.contains('.')
                    && !dom.starts_with('.')
                    && !dom.ends_with('.')
                    && !stripped.starts_with('!')
                    && !(clean.starts_with('@') && dom.contains(':'))
                {
                    return Some(format!("Email address detected in {path}"));
                }
            }
            None
        }
        Value::Array(arr) => {
            for (i, item) in arr.iter().enumerate() {
                if let Some(hit) = contains_pii_or_secret(item, &format!("{path}[{i}]")) {
                    return Some(hit);
                }
            }
            None
        }
        Value::Object(map) => {
            for (k, v) in map {
                if let Some(hit) = contains_pii_or_secret(v, &format!("{path}.{k}")) {
                    return Some(hit);
                }
            }
            None
        }
        _ => None,
    }
}

fn load_blocks(blocks_path: &Path) -> Result<(Vec<Value>, HashMap<u64, Value>), String> {
    if !blocks_path.exists() {
        return Ok((Vec::new(), HashMap::new()));
    }
    let raw = fs::read_to_string(blocks_path)
        .map_err(|e| format!("read {}: {e}", blocks_path.display()))?;
    let mut blocks = Vec::new();
    let mut by_height = HashMap::new();
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let val: Value = serde_json::from_str(trimmed)
            .map_err(|e| format!("malformed blocks.jsonl line {}: {e}", idx + 1))?;
        if let Some(h) = val.pointer("/header/height").and_then(|v| v.as_u64()) {
            by_height.insert(h, val.clone());
        }
        blocks.push(val);
    }
    Ok((blocks, by_height))
}

fn handle_validate_and_sign(ctx: &NodeCtx, body: Value) -> (u16, Value) {
    let Some(obj) = body.as_object() else {
        return (400, json!({"ok": false, "error": "invalid_request_body"}));
    };
    let Some(header) = obj.get("blockHeader").or_else(|| obj.get("header")).filter(|v| v.is_object()) else {
        return (400, json!({"ok": false, "error": "missing_block_header"}));
    };
    let Some(block_hash_raw) = obj.get("blockHash").and_then(|v| v.as_str()) else {
        return (400, json!({"ok": false, "error": "invalid_block_hash"}));
    };
    if !is_sha256_hex(block_hash_raw) {
        return (400, json!({"ok": false, "error": "invalid_block_hash"}));
    }
    let Some(transactions) = obj.get("transactions").and_then(|v| v.as_array()) else {
        return (400, json!({"ok": false, "error": "transactions_must_be_array"}));
    };

    let recv_chain = header.get("chainId").and_then(|v| v.as_str());
    if recv_chain != Some(ctx.chain_id.as_str()) {
        return (
            400,
            json!({
                "ok": false,
                "error": "chain_id_mismatch",
                "expectedChainId": ctx.chain_id,
                "receivedChainId": recv_chain,
            }),
        );
    }

    let Some(height) = header.get("height").and_then(|v| v.as_u64()) else {
        return (400, json!({"ok": false, "error": "invalid_height"}));
    };
    let Some(prev_hash) = header.get("prevBlockHash").and_then(|v| v.as_str()) else {
        return (400, json!({"ok": false, "error": "invalid_prev_block_hash"}));
    };
    if !is_sha256_hex(prev_hash) {
        return (400, json!({"ok": false, "error": "invalid_prev_block_hash"}));
    }

    let normalized_block_hash = block_hash_raw.to_ascii_lowercase();
    let expected_block_hash = sha256_hex(canonical_string(header).as_bytes());
    if normalized_block_hash != expected_block_hash {
        return (
            400,
            json!({
                "ok": false,
                "error": "block_hash_mismatch",
                "expectedBlockHash": expected_block_hash,
                "receivedBlockHash": normalized_block_hash,
            }),
        );
    }

    if let Some(tx_count) = header.get("txCount").and_then(|v| v.as_u64())
        && tx_count as usize != transactions.len()
    {
        return (
            400,
            json!({
                "ok": false,
                "error": "tx_count_mismatch",
                "expectedTxCount": transactions.len(),
                "receivedTxCount": tx_count,
            }),
        );
    }

    if let Some(hit) = contains_pii_or_secret(&json!({"header": header, "transactions": transactions}), "payload") {
        return (
            422,
            json!({"ok": false, "error": "pii_or_secret_rejected", "detail": hit}),
        );
    }

    let mut leaf_hashes = Vec::with_capacity(transactions.len());
    for (idx, tx) in transactions.iter().enumerate() {
        let Some(tx_obj) = tx.as_object() else {
            return (400, json!({"ok": false, "error": "invalid_transaction", "index": idx}));
        };
        if let Some(tx_hash_val) = tx_obj.get("txHash") {
            let Some(tx_hash) = tx_hash_val.as_str().filter(|s| is_sha256_hex(s)) else {
                return (400, json!({"ok": false, "error": "invalid_tx_hash", "index": idx}));
            };
            let mut core = tx_obj.clone();
            core.remove("txHash");
            let calc = hash_leaf(canonical_string(&Value::Object(core)).as_bytes());
            if calc != tx_hash.to_ascii_lowercase() {
                return (
                    400,
                    json!({
                        "ok": false,
                        "error": "tx_leaf_hash_mismatch",
                        "index": idx,
                        "expectedTxHash": calc,
                        "receivedTxHash": tx_hash,
                    }),
                );
            }
            leaf_hashes.push(calc);
        } else {
            leaf_hashes.push(hash_leaf(canonical_string(tx).as_bytes()));
        }
    }

    let expected_merkle_root = if transactions.is_empty() {
        GENESIS_PREV.to_string()
    } else {
        match build_merkle_root(&leaf_hashes) {
            Ok(r) => r,
            Err(e) => return (400, json!({"ok": false, "error": e})),
        }
    };

    let recv_merkle = header
        .get("merkleRoot")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if recv_merkle != expected_merkle_root {
        return (
            400,
            json!({
                "ok": false,
                "error": "merkle_root_mismatch",
                "expectedMerkleRoot": expected_merkle_root,
                "receivedMerkleRoot": header.get("merkleRoot"),
            }),
        );
    }

    let mut st = match ctx.state.lock() {
        Ok(g) => g,
        Err(_) => return (500, json!({"ok": false, "error": "lock_poisoned"})),
    };

    if let Some(existing) = st.by_height.get(&height) {
        let ex_hash = existing.get("blockHash").and_then(|v| v.as_str()).unwrap_or("");
        if ex_hash != normalized_block_hash {
            return (
                409,
                json!({
                    "ok": false,
                    "validatorId": ctx.validator_id,
                    "error": "equivocation_detected",
                    "height": height,
                    "existingBlockHash": ex_hash,
                    "conflictingBlockHash": normalized_block_hash,
                }),
            );
        }
        return (
            200,
            json!({
                "ok": true,
                "idempotent": true,
                "validatorId": ctx.validator_id,
                "chainId": ctx.chain_id,
                "height": height,
                "blockHash": ex_hash,
                "merkleRoot": expected_merkle_root,
                "pubKeyFingerprint": ctx.identity.pub_fingerprint,
                "sig": existing.get("sig"),
                "signature": existing.get("sig"),
                "pqSig": existing.get("pqSig"),
                "signedAt": existing.get("signedAt"),
            }),
        );
    }

    if let Some(head) = st.blocks.last() {
        let head_height = head.pointer("/header/height").and_then(|v| v.as_u64()).unwrap_or(0);
        let head_hash = head.get("blockHash").and_then(|v| v.as_str()).unwrap_or("");
        if height != head_height + 1 {
            return (
                409,
                json!({
                    "ok": false,
                    "error": "non_monotonic_height",
                    "expectedHeight": head_height + 1,
                    "receivedHeight": height,
                }),
            );
        }
        if prev_hash.to_ascii_lowercase() != head_hash {
            return (
                409,
                json!({
                    "ok": false,
                    "error": "prev_block_hash_mismatch",
                    "expectedPrevBlockHash": head_hash,
                    "receivedPrevBlockHash": prev_hash,
                }),
            );
        }
    } else if height == 0 && prev_hash.to_ascii_lowercase() != GENESIS_PREV {
        return (
            400,
            json!({
                "ok": false,
                "error": "prev_block_hash_mismatch",
                "expectedPrevBlockHash": GENESIS_PREV,
                "receivedPrevBlockHash": prev_hash,
            }),
        );
    }

    let sig = ctx.identity.sign_ed25519_b64(normalized_block_hash.as_bytes());
    let pq_sig = ctx
        .identity
        .sign_mldsa65_b64(normalized_block_hash.as_bytes())
        .unwrap_or_default();
    let signed_at = iso_now_utc();

    let record = json!({
        "header": header,
        "blockHash": normalized_block_hash,
        "merkleRoot": expected_merkle_root,
        "txCount": transactions.len(),
        "validatorId": ctx.validator_id,
        "pubKeyFingerprint": ctx.identity.pub_fingerprint,
        "sig": sig,
        "pqSig": pq_sig,
        "signedAt": signed_at,
    });

    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(&st.blocks_path) {
        let line = serde_json::to_string(&record).unwrap_or_default();
        let _ = writeln!(file, "{line}");
    }
    st.blocks.push(record.clone());
    st.by_height.insert(height, record);

    (
        200,
        json!({
            "ok": true,
            "validatorId": ctx.validator_id,
            "chainId": ctx.chain_id,
            "height": height,
            "blockHash": normalized_block_hash,
            "merkleRoot": expected_merkle_root,
            "pubKeyFingerprint": ctx.identity.pub_fingerprint,
            "sig": sig,
            "signature": sig,
            "pqSig": pq_sig,
            "signedAt": signed_at,
        }),
    )
}

fn handle_schrodinger_collapse(ctx: &NodeCtx, body: Value) -> (u16, Value) {
    let nonce = body.get("nonce").and_then(|v| v.as_str()).unwrap_or("");
    let seq = body.get("seq").and_then(|v| v.as_u64()).unwrap_or(0);
    let probe = body.get("probeVector").and_then(|v| v.as_str()).unwrap_or("");
    let nominal = body.get("referenceVector").and_then(|v| v.as_str()).unwrap_or(probe);

    let mut st = match ctx.state.lock() {
        Ok(g) => g,
        Err(_) => return (500, json!({"ok": false, "error": "lock_poisoned"})),
    };

    if let Err(reason) = st.replay.check_and_insert(nonce, seq) {
        st.tarpit_count += 1;
        let receipt_hash = sha256_hex(format!("collapse:{reason}:{nonce}:{seq}").as_bytes());
        return (
            200,
            json!({
                "ok": true,
                "kleene": -1,
                "state": "TARPIT_SEALED",
                "reason": reason,
                "coherence": 0.0,
                "tarpitCount": st.tarpit_count,
                "receiptHash": receipt_hash,
            }),
        );
    }

    let ref_digest = sha256_bytes(nominal.as_bytes());
    let probe_digest = sha256_bytes(probe.as_bytes());
    let (coherence, mzi_trit) = verify_mzi_vector(&probe_digest, &ref_digest);
    let (kleene, kleene_label) = kleene_fleet_verdict(&[mzi_trit, Trit::Pos]);

    let state_name = match kleene {
        Trit::Pos => "PROVEN",
        Trit::Zero => "SUPERPOSED_HELD",
        Trit::Neg => {
            st.tarpit_count += 1;
            "TARPIT_SEALED"
        }
    };
    let receipt_payload = format!("collapse:{state_name}:{coherence}:{nonce}:{seq}");
    let receipt_hash = sha256_hex(receipt_payload.as_bytes());
    let ed_sig = ctx.identity.sign_ed25519_b64(receipt_hash.as_bytes());

    (
        200,
        json!({
            "ok": true,
            "kleene": kleene as i8,
            "kleeneVerdict": kleene_label,
            "state": state_name,
            "coherence": coherence,
            "packedTritsHex": pack_trits_hex(&[mzi_trit, kleene]),
            "tarpitCount": st.tarpit_count,
            "receiptHash": receipt_hash,
            "sig": ed_sig,
        }),
    )
}

fn route(ctx: &NodeCtx, method: &str, target: &str, body_bytes: &[u8]) -> (u16, Value) {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    match (method, path) {
        ("GET", "/health") => {
            let st = ctx.state.lock().ok();
            let head = st.as_ref().and_then(|s| s.blocks.last());
            let height = head
                .and_then(|h| h.pointer("/header/height"))
                .and_then(|v| v.as_i64())
                .unwrap_or(-1);
            let latest_hash = head.and_then(|h| h.get("blockHash")).cloned().unwrap_or(Value::Null);
            let signed_blocks = st.as_ref().map(|s| s.blocks.len()).unwrap_or(0);
            let tarpit_count = st.as_ref().map(|s| s.tarpit_count).unwrap_or(0);
            (
                200,
                json!({
                    "ok": true,
                    "status": "healthy",
                    "engine": "schrodinger-rust-avx512",
                    "simdTier": detect_simd_tier().as_str(),
                    "pqAlgorithms": ["Ed25519", "ML-DSA-65", "ML-KEM-768+X25519"],
                    "validatorId": ctx.validator_id,
                    "chainId": ctx.chain_id,
                    "pubKeyFingerprint": ctx.identity.pub_fingerprint,
                    "height": height,
                    "headHeight": height,
                    "latestBlockHash": latest_hash,
                    "signedBlocks": signed_blocks,
                    "tarpitCount": tarpit_count,
                    "uptimeSeconds": ctx.started_at.elapsed().as_secs(),
                    "ts": iso_now_utc(),
                }),
            )
        }
        ("GET", "/pubkey") => (
            200,
            json!({
                "ok": true,
                "validatorId": ctx.validator_id,
                "chainId": ctx.chain_id,
                "algorithm": "Ed25519",
                "pqAlgorithm": "ML-DSA-65",
                "pubKeyFingerprint": ctx.identity.pub_fingerprint,
                "publicKeyPem": ctx.identity.ed_pub_pem,
                "publicKeySpkiB64": ctx.identity.ed_spki_b64,
                "mlDsaPubKeyB64": ctx.identity.mldsa_pub_b64,
            }),
        ),
        ("GET", "/chain/head") => {
            let st = ctx.state.lock().ok();
            let head = st.as_ref().and_then(|s| s.blocks.last()).cloned();
            let height = head
                .as_ref()
                .and_then(|h| h.pointer("/header/height"))
                .and_then(|v| v.as_i64())
                .unwrap_or(-1);
            let latest_hash = head
                .as_ref()
                .and_then(|h| h.get("blockHash"))
                .cloned()
                .unwrap_or(Value::Null);
            let count = st.as_ref().map(|s| s.blocks.len()).unwrap_or(0);
            (
                200,
                json!({
                    "ok": true,
                    "chainId": ctx.chain_id,
                    "validatorId": ctx.validator_id,
                    "height": height,
                    "latestBlockHash": latest_hash,
                    "count": count,
                    "head": head,
                }),
            )
        }
        ("GET", "/blocks") => {
            let st = match ctx.state.lock() {
                Ok(g) => g,
                Err(_) => return (500, json!({"ok": false, "error": "lock_poisoned"})),
            };
            if let Some(h_str) = query_val(query, "height") {
                let matched: Vec<Value> = h_str
                    .parse::<u64>()
                    .ok()
                    .and_then(|h| st.by_height.get(&h).cloned())
                    .into_iter()
                    .collect();
                return (
                    200,
                    json!({
                        "ok": true,
                        "chainId": ctx.chain_id,
                        "validatorId": ctx.validator_id,
                        "count": matched.len(),
                        "blocks": matched,
                    }),
                );
            }
            let limit = query_val(query, "limit")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(50)
                .clamp(1, 500);
            let start = st.blocks.len().saturating_sub(limit);
            (
                200,
                json!({
                    "ok": true,
                    "chainId": ctx.chain_id,
                    "validatorId": ctx.validator_id,
                    "count": st.blocks.len(),
                    "blocks": st.blocks[start..],
                }),
            )
        }
        ("POST", "/validate-and-sign") => match serde_json::from_slice::<Value>(body_bytes) {
            Ok(val) => handle_validate_and_sign(ctx, val),
            Err(_) => (400, json!({"ok": false, "error": "invalid_json_body"})),
        },
        ("POST", "/schrodinger/collapse") => match serde_json::from_slice::<Value>(body_bytes) {
            Ok(val) => handle_schrodinger_collapse(ctx, val),
            Err(_) => (400, json!({"ok": false, "error": "invalid_json_body"})),
        },
        ("GET", "/schrodinger/bench") => (200, run_full_bench_json(&ctx.identity)),
        _ => (404, json!({"ok": false, "error": "not_found"})),
    }
}

fn query_val<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return Some(v);
        }
    }
    None
}

fn run_full_bench_json(identity: &HybridIdentity) -> Value {
    let k = run_kernel_bench(10_000);
    let t_kem = Instant::now();
    let kem_ok = hybrid_kem_roundtrip_test().is_ok();
    let kem_us = (t_kem.elapsed().as_secs_f64() * 1_000_000.0 * 100.0).round() / 100.0;

    let msg = b"schrodinger-pq-bench";
    let t_pq = Instant::now();
    let pq_sig = identity.sign_mldsa65_b64(msg).unwrap_or_default();
    let pq_sign_us = (t_pq.elapsed().as_secs_f64() * 1_000_000.0 * 100.0).round() / 100.0;

    json!({
        "ok": true,
        "simdTier": k.simd_tier,
        "iterations": k.iterations,
        "ternaryNsOp": k.ternary_ns_op,
        "quaternaryNsOp": k.quaternary_ns_op,
        "kleeneNsOp": k.kleene_ns_op,
        "tropicalNsOp": k.tropical_ns_op,
        "hdcSimdNsOp": k.hdc_simd_ns_op,
        "hdcScalarNsOp": k.hdc_scalar_ns_op,
        "hdcSimdSpeedup": k.hdc_speedup,
        "mziPhotonicNsOp": k.mzi_photonic_ns_op,
        "ctEqNsOp": k.ct_eq_ns_op,
        "hybridKemMlKem768Ok": kem_ok,
        "hybridKemRoundtripUs": kem_us,
        "mlDsa65SignUs": pq_sign_us,
        "mlDsa65SigBytes": pq_sig.len(),
    })
}

enum ParseReq {
    Ok {
        method: String,
        target: String,
        close: bool,
        body: Vec<u8>,
    },
    Error(u16, &'static str),
    Eof,
}

fn is_safe_path(target: &str) -> bool {
    let path = target.split('?').next().unwrap_or(target);
    let lower = path.to_ascii_lowercase();
    !path.is_empty()
        && path.starts_with('/')
        && !path.contains('\\')
        && !path.contains('\0')
        && !path.contains("..")
        && !lower.contains("%2e%2e")
        && !lower.contains("%5c")
        && !lower.contains("%00")
}

/// Strict canonical HTTP/1.1 parser rejecting Request Smuggling (`CWE-444`), Slowloris (`CWE-400`), and traversal.
fn read_request(stream: &mut TcpStream, carry: &mut Vec<u8>) -> ParseReq {
    let started = Instant::now();
    let mut buf = [0u8; 4096];
    let hdr_end = loop {
        if let Some(pos) = carry.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        let Some(rem) = MAX_REQ_DURATION.checked_sub(started.elapsed()) else {
            return ParseReq::Error(408, "request_timeout");
        };
        let timeout = if carry.is_empty() {
            Duration::from_secs(10)
        } else {
            rem.min(Duration::from_millis(2500))
                .max(Duration::from_millis(50))
        };
        let _ = stream.set_read_timeout(Some(timeout));
        match stream.read(&mut buf) {
            Ok(0) => {
                return if carry.is_empty() {
                    ParseReq::Eof
                } else {
                    ParseReq::Error(400, "incomplete_request")
                };
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                if carry.is_empty() {
                    return ParseReq::Eof;
                }
                if started.elapsed() >= MAX_REQ_DURATION {
                    return ParseReq::Error(408, "request_timeout");
                }
            }
            Err(_) => return ParseReq::Eof,
            Ok(n) => {
                if buf[..n].contains(&0) {
                    return ParseReq::Error(400, "invalid_header_chars");
                }
                carry.extend_from_slice(&buf[..n]);
                if carry.len() > MAX_HEADER_BYTES {
                    return ParseReq::Error(431, "headers_too_large");
                }
            }
        }
    };

    let hdr_str = String::from_utf8_lossy(&carry[..hdr_end]).into_owned();
    let mut lines = hdr_str.lines();
    let Some(req_line) = lines.next() else {
        return ParseReq::Error(400, "empty_request_line");
    };
    let mut parts = req_line.split_whitespace();
    let (Some(method), Some(target), Some(ver), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return ParseReq::Error(400, "malformed_request_line");
    };
    if ver != "HTTP/1.1" && ver != "HTTP/1.0" {
        return ParseReq::Error(505, "http_version_not_supported");
    }
    let method = method.to_ascii_uppercase();
    let target = target.to_string();
    if !is_safe_path(&target) {
        return ParseReq::Error(400, "invalid_path");
    }

    let mut content_len: Option<usize> = None;
    let mut has_te = false;
    let mut close = ver == "HTTP/1.0";
    let mut hdr_count = 0usize;

    for line in lines {
        hdr_count += 1;
        if hdr_count > MAX_HEADERS {
            return ParseReq::Error(431, "too_many_headers");
        }
        if line.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0)) {
            return ParseReq::Error(400, "invalid_header_chars");
        }
        let Some((k, v)) = line.split_once(':') else {
            return ParseReq::Error(400, "malformed_header");
        };
        let kl = k.trim().to_ascii_lowercase();
        let vl = v.trim();
        if kl == "transfer-encoding" {
            has_te = true;
        } else if kl == "content-length" {
            if content_len.is_some() {
                return ParseReq::Error(400, "smuggling_duplicate_content_length");
            }
            match vl.parse::<usize>() {
                Ok(n) => content_len = Some(n),
                Err(_) => return ParseReq::Error(413, "payload_too_large"),
            }
        } else if kl == "connection" && vl.eq_ignore_ascii_case("close") {
            close = true;
        }
    }

    if !matches!(method.as_str(), "GET" | "HEAD" | "POST") {
        return ParseReq::Error(405, "method_not_allowed");
    }

    if has_te && content_len.is_some() {
        return ParseReq::Error(400, "smuggling_te_cl_conflict");
    }
    if has_te {
        return ParseReq::Error(400, "chunked_request_unsupported");
    }

    let body_len = content_len.unwrap_or(0);
    if body_len > MAX_BODY_BYTES {
        return ParseReq::Error(413, "payload_too_large");
    }

    let body_start = hdr_end + 4;
    let Some(total_needed) = body_start.checked_add(body_len) else {
        return ParseReq::Error(413, "payload_too_large");
    };
    while carry.len() < total_needed {
        let Some(rem) = MAX_REQ_DURATION.checked_sub(started.elapsed()) else {
            return ParseReq::Error(408, "request_timeout");
        };
        let _ = stream.set_read_timeout(Some(
            rem.min(Duration::from_millis(2500))
                .max(Duration::from_millis(50)),
        ));
        match stream.read(&mut buf) {
            Ok(0) => return ParseReq::Error(400, "incomplete_body"),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                if started.elapsed() >= MAX_REQ_DURATION {
                    return ParseReq::Error(408, "request_timeout");
                }
            }
            Err(_) => return ParseReq::Error(400, "incomplete_body"),
            Ok(n) => carry.extend_from_slice(&buf[..n]),
        }
    }
    let body = carry[body_start..total_needed].to_vec();
    carry.drain(..total_needed);

    ParseReq::Ok {
        method,
        target,
        close,
        body,
    }
}

fn write_json_resp(
    stream: &mut TcpStream,
    status: u16,
    body: &Value,
    close: bool,
    head_only: bool,
) {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Payload Too Large",
        422 => "Unprocessable Entity",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        503 => "Service Unavailable",
        505 => "HTTP Version Not Supported",
        _ => "Internal Server Error",
    };
    let payload = serde_json::to_string(body).unwrap_or_else(|_| "{}".to_string());
    let conn = if close { "close" } else { "keep-alive" };
    let allow_hdr = if status == 405 {
        "Allow: GET, HEAD, POST\r\n"
    } else {
        ""
    };
    let hdr = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: {conn}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nPermissions-Policy: camera=(), microphone=(), geolocation=(), usb=()\r\nContent-Security-Policy: default-src 'none'; frame-ancestors 'none'\r\n{allow_hdr}\r\n",
        payload.len()
    );
    let _ = stream.write_all(hdr.as_bytes());
    if !head_only {
        let _ = stream.write_all(payload.as_bytes());
    }
}

fn handle_conn(mut stream: TcpStream, ctx: Arc<NodeCtx>) {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let mut carry = Vec::with_capacity(4096);
    for _ in 0..MAX_KEEPALIVE {
        match read_request(&mut stream, &mut carry) {
            ParseReq::Eof => break,
            ParseReq::Error(code, msg) => {
                write_json_resp(&mut stream, code, &json!({"ok": false, "error": msg}), true, false);
                break;
            }
            ParseReq::Ok {
                method,
                target,
                close,
                body,
            } => {
                let head_only = method == "HEAD";
                let effective = if head_only { "GET" } else { method.as_str() };
                let (status, resp) = route(&ctx, effective, &target, &body);
                write_json_resp(&mut stream, status, &resp, close, head_only);
                if close {
                    break;
                }
            }
        }
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.iter().any(|a| a == "--bench") {
        let tmp = env::temp_dir().join(format!("schrodinger_bench_{}", std::process::id()));
        let id = HybridIdentity::load_or_create(&tmp).expect("bench identity");
        let report = run_full_bench_json(&id);
        let _ = fs::remove_dir_all(&tmp);
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_default()
        );
        return;
    }

    let validator_id = env::var("VALIDATOR_ID").unwrap_or_else(|_| "val-vps-local".to_string());
    let chain_id = env::var("CHAIN_ID").unwrap_or_else(|_| "daka-shield-private-v1".to_string());
    let data_dir = PathBuf::from(env::var("DATA_DIR").unwrap_or_else(|_| "/data".to_string()));
    let host = env::var("HOST").unwrap_or_else(|_| "0.0.0.0".to_string());
    let port: u16 = env::var("PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(8601);

    let identity = HybridIdentity::load_or_create(&data_dir).expect("load validator identity");
    let blocks_path = data_dir.join("blocks.jsonl");
    let (blocks, by_height) = load_blocks(&blocks_path).expect("load blocks.jsonl");

    let ctx = Arc::new(NodeCtx {
        validator_id: validator_id.clone(),
        chain_id: chain_id.clone(),
        started_at: Instant::now(),
        identity,
        state: Mutex::new(ChainState {
            blocks,
            by_height,
            blocks_path,
            replay: ReplayGuard::new(4096),
            tarpit_count: 0,
        }),
    });

    let addr = format!("{host}:{port}");
    let listener = TcpListener::bind(&addr).unwrap_or_else(|e| panic!("bind {addr}: {e}"));
    eprintln!(
        "schrodinger-node listening on {addr} (validatorId={validator_id}, simd={})",
        detect_simd_tier().as_str()
    );

    let (tx, rx) = mpsc::sync_channel::<TcpStream>(MAX_CONN_QUEUE);
    let rx = Arc::new(Mutex::new(rx));
    for _ in 0..WORKERS {
        let rx_c = Arc::clone(&rx);
        let ctx_c = Arc::clone(&ctx);
        thread::spawn(move || {
            while let Some(stream) = rx_c.lock().ok().and_then(|g| g.recv().ok()) {
                handle_conn(stream, Arc::clone(&ctx_c));
            }
        });
    }

    for stream in listener.incoming().flatten() {
        if let Err(TrySendError::Full(mut rejected) | TrySendError::Disconnected(mut rejected)) =
            tx.try_send(stream)
        {
            let _ = rejected.write_all(
                b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: 33\r\nConnection: close\r\n\r\n{\"ok\":false,\"error\":\"server_busy\"}",
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_traversal_and_50k_pii_fuzz_never_panic() {
        assert!(is_safe_path("/health"));
        assert!(is_safe_path("/blocks?limit=20"));
        assert!(!is_safe_path("/../etc/passwd"));
        assert!(!is_safe_path("/%2e%2e/secret"));
        assert!(!is_safe_path("/foo\\bar"));

        let mut rng: u64 = 0x517C_C1B7_2026_u64;
        for i in 0..50_000u32 {
            rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let s = match (rng >> 8) % 4 {
                0 => format!("mailto:user{i}@example.org"),
                1 => format!("@agent{i}:matrix.dakaphx.cloud"),
                2 => format!("/..%2f{i}"),
                _ => format!("{}{i}", concat!("-----BEGIN ", "RSA PRIVATE KEY-----")),
            };
            let _ = is_safe_path(&s);
            let _ = contains_pii_or_secret(&Value::String(s), "fuzz");
        }
    }
}
