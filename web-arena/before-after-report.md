# Schrodinger Mesh Before-vs-After Live Proof Report

- **Generated:** `2026-12-11T23:35:55.000Z`
- **Platform / SIMD:** `windows-x86_64` / `x86_64-avx512`
- **Result:** `10/10` side-by-side proofs verified
- **Payload SHA-256:** `188c858627383e1f9ce7786f05924449957cad0cbd0515b08d7a32350c829487`
- **Ed25519 + ML-DSA-65 Fingerprint:** `e9f2609ead78a5a3cea1f3c6c86723ec691f5340a733beda32ec10edb7534c65`

## Proof Summary (`P1`-`P10`)

| Proof | Attack / Property | Legacy Node | Rust `schrodinger-node` | Status |
|---|---|---|---|---|
| `P1` | Payload DoS Cap (280 KB POST /validate-and-sign) | HTTP 200 | HTTP 413 (payload_too_large) | **PASS** |
| `P2` | HTTP Request Smuggling (CL+TE Desync & Chunked Framing) | TE+CL 400 (empty) / Chunked 200 | HTTP 400 (smuggling_te_cl_conflict) | **PASS** |
| `P3` | Constant-Time Verification Telemetry (50 Samples) | Health mean 1963 us (no CT asm) | 3.69 us, ratio 1.058x | **PASS** |
| `P4` | Post-Quantum Cryptography (FIPS 203 ML-KEM-768 + FIPS 204 ML-DSA-65) | Ed25519 only (no PQ) | ML-KEM-768 + ML-DSA-65 + Ed25519 | **PASS** |
| `P5` | Schrodinger Observer-Collapse Tarpit (POST /schrodinger/collapse) | HTTP 404 | HTTP 200 TARPIT_SEALED (227 us) | **PASS** |
| `P6` | Binary & Process Memory Footprint (Node Runtime vs Native Rust) | Node 99791176 B / RSS 70479872 B | Binary 906752 B / RSS 6729728 B | **PASS** |
| `P7` | Polynomial Regex Backtracking ReDoS (CWE-1333) | Repeating-dot payload (5202 B) -> Legacy HTTP 400 (62274 us) vs Rust HTTP 422 (1763 us) | Repeating-dot payload (5202 B) -> Legacy HTTP 400 (62274 us) vs Rust HTTP 422 (1763 us) | **PASS** |
| `P8` | Unbounded JSON Recursion Depth DoS (200 Levels) | 200-deep JSON -> Legacy error=missing_block_header (unbounded parse) vs Rust HTTP 400 invalid_json_body (914 us) | 200-deep JSON -> Legacy error=missing_block_header (unbounded parse) vs Rust HTTP 400 invalid_json_body (914 us) | **PASS** |
| `P9` | mailto: PII Filter Escape & 40 KiB Header Flood | mailto+__proto__ -> Rust HTTP 422 pii_or_secret_rejected; 40 KiB header -> Legacy 431 vs Rust HTTP 431 headers_too_large | mailto+__proto__ -> Rust HTTP 422 pii_or_secret_rejected; 40 KiB header -> Legacy 431 vs Rust HTTP 431 headers_too_large | **PASS** |
| `P10` | Duplicate Content-Length Smuggling & usize::MAX Overflow | Duplicate CL -> Legacy empty 400 vs Rust 400 smuggling_duplicate_content_length; usize::MAX -> Rust 413 payload_too_large | Duplicate CL -> Legacy empty 400 vs Rust 400 smuggling_duplicate_content_length; usize::MAX -> Rust 413 payload_too_large | **PASS** |

## Detailed Evidence

### P1: Payload DoS Cap (280 KB POST /validate-and-sign) (`CWE-400 / CWE-770`)
- **Delta:** Legacy accepted 286720 bytes with HTTP 200; Rust rejected pre-parse with HTTP 413 (payload_too_large)
- **Observed:** `280 KiB signed block POST -> Legacy HTTP 200 vs Rust HTTP 413 payload_too_large`

### P2: HTTP Request Smuggling (CL+TE Desync & Chunked Framing) (`CWE-444`)
- **Delta:** Legacy TE+CL returned empty bare HTTP 400 and accepted chunked HTTP 200; Rust deterministically rejected both with HTTP 400 (smuggling_te_cl_conflict, chunked_request_unsupported)
- **Observed:** `TE+CL -> Rust 400 smuggling_te_cl_conflict vs Legacy bare 400 (0B body); Chunked -> Legacy 200 vs Rust 400 chunked_request_unsupported`

### P3: Constant-Time Verification Telemetry (50 Samples) (`CWE-208`)
- **Delta:** Rust ct_eq_bytes inline asm barrier achieved 1.058x early/late variance ratio and 3.69 us per 500-call batch (< 1.5x and < 50 us)
- **Observed:** `50 paired samples: earlyMeanNs=3706, lateMeanNs=3690, ratio=1.058x, meanUs=3.69 us`

### P4: Post-Quantum Cryptography (FIPS 203 ML-KEM-768 + FIPS 204 ML-DSA-65) (`FIPS-203 / FIPS-204`)
- **Delta:** Legacy /pubkey exposes classical Ed25519 only; Rust exposes and signs with NIST ML-DSA-65 + Ed25519 and verifies ML-KEM-768 + X25519
- **Observed:** `Legacy pqAlgorithm=absent; Rust pqAlgorithm=ML-DSA-65 ed25519=true mldsa65=true mlkem768=true`

### P5: Schrodinger Observer-Collapse Tarpit (POST /schrodinger/collapse) (`CWE-294 / CWE-400`)
- **Delta:** Legacy returned HTTP 404 (no active trap); Rust collapsed probe to TARPIT_SEALED (kleene=-1) in 227 us (< 1000 us)
- **Observed:** `Legacy HTTP 404 vs Rust HTTP 200 TARPIT_SEALED in 227 us (Ed25519 receipt verified=true)`

### P6: Binary & Process Memory Footprint (Node Runtime vs Native Rust) (`RESOURCE-FOOTPRINT`)
- **Delta:** Rust binary 906752 bytes vs Node binary 99791176 bytes; live RSS 6729728 bytes vs Node 70479872 bytes
- **Observed:** `rustBin=906752B nodeBin=99791176B+script=17889B; rustRss=6729728B vs nodeRss=70479872B`

### P7: Polynomial Regex Backtracking ReDoS (CWE-1333) (`CWE-1333`)
- **Delta:** Legacy EMAIL_RE regex scan took 62274 us vs Rust linear byte scan 1763 us on adversarial 5202-byte repeating-dot payload
- **Observed:** `Repeating-dot payload (5202 B) -> Legacy HTTP 400 (62274 us) vs Rust HTTP 422 (1763 us)`

### P8: Unbounded JSON Recursion Depth DoS (200 Levels) (`CWE-674`)
- **Delta:** Legacy parsed/recursed all 200 nested arrays without limit (missing_block_header); Rust halted deterministically at parser depth limit 128 with HTTP 400 (invalid_json_body)
- **Observed:** `200-deep JSON -> Legacy error=missing_block_header (unbounded parse) vs Rust HTTP 400 invalid_json_body (914 us)`

### P9: mailto: PII Filter Escape & 40 KiB Header Flood (`CWE-431 / CWE-200`)
- **Delta:** Rust blocked __proto__+mailto: payload with HTTP 422 (pii_or_secret_rejected) and capped 40 KiB header flood with HTTP 431 (headers_too_large @ 32 KiB cap)
- **Observed:** `mailto+__proto__ -> Rust HTTP 422 pii_or_secret_rejected; 40 KiB header -> Legacy 431 vs Rust HTTP 431 headers_too_large`

### P10: Duplicate Content-Length Smuggling & usize::MAX Overflow (`CWE-190 / CWE-444`)
- **Delta:** Legacy returned empty bare HTTP 400 on duplicate CL; Rust rejected duplicate CL with HTTP 400 (smuggling_duplicate_content_length) and usize::MAX with HTTP 413 (payload_too_large)
- **Observed:** `Duplicate CL -> Legacy empty 400 vs Rust 400 smuggling_duplicate_content_length; usize::MAX -> Rust 413 payload_too_large`

