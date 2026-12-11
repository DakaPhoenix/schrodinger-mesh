# Schrodinger Mesh Before-vs-After Live Proof Report

- **Generated:** `2026-12-11T21:26:55.000Z`
- **Platform / SIMD:** `windows-x86_64` / `x86_64-avx512`
- **Result:** `6/6` side-by-side proofs verified
- **Payload SHA-256:** `da4d09a486e7d3b1307ebd653bea1affad9ad7c68295d24f4621a8b52dd6b7f9`
- **Ed25519 + ML-DSA-65 Fingerprint:** `b02fcdf44410a56c175ee9c627a8372530c0319cccb02cad8220146938af4b4a`

## Proof Summary (`P1`-`P6`)

| Proof | Attack / Property | Legacy Node | Rust `schrodinger-node` | Status |
|---|---|---|---|---|
| `P1` | Payload DoS Cap (280 KB POST /validate-and-sign) | HTTP 200 | HTTP 413 (payload_too_large) | **PASS** |
| `P2` | HTTP Request Smuggling (CL+TE Desync & Chunked Framing) | TE+CL 400 (empty) / Chunked 200 | HTTP 400 (smuggling_te_cl_conflict) | **PASS** |
| `P3` | Constant-Time Verification Telemetry (50 Samples) | Health mean 1053 us (no CT asm) | 4.13 us, ratio 1.057x | **PASS** |
| `P4` | Post-Quantum Cryptography (FIPS 203 ML-KEM-768 + FIPS 204 ML-DSA-65) | Ed25519 only (no PQ) | ML-KEM-768 + ML-DSA-65 + Ed25519 | **PASS** |
| `P5` | Schrodinger Observer-Collapse Tarpit (POST /schrodinger/collapse) | HTTP 404 | HTTP 200 TARPIT_SEALED (271 us) | **PASS** |
| `P6` | Binary & Process Memory Footprint (Node Runtime vs Native Rust) | Node 99791176 B / RSS 70836224 B | Binary 1385472 B / RSS 6955008 B | **PASS** |

## Detailed Evidence

### P1: Payload DoS Cap (280 KB POST /validate-and-sign) (`CWE-400 / CWE-770`)
- **Delta:** Legacy accepted 286720 bytes with HTTP 200; Rust rejected pre-parse with HTTP 413 (payload_too_large)
- **Observed:** `280 KiB signed block POST -> Legacy HTTP 200 vs Rust HTTP 413 payload_too_large`

### P2: HTTP Request Smuggling (CL+TE Desync & Chunked Framing) (`CWE-444`)
- **Delta:** Legacy TE+CL returned empty bare HTTP 400 and accepted chunked HTTP 200; Rust deterministically rejected both with HTTP 400 (smuggling_te_cl_conflict, chunked_request_unsupported)
- **Observed:** `TE+CL -> Rust 400 smuggling_te_cl_conflict vs Legacy bare 400 (0B body); Chunked -> Legacy 200 vs Rust 400 chunked_request_unsupported`

### P3: Constant-Time Verification Telemetry (50 Samples) (`CWE-208`)
- **Delta:** Rust ct_eq_bytes inline asm barrier achieved 1.057x early/late variance ratio and 4.13 us per 500-call batch (< 1.5x and < 50 us)
- **Observed:** `50 paired samples: earlyMeanNs=4078, lateMeanNs=4198, ratio=1.057x, meanUs=4.13 us`

### P4: Post-Quantum Cryptography (FIPS 203 ML-KEM-768 + FIPS 204 ML-DSA-65) (`FIPS-203 / FIPS-204`)
- **Delta:** Legacy /pubkey exposes classical Ed25519 only; Rust exposes and signs with NIST ML-DSA-65 + Ed25519 and verifies ML-KEM-768 + X25519
- **Observed:** `Legacy pqAlgorithm=absent; Rust pqAlgorithm=ML-DSA-65 ed25519=true mldsa65=true mlkem768=true`

### P5: Schrodinger Observer-Collapse Tarpit (POST /schrodinger/collapse) (`CWE-294 / CWE-400`)
- **Delta:** Legacy returned HTTP 404 (no active trap); Rust collapsed probe to TARPIT_SEALED (kleene=-1) in 271 us (< 1000 us)
- **Observed:** `Legacy HTTP 404 vs Rust HTTP 200 TARPIT_SEALED in 271 us (Ed25519 receipt verified=true)`

### P6: Binary & Process Memory Footprint (Node Runtime vs Native Rust) (`RESOURCE-FOOTPRINT`)
- **Delta:** Rust binary 1385472 bytes vs Node binary 99791176 bytes; live RSS 6955008 bytes vs Node 70836224 bytes
- **Observed:** `rustBin=1385472B nodeBin=99791176B+script=17853B; rustRss=6955008B vs nodeRss=70836224B`

