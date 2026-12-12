# Schrodinger Mesh Before-vs-After Live Proof Report

- **Generated:** `2026-12-12T00:10:14.000Z`
- **Platform / SIMD:** `windows-x86_64` / `x86_64-avx512`
- **Result:** `12/12` side-by-side proofs verified
- **Payload SHA-256:** `5c94f20b19cec09515e9dcae7a00f715e2a55c8b6eaa93b53e759d1ca32057a9`
- **Ed25519 + ML-DSA-65 Fingerprint:** `25d94f6c98b3300ac168503edaf576deb1fe7e0c2c51d58da7c296b7c1c73d24`

## Proof Summary (`P1`-`P12`)

| Proof | Attack / Property | Legacy Node | Rust `schrodinger-node` | Status |
|---|---|---|---|---|
| `P1` | Payload DoS Cap (280 KB POST /validate-and-sign) | HTTP 200 | HTTP 413 (payload_too_large) | **PASS** |
| `P2` | HTTP Request Smuggling (CL+TE Desync & Chunked Framing) | TE+CL 400 (empty) / Chunked 200 | HTTP 400 (smuggling_te_cl_conflict) | **PASS** |
| `P3` | Constant-Time Verification Telemetry (50 Samples) | Health mean 1282 us (no CT asm) | 4.49 us, ratio 1.022x | **PASS** |
| `P4` | Post-Quantum Cryptography (FIPS 203 ML-KEM-768 + FIPS 204 ML-DSA-65) | Ed25519 only (no PQ) | ML-KEM-768 + ML-DSA-65 + Ed25519 | **PASS** |
| `P5` | Schrodinger Observer-Collapse Tarpit (POST /schrodinger/collapse) | HTTP 404 | HTTP 200 TARPIT_SEALED (185 us) | **PASS** |
| `P6` | Binary & Process Memory Footprint (Node Runtime vs Native Rust) | Node 99791176 B / RSS 72953856 B | Binary 911872 B / RSS 6725632 B | **PASS** |
| `P7` | Polynomial Regex Backtracking ReDoS (CWE-1333) | Repeating-dot payload (5202 B) -> Legacy HTTP 400 (45881 us) vs Rust HTTP 422 (1191 us) | Repeating-dot payload (5202 B) -> Legacy HTTP 400 (45881 us) vs Rust HTTP 422 (1191 us) | **PASS** |
| `P8` | Unbounded JSON Recursion Depth DoS (200 Levels) | 200-deep JSON -> Legacy error=missing_block_header (unbounded parse) vs Rust HTTP 400 invalid_json_body (689 us) | 200-deep JSON -> Legacy error=missing_block_header (unbounded parse) vs Rust HTTP 400 invalid_json_body (689 us) | **PASS** |
| `P9` | mailto: PII Filter Escape & 40 KiB Header Flood | mailto+__proto__ -> Rust HTTP 422 pii_or_secret_rejected; 40 KiB header -> Legacy 431 vs Rust HTTP 431 headers_too_large | mailto+__proto__ -> Rust HTTP 422 pii_or_secret_rejected; 40 KiB header -> Legacy 431 vs Rust HTTP 431 headers_too_large | **PASS** |
| `P10` | Duplicate Content-Length Smuggling & usize::MAX Overflow | Duplicate CL -> Legacy empty 400 vs Rust 400 smuggling_duplicate_content_length; usize::MAX -> Rust 413 payload_too_large | Duplicate CL -> Legacy empty 400 vs Rust 400 smuggling_duplicate_content_length; usize::MAX -> Rust 413 payload_too_large | **PASS** |
| `P11` | Slowloris Deadline (408), Method/Traversal Guards & Security Headers | TRACE->405, /../etc/passwd->400, Slowloris->408 in 5013ms, XFO+CSP=true | TRACE->405, /../etc/passwd->400, Slowloris->408 in 5013ms, XFO+CSP=true | **PASS** |
| `P12` | 50,000-Iteration Adversarial Parser Fuzz Marathon | 50000 fuzz iterations completed in 144674 us (29942 malformed rejected, panics=0) | 50000 fuzz iterations completed in 144674 us (29942 malformed rejected, panics=0) | **PASS** |

## Detailed Evidence

### P1: Payload DoS Cap (280 KB POST /validate-and-sign) (`CWE-400 / CWE-770`)
- **Delta:** Legacy accepted 286720 bytes with HTTP 200; Rust rejected pre-parse with HTTP 413 (payload_too_large)
- **Observed:** `280 KiB signed block POST -> Legacy HTTP 200 vs Rust HTTP 413 payload_too_large`

### P2: HTTP Request Smuggling (CL+TE Desync & Chunked Framing) (`CWE-444`)
- **Delta:** Legacy TE+CL returned empty bare HTTP 400 and accepted chunked HTTP 200; Rust deterministically rejected both with HTTP 400 (smuggling_te_cl_conflict, chunked_request_unsupported)
- **Observed:** `TE+CL -> Rust 400 smuggling_te_cl_conflict vs Legacy bare 400 (0B body); Chunked -> Legacy 200 vs Rust 400 chunked_request_unsupported`

### P3: Constant-Time Verification Telemetry (50 Samples) (`CWE-208`)
- **Delta:** Rust ct_eq_bytes inline asm barrier achieved 1.022x early/late variance ratio and 4.49 us per 500-call batch (< 1.5x and < 50 us)
- **Observed:** `50 paired samples: earlyMeanNs=4470, lateMeanNs=4514, ratio=1.022x, meanUs=4.49 us`

### P4: Post-Quantum Cryptography (FIPS 203 ML-KEM-768 + FIPS 204 ML-DSA-65) (`FIPS-203 / FIPS-204`)
- **Delta:** Legacy /pubkey exposes classical Ed25519 only; Rust exposes and signs with NIST ML-DSA-65 + Ed25519 and verifies ML-KEM-768 + X25519
- **Observed:** `Legacy pqAlgorithm=absent; Rust pqAlgorithm=ML-DSA-65 ed25519=true mldsa65=true mlkem768=true`

### P5: Schrodinger Observer-Collapse Tarpit (POST /schrodinger/collapse) (`CWE-294 / CWE-400`)
- **Delta:** Legacy returned HTTP 404 (no active trap); Rust collapsed probe to TARPIT_SEALED (kleene=-1) in 185 us (< 1000 us)
- **Observed:** `Legacy HTTP 404 vs Rust HTTP 200 TARPIT_SEALED in 185 us (Ed25519 receipt verified=true)`

### P6: Binary & Process Memory Footprint (Node Runtime vs Native Rust) (`RESOURCE-FOOTPRINT`)
- **Delta:** Rust binary 911872 bytes vs Node binary 99791176 bytes; live RSS 6725632 bytes vs Node 72953856 bytes
- **Observed:** `rustBin=911872B nodeBin=99791176B+script=17889B; rustRss=6725632B vs nodeRss=72953856B`

### P7: Polynomial Regex Backtracking ReDoS (CWE-1333) (`CWE-1333`)
- **Delta:** Legacy EMAIL_RE regex scan took 45881 us vs Rust linear byte scan 1191 us on adversarial 5202-byte repeating-dot payload
- **Observed:** `Repeating-dot payload (5202 B) -> Legacy HTTP 400 (45881 us) vs Rust HTTP 422 (1191 us)`

### P8: Unbounded JSON Recursion Depth DoS (200 Levels) (`CWE-674`)
- **Delta:** Legacy parsed/recursed all 200 nested arrays without limit (missing_block_header); Rust halted deterministically at parser depth limit 128 with HTTP 400 (invalid_json_body)
- **Observed:** `200-deep JSON -> Legacy error=missing_block_header (unbounded parse) vs Rust HTTP 400 invalid_json_body (689 us)`

### P9: mailto: PII Filter Escape & 40 KiB Header Flood (`CWE-431 / CWE-200`)
- **Delta:** Rust blocked __proto__+mailto: payload with HTTP 422 (pii_or_secret_rejected) and capped 40 KiB header flood with HTTP 431 (headers_too_large @ 32 KiB cap)
- **Observed:** `mailto+__proto__ -> Rust HTTP 422 pii_or_secret_rejected; 40 KiB header -> Legacy 431 vs Rust HTTP 431 headers_too_large`

### P10: Duplicate Content-Length Smuggling & usize::MAX Overflow (`CWE-190 / CWE-444`)
- **Delta:** Legacy returned empty bare HTTP 400 on duplicate CL; Rust rejected duplicate CL with HTTP 400 (smuggling_duplicate_content_length) and usize::MAX with HTTP 413 (payload_too_large)
- **Observed:** `Duplicate CL -> Legacy empty 400 vs Rust 400 smuggling_duplicate_content_length; usize::MAX -> Rust 413 payload_too_large`

### P11: Slowloris Deadline (408), Method/Traversal Guards & Security Headers (`CWE-400 / CWE-22 / CWE-693`)
- **Delta:** Legacy lacks X-Frame-Options/CSP; Rust enforced 5s Slowloris deadline (HTTP 408 in 5013ms), blocked TRACE (405), traversal (400), and strict headers
- **Observed:** `TRACE->405, /../etc/passwd->400, Slowloris->408 in 5013ms, XFO+CSP=true`

### P12: 50,000-Iteration Adversarial Parser Fuzz Marathon (`CWE-20 / CWE-120`)
- **Delta:** Rust parsed/rejected 50000 mutated adversarial JSON/UTF-8 inputs (29942 malformed caught) in 144674 us with 0 panics
- **Observed:** `50000 fuzz iterations completed in 144674 us (29942 malformed rejected, panics=0)`

