# Reproducible Security Audit Report: Schrodinger Mesh v1.0.0 (`P1`-`P6` & `36/36`)

- **Audit Target:** `DakaPhoenix/schrodinger-mesh` (`v1.0.0`)
- **Report Timestamp:** `2026-12-11T21:26:55.000Z` (`before-after.json`) / `2026-12-11T21:20:36.000Z` (`proof.json`)
- **Host Architecture & SIMD:** `windows-x86_64` / `x86_64-avx512`
- **Signed Proof Arena:** `https://mdm.dakaphx.cloud/arena/`

---

## 1. Scope & Methodology

This report records exact, independently reproducible verification outputs from two automated Rust harnesses in `schrodinger-mesh`:

1. **`before-after-proof` (`crates/before-after-proof`):** Spawns isolated ephemeral loopback instances of legacy Node.js `validator-server.mjs` (Node `v26.14.0`) and Rust `schrodinger-node` in RAII-guarded temporary directories with `5s` timeouts, executes 6 side-by-side tests (`P1`–`P6`), and emits an Ed25519 + ML-DSA-65 signed JSON bundle (`web-arena/before-after.json`) and Markdown report (`web-arena/before-after-report.md`).
2. **`redteam-36` (`crates/redteam-36`):** Executes 36 security and cryptographic checks (`B01`–`B36`) against the live 3-node Tailnet BFT quorum (`val-vps-alpha`, `val-vps-beta`, `val-vps-gamma`), anchors leaves into a `0x00`/`0x01` domain-separated Merkle tree, and verifies 3-of-3 Ed25519 + ML-DSA-65 signatures (`web-arena/proof.json`).

All tests target strictly workspace-owned localhost processes or owned validator endpoints.

---

## 2. Observed Unit & Workspace Test Results

Command: `cargo test --workspace --release`

| Crate | Tests Run | Passed | Failed |
|---|---:|---:|---:|
| `before-after-proof` | 3 | 3 | 0 |
| `pq-crypto` | 2 | 2 | 0 |
| `radix-kernel` | 4 | 4 | 0 |
| `arena-wasm` | 0 | 0 | 0 |
| `redteam-36` | 0 | 0 | 0 |
| `schrodinger-node` | 0 | 0 | 0 |
| **Total** | **9** | **9** | **0** |

---

## 3. Observed Side-by-Side Exploit Proof Results (`P1`–`P6`)

- **Payload SHA-256:** `da4d09a486e7d3b1307ebd653bea1affad9ad7c68295d24f4621a8b52dd6b7f9`
- **Signer Fingerprint (Ed25519 SPKI SHA-256):** `b02fcdf44410a56c175ee9c627a8372530c0319cccb02cad8220146938af4b4a`
- **WebCrypto Ed25519 Signature Verification:** `shaMatch: true`, `ed25519Ok: true`, `passed: 6/6`

| ID | CWE / Standard | Legacy Node (`validator-server.mjs`) | Hardened Rust (`schrodinger-node`) | Status |
|---|---|---|---|---|
| `P1` | `CWE-400 / CWE-770` | `286,720` B POST `/validate-and-sign` -> HTTP `200` (`135,694 us`, `accepted: true`) | HTTP `413` (`error: "payload_too_large"`, `1,903 us`) | **PASS** |
| `P2` | `CWE-444` | `TE+CL` -> bare HTTP `400` (`0` B body, `teClStructuredError: false`, `1,651 us`); Chunked POST -> HTTP `200` | `TE+CL` -> HTTP `400` (`smuggling_te_cl_conflict`, `971 us`); Chunked POST -> HTTP `400` (`chunked_request_unsupported`) | **PASS** |
| `P3` | `CWE-208` | `50` `/health` probes: min `717 us`, mean `1,053 us`, max `1,950 us` (`constantTimeBarrier: false`) | `50` paired `250`-call `ct_eq_bytes` batches: `earlyMeanNs=4,078`, `lateMeanNs=4,198`, `earlyMedianNs=3,500`, `lateMedianNs=3,700`, mean `4.13 us`, ratio `1.057x` | **PASS** |
| `P4` | `FIPS-203 / FIPS-204` | `GET /pubkey` HTTP `200`, `algorithm: "Ed25519"`, `hasPqAlgorithm: false` | `GET /pubkey` HTTP `200`, `pqAlgorithm: "ML-DSA-65"` (`2,604` B64 key), `ed25519Verified: true`, `mlDsa65Verified: true`, `mlKem768RoundtripOk: true` | **PASS** |
| `P5` | `CWE-294 / CWE-400` | `POST /schrodinger/collapse` -> HTTP `404` (`not_found`, `1,694 us`) | HTTP `200` (`state: "TARPIT_SEALED"`, `kleene: -1`, `sigVerified: true`, `271 us` median keep-alive) | **PASS** |
| `P6` | `RESOURCE-FOOTPRINT` | Node binary `99,791,176` B + script `17,853` B; live RSS `70,836,224` B | Rust binary `1,385,472` B; live RSS `6,955,008` B | **PASS** |

---

## 4. Observed `36/36` BFT Quorum & Kernel Benchmarks (`proof.json`)

- **Schema:** `schrodinger-mesh-proof-v1`
- **Chain Height:** `39` (`quorumCount: 3/3`, `quorumRequired: 2`, `quorumReached: true`)
- **Block Hash:** `3eb76c6fa89ad69eebdd9a7eb9e12069b7d90ff3577edc023c72197aeca63d09`
- **Merkle Root:** `e8de4c05ac0f8582495495560be62fcb14623879ae3650a7ee07966922614413`
- **Validators (`3/3` Ed25519 + ML-DSA-65 Verified):** `val-vps-alpha` (`39` blocks, `113` tarpits), `val-vps-beta` (`39` blocks, `0` tarpits), `val-vps-gamma` (`39` blocks, `0` tarpits); all `simdTier: x86_64-avx512`.
- **Checks Passed (`36/36`):**
  - Domain A (`B01`–`B06`): Memory bounds, UAF/double-free, race freedom, checked radix packing, Rust engine verification, SPKI fingerprint pinning.
  - Domain B (`B07`–`B12`): CSRF/static edge, SSRF parser guard, `CWE-444` smuggling rejection, injection rejection, strict CSP/`nosniff`, `256 KiB` cap (`413`).
  - Domain C (`B13`–`B18`): `ML-KEM-768 + X25519` & `ML-DSA-65 + Ed25519`, inline `asm!` `ct_eq_bytes`, replay collapse (`-1`), equivocation (`409`), PEM leak (`422`), Kleene K3 defer gate.
  - Domain D (`B19`–`B24`): Gate-11 `Q3HumanGate11`, loopback binding, email PII guard (`422`), Tuwunel closed registration, bridge secret isolation, Morton QuadKey partitioning.
  - Domain E (`B25`–`B30`): Read-only/zero-cap container hardening, Tetragon + Aya XDP monitoring, PQ DNS, TLS 1.2/1.3 + Origin CA pin, `/schrodinger/collapse` tarpit, Tailnet-only validators.
  - Domain F (`B31`–`B36`): MZI prompt-injection collapse, MCP group firewall, staged hash deploy gate, `256`-trit HDC drift detection, consent-first policy, `2-of-3` Merkle ledger.
- **Hot Kernel Benchmarks (`10,000` iterations):** `ctEqNsOp: 0.04 ns/op`, `kleeneNsOp: 0.44 ns/op`, `hdcSimdNsOp: 13.06 ns/op` (`1.3x` vs scalar `16.99 ns/op`), `tropicalNsOp: 22.52 ns/op`, `ternaryNsOp: 73.63 ns/op`, `quaternaryNsOp: 113.89 ns/op`, `mziPhotonicNsOp: 292.18 ns/op`, `hybridKemRoundtripUs: 456.98 us`, `mlDsa65SignUs: 406.52 us` (`4,412` B64 bytes).

---

## 5. Beeper & Matrix CVE / Issue Closure Matrix (`14` CVEs + `17` Issues)

Verified against `BEEPER-VULN-CLOSURE-MATRIX.md` and `https://mdm.dakaphx.cloud/arena/beeper-closure.json` (`31` total entries: `21` architectural eliminations, `7` local mitigations, `3` upstream-tracked dependencies):
- **14 CVEs:** `CVE-2026-102674`, `CVE-2026-102677` (Electron sandbox/preload), `CVE-2026-119407` (Element Web fragment session bypass), `CVE-2026-145806`, `CVE-2026-45078`, `CVE-2026-45076`, `CVE-2025-30355`, `CVE-2024-31208`, `CVE-2024-37302` (Matrix Synapse redirect/CPU/federation/state-res/media-fill), `CVE-2024-47080`, `CVE-2024-47824`, `CVE-2022-39250` (`matrix-js-sdk` / `matrix-react-sdk` key leaks & SAS confusion), `CVE-2023-4863` (`libwebp`), and `CVE-2023-5217` (`libvpx`).
- **17 Open Beeper Issues/PRs:** `beeper/cli#70,#84,#68,#80,#74,#75,#76,#77` and `beeper/bridge-manager#94,#85,#79,#76,#68,#64,#62,#53,#52` (covering startup latency, headless OAuth/token read-only sync, `-MinAgeHours`, versioned releases, AI bridge lanes, and config path env configurability).

---

## 6. Observed Artifact Inventory & Reproduction

| Artifact | Observed Size (Bytes) |
|---|---:|
| `target/release/schrodinger-node.exe` | `1,385,472` |
| `target/release/before-after-proof.exe` | `1,028,608` |
| `target/release/redteam-36.exe` | `828,416` |
| `web-arena/arena_wasm.wasm` | `21,272` |
| `web-arena/before-after.json` | `12,988` |
| `web-arena/beeper-closure.json` | `11,362` |

Reproduction:
```bash
cargo test --workspace --release
cargo build --release -p schrodinger-node
cargo run --release -p before-after-proof -- --out web-arena/before-after.json --md-out web-arena/before-after-report.md
```
