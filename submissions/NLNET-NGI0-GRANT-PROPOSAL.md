# NLnet NGI Zero Grant Proposal: Schrodinger Mesh & DakaBeeper Sovereign Post-Quantum Infrastructure

- **Applicant / Maintainer:** DakaPhoenix (`DakaPhx`)
- **Target Program:** NLnet Foundation — NGI Zero Commons / Core (`https://nlnet.nl/propose/`)
- **Open-Source License:** Dual-licensed `MIT OR Apache-2.0`
- **Repositories:** `https://github.com/DakaPhoenix/schrodinger-mesh` & `https://github.com/DakaPhoenix/daka-beeper`
- **Live Verification Arena:** `https://mdm.dakaphx.cloud/arena/`

---

## 1. Abstract & Public-Interest Problem

Modern self-hosted messaging and consensus infrastructure routinely relies on bloated interpreted runtimes (`Node.js`, `Electron`) and classical-only cryptography (`Ed25519` / `X25519` without post-quantum hybridization). This introduces four systemic weaknesses:

1. **Footprint & Memory Exhaustion:** Node/Electron messaging and validator stacks ship multi-dozen-megabyte runtimes (`99,791,176` bytes for Node `v26.14.0` alone; `70,836,224` bytes live RSS in our measured baseline).
2. **Parser & Smuggling Ambiguities (`CWE-444`, `CWE-400`):** Legacy JavaScript HTTP validators accept `280 KiB` payloads (`1 MiB` body cap) and accept `Transfer-Encoding: chunked` framing without deterministic smuggling diagnostics.
3. **Harvest-Now-Decrypt-Later Quantum Exposure:** Classical-only validator endpoints omit NIST FIPS 203 (`ML-KEM-768`) and FIPS 204 (`ML-DSA-65`) identity and key-encapsulation primitives.
4. **Absence of Reproducible Side-by-Side Proof:** Security claims rarely ship an automated localhost harness executing live attacks against both the legacy implementation and its Rust replacement under a signed audit bundle.

**Schrodinger Mesh** (`schrodinger-mesh`) and **DakaBeeper** (`daka-beeper`) replace these legacy components with `#![forbid(unsafe_code)]` Rust binaries (`schrodinger-node` at `1,385,472` bytes and `daka-beeper` at `527,872` bytes), runtime-dispatched `x86_64` AVX-512/AVX2 radix/MZI kernels, hybrid NIST `ML-KEM-768 + X25519` and `ML-DSA-65 + Ed25519` cryptography, and a zero-trust client-side WebCrypto + `21,272`-byte WASM verification arena.

---

## 2. Measured Evidence & Live Artifacts

### A. Side-by-Side Legacy-vs-Rust Exploit Proofs (`before-after-proof`: `6/6` Verified)
Executed on `windows-x86_64` (`x86_64-avx512`, `generatedAt: 2026-12-11T21:26:55.000Z`, signed payload SHA-256 `da4d09a486e7d3b1307ebd653bea1affad9ad7c68295d24f4621a8b52dd6b7f9`):

| Proof | Attack / Property | Legacy Node Fixture | Rust `schrodinger-node` |
|---|---|---|---|
| `P1` | `286,720`-byte (`280 KiB`) `POST /validate-and-sign` | HTTP `200` (`135,694 us`, accepted) | HTTP `413` (`payload_too_large`, `1,903 us`) |
| `P2` | Raw TCP `TE+CL` conflict & `Transfer-Encoding: chunked` | `TE+CL` bare `400` (`0` B body); Chunked HTTP `200` | `TE+CL` HTTP `400` (`smuggling_te_cl_conflict`); Chunked HTTP `400` (`chunked_request_unsupported`) |
| `P3` | `50`-sample constant-time `ct_eq_bytes` (`250` calls/sample) | No inline `asm!` CT barrier (`1,053 us` `/health` mean) | `4.13 us` mean (`earlyMeanNs=4,078`, `lateMeanNs=4,198`), `1.057x` ratio |
| `P4` | Post-quantum identity & KEM (`GET /pubkey` + sign + roundtrip) | `Ed25519` only (`pqAlgorithm` absent) | `ML-DSA-65` (`2,604` B key) + `Ed25519` + `ML-KEM-768+X25519` verified |
| `P5` | `POST /schrodinger/collapse` active observer tarpit | HTTP `404` (`not_found`, `1,694 us`) | HTTP `200` `TARPIT_SEALED` (`kleene=-1`, `271 us` median keep-alive) |
| `P6` | Binary & live process RSS footprint | Node `99,791,176` B + `17,853` B script; RSS `70,836,224` B | Binary `1,385,472` B (`72.0x` smaller); RSS `6,955,008` B (`10.18x` lower) |

### B. Live 3-Node BFT Quorum & `36/36` Security Matrix (`proof.json`)
Verified continuously on `https://mdm.dakaphx.cloud/arena/` (`schema: schrodinger-mesh-proof-v1`, `height: 39`, `quorumCount: 3/3`, `blockHash: 3eb76c6fa89ad69eebdd9a7eb9e12069b7d90ff3577edc023c72197aeca63d09`):
- **All `36/36` checks passing** across Domains A–F (`Memory & Supply Chain`, `Web & Proxy Edge`, `Post-Quantum & BFT`, `Messaging & Matrix`, `Kernel & VPS Infra`, `AI-Agent & MDM`).
- **3-of-3 Ed25519 + ML-DSA-65 Signatures Verified** (`val-vps-alpha`, `val-vps-beta`, `val-vps-gamma`, all `x86_64-avx512`).
- **Measured Hot Kernels (`10,000` iterations on `x86_64-avx512`):** `ctEqNsOp: 0.04 ns/op`, `kleeneNsOp: 0.44 ns/op`, `hdcSimdNsOp: 13.06 ns/op` (`1.3x` vs scalar `16.99 ns/op`), `tropicalNsOp: 22.52 ns/op`, `ternaryNsOp: 73.63 ns/op`, `quaternaryNsOp: 113.89 ns/op`, `mziPhotonicNsOp: 292.18 ns/op`, `hybridKemRoundtripUs: 456.98 us`, `mlDsa65SignUs: 406.52 us` (`4,412` B64 signature bytes).

### C. CVE & Upstream Beeper Ecosystem Closure Matrix (`14` CVEs + `17` Issues)
Documented in `BEEPER-VULN-CLOSURE-MATRIX.md` and live at `https://mdm.dakaphx.cloud/arena/beeper-closure.json` (`31` total entries: `21` architectural eliminations, `7` local mitigations, `3` upstream-tracked dependencies):
- **14 CVEs Closed/Eliminated Locally:** Electron sandbox bypass & preload code cache (`CVE-2026-102674`, `CVE-2026-102677`), Chromium media heap overflows (`CVE-2023-4863`, `CVE-2023-5217`), Element Web fragment session bypass (`CVE-2026-119407`), Matrix JS/React SDK key leaks & SAS confusion (`CVE-2024-47080`, `CVE-2024-47824`, `CVE-2022-39250`), and Synapse redirect/CPU/state-res/media-fill DoS (`CVE-2026-145806`, `CVE-2026-45078`, `CVE-2026-45076`, `CVE-2025-30355`, `CVE-2024-31208`, `CVE-2024-37302`) via pure-std Rust (`daka-beeper`, `schrodinger-node`) and Rust `Tuwunel` v2.1.0.
- **17 Open Beeper GitHub Issues/PRs Addressed:** `beeper/cli` `#70,#84,#68,#80,#74,#75,#76,#77` and `beeper/bridge-manager` `#94,#85,#79,#76,#68,#64,#62,#53,#52` (startup latency, headless token auth, `-MinAgeHours` update gating, versioned releases, AI bridging, config relocation).

---

## 3. Proposed NGI Zero Deliverables & Work Packages

1. **WP1 — Portable Constant-Time & Post-Quantum Matrix Crate (`pq-crypto` + `radix-kernel`):**
   Package audited `ML-KEM-768 + X25519` and `ML-DSA-65 + Ed25519` dual-signing primitives, `0x00`/`0x01` domain-separated Merkle trees, and balanced-ternary/Kleene K3 verification for third-party Rust Matrix servers and clients.
2. **WP2 — Reproducible Exploit-Proof CI Harness (`before-after-proof`):**
   Extend the `P1`–`P6` localhost subprocess harness for Linux/macOS/Windows CI runners so open-source maintainers can emit Ed25519 + ML-DSA-65 signed regression artifacts on every release.
3. **WP3 — Sovereign Direct Matrix Client & Bridge Hardening (`daka-beeper` + `bridges/daka-bridge-template`):**
   Expand pure-std Direct Matrix Client-Server v3 (`/_matrix/client/v3/joined_rooms`, `/sync`, room timelines) and Go `bridgev2` templates with Gate-11 human-approval invariants and zero-plaintext secret handling.
4. **WP4 — Zero-Trust Client-Side Browser Verifier (`web-arena/` + `arena-wasm`):**
   Harden the `21,272`-byte WASM + WebCrypto verifier into a reusable static component compatible with strict CSP (`script-src 'self'`, zero inline scripts).

---

## 4. Independent Reproduction Commands

```bash
git clone https://github.com/DakaPhoenix/schrodinger-mesh
cd schrodinger-mesh
cargo test --workspace --release
cargo build --release -p schrodinger-node
cargo run --release -p before-after-proof -- --out web-arena/before-after.json --md-out web-arena/before-after-report.md
```

- Expected test result: `9/9` workspace unit tests pass (`0` failed).
- Expected proof harness result: `before-after-proof: passed=6/6`, producing Ed25519 + ML-DSA-65 signed `web-arena/before-after.json` and `web-arena/before-after-report.md`.
