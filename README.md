# Schrodinger Mesh (`schrodinger-mesh`)

Post-Quantum Byzantine-Fault-Tolerant Validator Mesh, Constant-Time Radix Kernel, Automated Before-vs-After Live Exploit Proof Engine, and 36-Check Security Verification Suite.

Live Proof Arena: https://mdm.dakaphx.cloud/arena/
Live Risk & Exploit Dossier Theater: https://risk.dakaphx.cloud/

## Workspace Crates

- `web-risk/`: Dramatic public security theater, live interactive Before-vs-After replay (`P1`-`P6`), 22+ hoverable forensic keywords with primary CVE/CWE citations, real-world breach Hall of Infamy, complete `14` CVE + `17` Beeper issue closure table, and measured Past-vs-Present benchmarks (`https://risk.dakaphx.cloud/`).
- `crates/radix-kernel`: Balanced ternary, quaternary Morton QuadKeys, Kleene 3-valued logic, Photonic MZI coherence checks, and constant-time primitives (`ct_eq_bytes`).
- `crates/pq-crypto`: Hybrid post-quantum cryptography (`ML-KEM-768 + X25519`, `ML-DSA-65 + Ed25519` per NIST FIPS 203/204).
- `crates/schrodinger-node`: Hardened Rust validator server (`1,385,472` bytes release binary) enforcing `256 KiB` pre-parse body limits, `CL+TE` HTTP smuggling rejection (`400`), PII/PEM secret guards (`422`), and `/schrodinger/collapse` observer-collapse tarpit.
- `crates/before-after-proof`: Isolated localhost subprocess harness spawning legacy Node (`fixtures/legacy-validator.mjs`) side-by-side against `schrodinger-node` across 6 proofs (`P1`-`P6`), emitting Ed25519 + ML-DSA-65 signed `before-after.json` and `before-after-report.md`.
- `crates/redteam-36`: Automated 36-check security suite spanning memory safety, web/proxy edge, post-quantum BFT, Matrix/Beeper Gate-11 isolation, container/kernel defenses, and AI agent controls.
- `crates/arena-wasm`: Compact (`20.8 KB`) WebAssembly verifier module for the browser Arena UI.
- `ebpf/schrodinger-xdp` & `deploy/`: XDP packet filter scaffold, Cilium Tetragon tracing policy, hardened `64 MB` read-only validator container stack, and disposable public honeypot kit.
- `submissions/` & `BEEPER-VULN-CLOSURE-MATRIX.md`: External grant/audit dossiers (`NLnet NGI0`, `Sovereign Tech Agency`, `Beeper`, `Reproducible Security Audit`) and 31-entry CVE/issue closure matrix (`14` CVEs + `17` Beeper issues).

## Quick Start

### Prerequisites
- Rust toolchain (`rustc` / `cargo` 1.85+, edition 2024)
- Node.js 20+ (used by `before-after-proof` to spawn `fixtures/legacy-validator.mjs` on loopback)
- PowerShell 5.1+ (Windows scrub gate script)

### Build and Test

```powershell
cargo test --workspace --release
cargo build --workspace --release
```

### Run Live Before-vs-After Exploit Comparison (`P1`-`P6`)

Executes strictly against ephemeral loopback (`127.0.0.1`) processes with `5s` timeouts and RAII cleanup:

```powershell
cargo run --release -p before-after-proof -- --out web-arena/before-after.json --md-out web-arena/before-after-report.md
```

Verify the 6 proof outcomes (`P1` 280 KB DoS rejection `413` vs `200`, `P2` CL+TE smuggling `400`, `P3` constant-time `ct_eq_bytes` mean `4.13 us` / `1.057x` variance, `P4` ML-KEM-768 + ML-DSA-65 keys, `P5` `/schrodinger/collapse` `271 us` vs `404`, `P6` `1.32 MiB` static binary vs Node runtime) in `web-arena/before-after-report.md`.

### Run Release Privacy Scrub Check

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\tools\secret-scrub-check.ps1
```

## License

Dual-licensed under either:

- [MIT License](LICENSE-MIT)
- [Apache License, Version 2.0](LICENSE-APACHE)

at your option.
