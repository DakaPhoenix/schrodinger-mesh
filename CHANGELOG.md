# Changelog

All notable changes to `schrodinger-mesh` are documented in this file.

## [1.0.1] - 2026-12-11

### Added
- `web-risk/`: Interactive 5-act Risk Dossier & Reproducible Exploit Theater (`https://risk.dakaphx.cloud/`) featuring live `P1`-`P6` attack replay, 22 hoverable forensic glossary tooltips with primary CVE/CWE citations (BLASTPASS `CVE-2023-4863`, Electron `CVE-2026-102674`/`102677`, Element `CVE-2026-119407`, Synapse `CVE-2025-30355`, `matrix-js-sdk` `CVE-2022-39250`, Cloudflare ReDoS, PortSwigger HTTP Desync), live 60s quorum telemetry, 31-entry closure filter, and measured Past-vs-Present comparison.

## [1.0.0] - 2026-12-11

### Added
- `crates/before-after-proof`: Automated side-by-side localhost exploit proof harness (`P1`-`P6`) comparing legacy Node `validator-server.mjs` against `schrodinger-node`, emitting Ed25519 + ML-DSA-65 signed `before-after.json` and `before-after-report.md`.
- `crates/pq-crypto`, `crates/radix-kernel`, `crates/schrodinger-node`, `crates/redteam-36`, `crates/arena-wasm`: Core post-quantum BFT, constant-time primitives, hardened validator node, 36-check audit suite, and `20.8 KB` WASM verifier.
- `web-arena/`: CSP-compliant (`zero` inline `<script>` tags) live Arena dashboard rendering `P1`-`P6`, `36/36` BFT quorum status, and the 31-entry CVE/Beeper issue closure matrix (`beeper-closure.json`).
- `BEEPER-VULN-CLOSURE-MATRIX.md` and `submissions/`: External dossiers for NLnet NGI0, Sovereign Tech Agency, Beeper engineering/partnerships, and reproducible security audits.
- `tools/secret-scrub-check.ps1`, dual `MIT` / `Apache-2.0` licensing, `SECURITY.md`, `.env.example`, and `README.md`.
