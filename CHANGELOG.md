# Changelog

All notable changes to `schrodinger-mesh` are documented in this file.

## [1.0.0] - 2026-12-11

### Added
- `crates/before-after-proof`: Automated side-by-side localhost exploit proof harness (`P1`-`P6`) comparing legacy Node `validator-server.mjs` against `schrodinger-node`, emitting Ed25519 + ML-DSA-65 signed `before-after.json` and `before-after-report.md`.
- `crates/pq-crypto`, `crates/radix-kernel`, `crates/schrodinger-node`, `crates/redteam-36`, `crates/arena-wasm`: Core post-quantum BFT, constant-time primitives, hardened validator node, 36-check audit suite, and `20.8 KB` WASM verifier.
- `web-arena/`: CSP-compliant (`zero` inline `<script>` tags) live Arena dashboard rendering `P1`-`P6`, `36/36` BFT quorum status, and the 31-entry CVE/Beeper issue closure matrix (`beeper-closure.json`).
- `BEEPER-VULN-CLOSURE-MATRIX.md` and `submissions/`: External dossiers for NLnet NGI0, Sovereign Tech Agency, Beeper engineering/partnerships, and reproducible security audits.
- `tools/secret-scrub-check.ps1`, dual `MIT` / `Apache-2.0` licensing, `SECURITY.md`, `.env.example`, and `README.md`.
