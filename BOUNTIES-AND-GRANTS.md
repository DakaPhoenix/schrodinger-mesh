# Beeper, Matrix, Post-Quantum & Security Bounties, Grants & Proof Dossier

**Updated:** 2026-12-11 PT  
**Live Proof Arena:** https://mdm.dakaphx.cloud/arena/  
**Repositories:** `DakaPhoenix/daka-beeper` & `DakaPhoenix/schrodinger-mesh`

---

## 1. Real Measured Comparison (Rust vs Electron / Node.js)

| Metric | Legacy Stack (Electron / Node.js) | DakaPhx Rust Stack | Measured Improvement |
|---|---|---|---|
| **Local Beeper Client Size** | `550.63 MB` (`%LOCALAPPDATA%\Programs\BeeperTexts`) | **`515.5 KiB`** (`daka-beeper.exe`) | **~1,093x smaller** |
| **Validator Node Binary Size** | `node:22-alpine` + JS runtime | **`1.32 MB`** (`schrodinger-node` static LTO + AVX-512) | Single native binary |
| **Validator Container RAM Cap** | `128 MB` per container | **`64 MB`** (`read_only: true`, `cap_drop: ALL`, `uid=10001`) | **50% memory reduction** |
| **Beeper Loopback API Latency** | ~483 ms Node CLI startup | **`2.9 ms`** (`daka-beeper.exe status-json`) | **~166x faster** |
| **In-Browser WASM Verifier** | Heavy JS bundles | **`20.8 KB`** (`arena_wasm.wasm`) | Zero external deps |
| **Quantum Resistance** | Classical Ed25519 only | **Hybrid `ML-KEM-768 + X25519` & `ML-DSA-65 + Ed25519`** | NIST FIPS 203/204 |

---

## 2. Where to Submit Your Software vs. Where to Submit Vulnerability Reports

> **Important Distinction:** Security bug bounties (HackerOne / Bugcrowd / Immunefi) **only pay for reproducible vulnerabilities inside the vendor's own live in-scope infrastructure or apps** — submitting an architectural rewrite or self-hosted alternative to a bug-bounty inbox gets auto-closed as Out-of-Scope/Informative. To monetize and fund the software itself, submit to **Grants, Partnerships, and Enterprise Pilots** below; use **Bug Bounty links** only when reporting verified flaws found in an organization's own live assets.

### A. Grants, Open-Source Funding & Partnerships (For Submitting This Rust Software)
1. **NLnet Foundation / NGI Zero Grants (€5,000 – €50,000):**
   - URL: https://nlnet.nl/propose/
   - Fit: Directly funds independent open-source Rust implementations of **Matrix, Post-Quantum cryptography, decentralized messaging, and privacy/security infrastructure** (rolling bi-monthly deadlines).
2. **Sovereign Tech Agency (Open Source Security Infrastructure):**
   - URL: https://www.sovereign.tech/
   - Fit: Funds resilient core open-source messaging, Rust security replacements, and cryptographic verification tooling.
3. **Beeper / Automattic Open-Source Ecosystem & Partnerships:**
   - GitHub Org: https://github.com/beeper
   - Partnerships Email: `partnerships@beeper.com`
   - Note: Beeper's previous external `$50k` `bridgev2` cash bounties (`WeChat`, `Snapchat`, `Teams`, `Viber`, `LINE`, `Dating`) closed when Beeper brought priority bridges in-house, though `beeper/bridge-manager` (`bbctl`), `beeper/desktop-api-go`, `beeper/cli`, and `beeper/line` remain open source.

### B. Official Security Bug Bounty & Disclosure Programs (For Reporting In-Scope Vulnerabilities)
1. **Beeper / Automattic Bug Bounty (HackerOne):**
   - URL: https://hackerone.com/automattic
   - Scope: Official Beeper web services, infrastructure, and official Beeper apps (Beeper was folded into Automattic's HackerOne scope after acquisition). Requires testing strictly on your own test accounts under HackerOne policy.
2. **Matrix.org Security Disclosure (Hall of Fame VDP, non-monetary):**
   - URL: https://matrix.org/security-disclosure-policy/
   - Contact: `security@matrix.org` (Element VDP: `security@element.io`)
3. **Web3 / BFT Consensus & Cryptography Bounties (Immunefi):**
   - URL: https://immunefi.com/bug-bounty/
4. **Broad Program Directories:**
   - HackerOne Directory: https://hackerone.com/directory/programs
   - Bugcrowd Engagements: https://bugcrowd.com/engagements
   - Google VRP (Cloud / Chrome / Android / AI): https://bughunters.google.com/

---

## 3. All 36 Closed Attack Classes (Verified Live on `https://mdm.dakaphx.cloud/arena/`)

- **Domain A (`B01`–`B06`):** Memory Safety (`CWE-119/787`, `CWE-416/415`, `CWE-362`, `CWE-190`), Prototype Pollution/npm Hijack (`CWE-1321/1104`), Binary Supply-Chain Pinning (`CWE-494`).
- **Domain B (`B07`–`B12`):** CSRF (`CWE-352`), SSRF (`CWE-918`), HTTP Request Smuggling (`CWE-444`), SQL/Cmd Injection (`CWE-89/78`), XSS/Clickjacking/MIME (`CWE-79/1021`), IDOR/Mass Assignment (`CWE-639/915`).
- **Domain C (`B13`–`B18`):** Harvest-Now-Decrypt-Later Quantum Exposure (`FIPS 203/204`), Timing Side-Channels (`CWE-208`), Replay/Nonce Reuse (`CWE-294`), Byzantine BFT Equivocation, Secret/PII Key Leaks (`CWE-798/532`), Privilege Escalation/Self-Approval (`CWE-269/863`).
- **Domain D (`B19`–`B24`):** Gate-11 External Send Hijack, Loopback Exposure, PII/Metadata Leakage (`CWE-359`), Matrix Open Registration (`CWE-287`), Bridge Token Spoofing (`CWE-345`), Cross-Tenant Confusion (`Morton QuadKey`).
- **Domain E (`B25`–`B30`):** Container Escape (`CWE-250`), Syscall/Exec Abuse (`Tetragon + Aya XDP`), DNS Tunneling (`CWE-350`), TLS/MITM Downgrade (`CWE-295`), Recon/Volumetric DoS (`CWE-400` + Schrödinger Collapse), Mesh Lateral Movement (`CWE-284`).
- **Domain F (`B31`–`B36`):** Indirect Prompt Injection (`OWASP LLM01`), MCP Secret Exfiltration, Unverified Agent Deploys, Silent Fleet Drift (`256-trit HDC + MZI`), Covert MDM Surveillance, Audit Log Repudiation (`CWE-778`).
