# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `1.0.x` (`schrodinger-mesh`) | Yes |

## Security Architecture

- **Memory Safety & Constant-Time Cryptography:** `#![forbid(unsafe_code)]` across workspace crates; hybrid FIPS 203 `ML-KEM-768 + X25519`, FIPS 204 `ML-DSA-65 + Ed25519`, and constant-time equality barriers (`CWE-208`).
- **Pre-Parse HTTP Hardening:** `schrodinger-node` enforces `5s` Slowloris deadlines (`408`), `128`-slot bounded queue (`503`), `32 KiB` / `64` header caps (`431`), `256 KiB` body cap (`413`), strict traversal/method checks (`400`/`405`), TE+CL / duplicate-CL smuggling rejection (`400`), and strict CSP/XFO headers.
- **Zero-PII Scanner:** Linear $O(n)$ token/email/PEM scanner catches raw emails, `mailto:` URIs, private key headers, and API token patterns with `HTTP 422` (`pii_or_secret_rejected`).
- **Live Adversarial Proof Suite:** Verified continuously via `crates/before-after-proof` (`P1`–`P12`) and `50,000`-iteration fuzz property tests.

## Reporting a Vulnerability

Please report security issues privately through GitHub Security Advisories:

- `https://github.com/DakaPhoenix/schrodinger-mesh/security/advisories/new`

Do not open public issues for unpatched vulnerabilities or include live tokens, private keys, or personal data in bug reports.
