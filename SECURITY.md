# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `1.0.x` | Yes |

## Security Model & Proof Scope

- **Localhost-Only Verification:** `before-after-proof` and `redteam-36` execute solely against local loopback (`127.0.0.1`) or operator-owned validator endpoints configured via `SCHRODINGER_VALIDATORS`. Never run exploit probes against third-party hosts without explicit written authorization.
- **Hardened Validator Defaults:** `schrodinger-node` enforces `256 KiB` maximum request bodies (`413`), rejects conflicting `Content-Length` + `Transfer-Encoding` headers (`400 smuggling_te_cl_conflict`), blocks PEM private keys and PII payloads (`422`), and uses constant-time `ct_eq_bytes` comparisons.
- **Container Hardening:** `deploy/vps-validators/docker-compose.yml` configures `read_only: true`, `cap_drop: ALL`, `no-new-privileges: true`, `64m` RAM limit, and non-root UID `10001`.
- **Pre-Publish Scrub Gate:** Run `powershell -File .\tools\secret-scrub-check.ps1` before committing or pushing to ensure zero credentials, private keys, or personal identifiers exist in files or commit history.

## Reporting a Vulnerability

Please report vulnerabilities privately through GitHub Security Advisories:

- `https://github.com/DakaPhoenix/schrodinger-mesh/security/advisories/new`

Do not open public issues for unpatched vulnerabilities or submit live credentials or private keys.
