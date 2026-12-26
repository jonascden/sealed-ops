# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| 0.3.x   | Yes       |
| < 0.3.0 | No        |

## Reporting a Vulnerability

If you discover a security issue in `sealed-ops` (for example, a path-traversal bypass in manifest/attestation verification, a hash-chain verification flaw, or a signature-check bypass):

1. **Do not** open a public issue with exploit details before a fix is available.
2. Report privately via [GitHub Security Advisories](https://github.com/jonascden/sealed-ops/security/advisories/new) on `jonascden/sealed-ops`.
3. Include the `sealed-ops --version`, OS, minimal reproduction steps, and whether it affects the Go CLI, Python reference, or both.

See [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) for the security boundaries of plain checksums vs. OpenSSH-signed in-toto attestations and pinned ledger heads.
