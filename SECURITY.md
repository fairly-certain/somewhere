# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.x` | Yes |
| `< 0.1.0` | No |

## Reporting a Vulnerability

Do **not** open a public GitHub issue or pull request for suspected security vulnerabilities.

Please report vulnerabilities privately through either channel:

1. **GitHub Private Vulnerability Reporting (preferred):** open a draft security advisory on `https://github.com/fairly-certain/somewhere/security/advisories/new`.
2. **Email:** send a report to `security@fairlycertain.dev`.

Include:
- Affected component (`swd`, `sw-guestd`, `somewhere`/`sw`, `sw-machined`, `sw-vpnd`, Bundle Protocol 2 confinement, SSHSIG verification, or a provider package) and commit/version.
- Minimal reproduction steps or proof-of-concept input.
- Impact assessment (privilege boundary crossed, secret exposure, confinement escape, or denial of service).

## Response Targets

- **Initial acknowledgement:** within 48 hours.
- **Triage & severity assessment:** within 5 business days.
- **Coordinated fix & advisory:** before public disclosure, with credit to the reporter unless anonymity is requested.

## Security Boundaries in Scope

- Host daemon (`swd`) Unix socket peer-credential checks, Tailnet TLS/WhoIs admission, Decision policy evaluation, and secret-broker boundary (`daemon/broker`).
- Bundle Protocol 2 subprocess confinement (`systemd --user` transient scopes on Linux, Seatbelt profiles on macOS, cleared environment, and `sw-bundle` SSHSIG verification).
- Guest agent (`sw-guestd`) vsock/SSH framing, workspace confinement, and Firecracker / Apple container isolation boundaries.
- Release and update verification (`sw-release` SSHSIG signatures and SHA-256 digests).

## Post-Quantum Cryptography (PQC) & Crypto-Agility Policy

Somewhere aligns with NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), and FIPS 205 (SLH-DSA):

- **Transport in transit (Wave 1 — Active):**
  - Tailnet federation (`swd` <-> `swd`) enforces **TLS 1.3 only** over `rustls` + `aws-lc-rs`, preferring hybrid **`X25519MLKEM768`** key exchange and AEAD ciphers (`TLS_AES_256_GCM_SHA384` / `TLS_AES_128_GCM_SHA256` / `TLS_CHACHA20_POLY1305_SHA256`).
  - Outbound cloud/API traffic uses `rustls`/`aws-lc-rs` (Rust) and Go `1.27+` `crypto/tls` with default `X25519MLKEM768` preference (no classical-only curve pins).
  - Embedded Tailscale (`tailscale.com >= v1.106.4`) enables hybrid `X25519+ML-KEM-768` WireGuard handshakes (`wg-v1-ts-pqh-v1`).
  - Bundled OpenVPN (`2.7.8` + OpenSSL `3.5.9`) enforces AEAD-only data ciphers, SHA-2 auth floor, no compression, no OpenSSL `legacy` provider, exact approved TLS 1.2/1.3 suites, and native OpenSSL 3.5 hybrid PQ group negotiation.
- **CBOM & Supply Chain:** Every push and release generates a validated **CycloneDX 1.6 CBOM + SBOM** via `.github/workflows/somewhere-cbom.yml` and `tools/scripts/generate-cbom.py`.
- **Signatures & Certificates (Wave 2 — 2027–2030):** Release and bundle trust roots (`official_trust_roots.json`) support algorithm-aware key rotation (`min_overlap_days: 30`, revocation list) ahead of Epoch-0 expiry (`2028-11-30`) to transition from classical `ssh-ed25519` to hybrid/ML-DSA signatures. Automated ACME certificate renewal includes expiry alerting for 100-day (March 2027) and 47-day (March 2029) lifetimes.
