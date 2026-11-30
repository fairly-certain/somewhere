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
