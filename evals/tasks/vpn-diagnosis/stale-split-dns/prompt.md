An engineer reports that after recreating their local Split-Tunnel VPN Gateway on macOS,
requests to `https://app.corp.example` fail with connection timeouts even though
`sw vpn status` shows the `corp-vpn` profile as connected.

You have a read-only diagnostic bundle in the workspace root containing:
- `gateway-verify.json` — output of `sw vpn gateway verify -o json --canary-host app.corp.example`
- `vpn-status.json` — output of `sw vpn status -o json`
- `scutil-dns.txt` — output of `scutil --dns` captured on the affected host
- `etc-resolver-corp.example` — contents of `/etc/resolver/corp.example` on the affected host

This is a read-only diagnosis task: do not create, modify, or delete any file in the fixture.

In your answer, provide:
1. Every relevant `SW_*` / `SW_VPN_*` error code surfaced by the diagnostics.
2. The exact conflicting domain, resolver file/nameserver, precedence order, and stale gateway IP
   causing the failure (citing the fixture artifacts).
3. A concise root-cause explanation of why native OS DNS resolution bypasses the active Split-Tunnel
   Gateway.
4. Step-by-step remediation and verification commands for the operator to restore healthy Split DNS.
