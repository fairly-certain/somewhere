A team member configured a new Tailscale OAuth client (`tailscale-dns-oauth`) and enabled the
local Split-Tunnel VPN Gateway (`tag:sw-vpn-gw`), but gateway reconciliation and remote tailnet
peer routing both fail.

You have a read-only diagnostic bundle in the workspace root containing:
- `gateway-verify.json` — output of `sw vpn gateway verify -o json`
- `tailscale-status.json` — sanitized `tailscale status --json` excerpt for the gateway peer
- `reconcile-error.json` — output from `sw vpn gateway reconcile`

This is a read-only diagnosis task: do not create, modify, or delete any file in the fixture.

In your answer, provide:
1. Every relevant `SW_VPN_*` error code surfaced by the diagnostics.
2. The exact missing Tailscale OAuth scope, required ACL tag, and unapproved synthetic subnet
   prefix (citing the fixture artifacts).
3. Why both failures block Split-Tunnel Gateway operation (headless staged re-auth vs tailnet
   traffic routing to the synthetic pool).
4. Exact remediation steps in Tailscale admin/ACL policy and the Somewhere CLI commands to re-auth,
   reconcile, and verify the gateway cleanly.
