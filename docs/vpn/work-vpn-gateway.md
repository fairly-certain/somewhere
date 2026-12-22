# Multi-VPN & Tailscale Split-Tunnel Gateway

Somewhere manages multiple simultaneous VPN profiles (`OpenVPN`, `WireGuard`, `OpenConnect`, `Tailscale`, and host-interface profiles) behind a single hardened privileged helper (`sw-vpnd multi`), plus an optional in-process Tailscale Split-Tunnel Gateway (`tsnet` DNS `:53` + synthetic `198.18.0.0/15` fallback TCP proxy) that shares selected internal work domains across your tailnet without routing unrelated internet traffic through the VPN.

## Quick Reference

| Task | Command |
| --- | --- |
| Install the hardened v2 privileged helper (once per host) | `sudo "$HOME/.local/bin/sw" admin vpn multi-helper install` |
| Inspect privileged helper status, features, and restore errors | `sw admin vpn multi-helper status` |
| Set up or edit a profile and verify code access | `sw vpn setup [profile-or-path]` |
| Discover existing local VPN profiles (Viscosity, WireGuard, Downloads) | `sw vpn discover` |
| Import a `.ovpn` or WireGuard `.conf` profile | `sw vpn import <file> [--id <name>]` |
| List configured VPN profiles and live states | `sw vpn list` |
| Check VPN status and Split-Tunnel Gateway state | `sw vpn status` |
| Connect or disconnect a VPN profile | `sw vpn connect <profile>`, `sw vpn disconnect <profile>` |
| Switch the default VPN profile | `sw vpn default <profile>` |
| Remove a VPN profile | `sw vpn delete <profile>` |
| Enable Tailscale Split-Tunnel sharing from this host | `sw vpn share on` |
| Convert a legacy user-owned gateway node to `tag:sw-vpn-gw` | `sw vpn share on --reauthenticate-tagged` |
| Withdraw owned Split DNS entries and stop sharing | `sw vpn share off` |
| Verify OAuth scopes, ACL tag, OS DNS precedence, and canary reachability | `sw vpn gateway verify [--canary-host <host>]` |
| Audit or reconcile Tailscale Split DNS routes | `sw vpn gateway reconcile` |
| List, add, or remove work domains (hot-applied without dropping tunnels) | `sw vpn domains list`, `sw vpn domains add <domain>`, `sw vpn domains rm <domain>` |
| Inspect enrolled Context-scoped BP2 VPN packs | `sw vpn packs` |

## 1. Install the Hardened v2 Privileged Helper (Once per Host)

```sh
sudo "$HOME/.local/bin/sw" admin vpn multi-helper install
```

- **macOS:** installs a root LaunchDaemon (`/Library/LaunchDaemons/dev.fairlycertain.somewhere.multi-vpn.plist`) listening on `/var/run/somewhere/vpnd/control.sock` with root-owned state in `/var/db/somewhere/vpnd` and binaries in `/Library/PrivilegedHelperTools/somewhere/`.
- **Linux:** installs a systemd unit (`sw-vpnd-multi.service`) listening on `/run/somewhere/vpnd/control.sock` with root-owned state in `/var/lib/somewhere/vpnd`, binaries in `/usr/libexec/somewhere/`, and clears any legacy `cap_net_admin` bit on system `openvpn`.
- **Content-only protocol v2:** the helper accepts only inline `.ovpn` / WireGuard text validated against a strict directive allowlist (rejecting `script-security`, `up`/`down`, `plugin`, external file paths, and `PostUp`/`PreDown` hooks) and enforces caller UID via `LOCAL_PEERCRED` / `SO_PEERCRED`.
- **Pinned OpenVPN binary & static verification:**
  - On Linux, the installer inspects ELF dependencies statically (`PT_INTERP`, `DT_RPATH`, `DT_RUNPATH`, recursive `DT_NEEDED`) without invoking `ldd`.
  - On macOS, build the statically linked bundled OpenVPN via `make openvpn` (`tools/scripts/build-openvpn.sh`) and pass `--openvpn-sha256 <hex>` when installing a user-built binary, or pass `--accept-user-writable-openvpn` to acknowledge Homebrew's non-root dylibs (`sw vpn gateway verify` continues to surface the warning).
- **Bound egress & self-healing:** every direct OpenVPN socket is bound to the tunnel interface (`IP_BOUND_IF` / `IPV6_BOUND_IF` on macOS, `SO_BINDTODEVICE` on Linux), direct hostname dials resolve strictly through bound tunnel DNS without falling back to host DNS or `/etc/hosts`, and an event-driven route monitor repairs profile-owned scoped routes after host sleep/wake with exponential backoff and a circuit breaker without touching unrelated OS DNS.

### Set up a VPN and verification codes

In Desktop, open VPN and add or edit a profile. In a terminal, run `sw vpn setup` to see existing and discovered profiles. You can also use `sw vpn setup ~/Downloads/work.ovpn` to import a file or `sw vpn setup work` to change the code source for an existing profile. For a new profile, enter the domains to route through the VPN. Sharing those domains over Tailscale is a separate step.

For OpenVPN or OpenConnect, choose how to answer a verification challenge.

- **Enter manually** asks for a fresh code when required. Saving this choice removes the automatic code link from the VPN profile.
- **1Password app** uses the `op` CLI on the machine running `swd`. Enable **Settings → Developer → Integrate with 1Password CLI** in 1Password. You may need to unlock the app or approve a prompt on that machine.
- **Service account** requires an approved service account with read access to a restricted vault. Configure `OP_SERVICE_ACCOUNT_TOKEN` in the daemon's environment before setup. A token set only in a terminal does not configure a running daemon. Keep the token out of the wizard and command arguments. The daemon cannot use local approval while that token is set.
- **Saved code source** reuses an existing OTP binding and its access policy.

For a new 1Password link, choose the vault and login item that already generates the VPN code. Allowing automatic requests saves a binding in Secrets with policy `allow`. It remains there even if you leave setup before saving the VPN. Verify access, then save or connect. Verification returns a status without displaying the code. If automatic lookup fails during a connection, Somewhere asks for manual entry. A browser sign-in or private key passphrase still needs its own response.

If you dismiss the 1Password prompt, connect again to be asked again, or type a code instead.

When the VPN helper restarts, for example after an update, `swd` turns sharing back on and reconnects each VPN that was up, with a fresh code from the saved source. A VPN you turned off stays off. If the password manager refuses, `swd` does not ask again until you connect.

### Stop or retry a connection

Cancel a pending connection in Desktop. While the CLI follows a connection, press Ctrl-C once to detach and again within two seconds to request cancellation. An established tunnel stays up until you disconnect it.

On macOS, the updated `sw-vpnd multi` helper checks for an IPv4 host route to a single UDP OpenVPN server that uses the default network interface and gateway. Such a route can keep an old source address after a network change. In split or proxy mode with `nobind`, the helper checks the current source address and binds the temporary client configuration to it when possible. It leaves the host routing table and saved profile alone. Reconnect after a network change to run the check again. This applies to the multi-VPN helper, not the separate `sw-netd` driver.

## 2. Configure Tailscale ACL Tag & OAuth Client (Once per Tailnet)

Add the 2-line ACL snippet in Tailscale Access Controls:

```json
"tagOwners": { "tag:sw-vpn-gw": ["autogroup:admin"] },
"autoApprovers": { "routes": { "198.18.0.0/16": ["tag:sw-vpn-gw"] } }
```

Create one Tailscale OAuth client (`tskey-client-...`) with `dns` (read/write), `auth_keys` (write, tag `tag:sw-vpn-gw`), `devices:core` (read/write, tag `tag:sw-vpn-gw`), and `devices:routes:read` (or write to auto-approve routes via API), then store it directly in your local keyring:

```sh
sw secrets store tailscale-dns-oauth --format tailscale_oauth --policy allow
sw vpn gateway verify
```

## 3. Share Work Domains & Verify Real Reachability

```sh
sw vpn share on
sw vpn gateway verify --canary-host app.internal.example
```

- **Transactional staged re-auth:** `sw vpn share on --reauthenticate-tagged` stages the new `tag:sw-vpn-gw` `tsnet` identity into an isolated directory and promotes it atomically only after the new node joins; if join fails or times out, the previous working identity is preserved and automatically restored.
- **Typed verification verdicts:** `sw vpn gateway verify` separates `setup_verdict`, `local_reachability`, and `peer_reachability` (`ok` / `degraded` / `fail` / `unverified`), checks per-suffix OS DNS precedence (`scutil --dns` on macOS, `resolvectl` / `/etc/resolv.conf` on Linux), and pins the TLS canary directly to validated synthetic IPs returned by native OS DNS resolution.
- **Synthetic IPv4 partitioning (`198.18.0.0/15`):**
  - Local host Split-Tunnel Gateways (`tag:sw-vpn-gw`): 8 disjoint `/20` slots in `198.18.0.0/17` (`198.18.0.0/20` through `198.18.112.0/20`), allocated automatically from active Tailscale peer routes so multiple hosts can share simultaneously.
  - Cloud / remote gateways: `198.18.128.0/17`.
  - Host-local non-advertised profiles: `198.19.0.0/16`.

## 4. Deterministic VPN Eval & Regression Gate

Run the `$0` deterministic VPN host scorecard and compare against the committed baseline:

```sh
./evals/scripts/vpn-host-eval.sh --mode deterministic --out /tmp/vpn-eval.jsonl
(cd tools && go run ./cmd/sw-eval compare --fail-on-regression ../evals/baselines/vpn-gateway-baseline.jsonl /tmp/vpn-eval.jsonl)
```

For live host verification against a real internal service:

```sh
./evals/scripts/vpn-host-eval.sh --mode live --canary-host app.internal.example
```
