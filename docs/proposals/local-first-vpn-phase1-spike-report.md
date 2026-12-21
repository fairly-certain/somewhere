# Phase 1 Platform Feasibility Spike Report: Local-First VPN Attachment (`localgw`)

- **Date:** 2026-12-21
- **Parent Plan:** [Local-First VPN & Seamless Split-DNS Plan](local-first-vpn-and-seamless-split-dns-plan.md)
- **Status:** Complete — **GO for Phase 2** (all empirical gates passed on macOS 27.3 and Linux `systemd 259`)

---

## 1. Verdict (BLUF)

Every Phase 1 platform risk is empirically retired with wide headroom:

- **Zero-cgo (`CGO_ENABLED=0`) `wireguard-go/tun` + gVisor TCP forwarder + in-process DNS** runs at **`592–694 MB/s` (~4.7–5.5 Gbps)** on macOS 27.3 (Apple Silicon) and **`214–276 MB/s` (~1.7–2.2 Gbps)** on Linux, adding only **`20–47 µs`** median HTTP latency over direct loopback.
- **Crash safety (`SIGKILL`)** is confirmed on both OSes: `kill -9` clears the TUN, routes, and OS Split DNS automatically in **`46 ms`** on macOS (`scutil` temporary `SCDynamicStore` key) and **`121 ms`** on Linux (`systemd-resolved` per-link D-Bus domains) with zero leftovers.
- **Tailscale coexistence** is confirmed live on both hosts with Tailscale active (`utun4` / `tailscale0`): local domain-specific Split DNS resolves `app.swspike.test -> 198.19.254.10` cleanly via native OS resolvers (`dscacheutil`, `resolvectl`, `getent`, `curl`), leaves public control (`example.com`) untouched, and never pollutes search domains (`SupplementalMatchDomainsNoSearch = 1`).

---

## 2. Empirical Benchmark & Lifecycle Measurements

Tested with a self-contained zero-cgo Go spike (`CGO_ENABLED=0`, pinned `wireguard-go` + `gvisor` + `godbus/dbus/v5` matching `runtime/go.mod`), using distinct host TUN IP (`198.19.254.1`), DNS service IP (`198.19.254.2`), synthetic proxy IP (`198.19.254.10`), and test suffix `swspike.test` (`TTL = 5s`).

| Measurement | macOS 27.3 (`arm64`, `utun7`, Tailscale `utun4` active) | Linux (`amd64`, `systemd 259`, `tailscale0` active) |
| --- | --- | --- |
| **Binary size (`CGO_ENABLED=0`)** | `13.1 MB` (Mach-O arm64) | `14.2 MB` (ELF amd64) |
| **Native OS DNS resolution** | `app.swspike.test -> 198.19.254.10` (`5.5–7.2 ms`, IPv6 none) | `app.swspike.test -> 198.19.254.10` (`1.3 ms` `resolvectl`) |
| **Native `curl` end-to-end HTTP** | `HTTP/1.1 200 OK` (`ok`) via `mDNSResponder` | `HTTP/1.1 200 OK` (`ok`) via `systemd-resolved` |
| **Search-domain leakage** | None (`SupplementalMatchDomainsNoSearch : 1`) | None (`~swspike.test` routing-only) |
| **Public control (`example.com`)** | Unmodified (outside `198.18.0.0/15`) | Unmodified (outside `198.18.0.0/15`) |
| **MTU 1280 — 1-stream / 8-stream** | `693.8 MB/s` / `568.6 MB/s` (p50 `63 µs`, p99 `197 µs`) | `213.5 MB/s` / `233.8 MB/s` (p50 `80 µs`, p99 `162 µs`) |
| **MTU 1400 — 1-stream / 8-stream** | `642.0 MB/s` / `650.5 MB/s` (p50 `77 µs`, p99 `172 µs`) | `164.0 MB/s` / `264.1 MB/s` (p50 `78 µs`, p99 `173 µs`) |
| **MTU 1500 — 1-stream / 8-stream** | `591.7 MB/s` / `663.7 MB/s` (p50 `78 µs`, p99 `163 µs`) | `276.2 MB/s` / `275.1 MB/s` (p50 `85 µs`, p99 `190 µs`) |
| **Loopback direct baseline** | `1495–2955 MB/s` (p50 `43 µs`, p99 `101 µs`) | `3055–3113 MB/s` (p50 `37 µs`, p99 `119 µs`) |
| **`kill -9` auto-cleanup latency** | **`46 ms`** (zero leftover `utun`, routes, or `scutil` keys) | **`121 ms`** (zero leftover TUN, routes, or `resolvectl` domains) |
| **Unit-tested security gates (`-race`)** | 11/11 PASS (spoofed source `192.168.0.99` dropped, dial-before-accept RST, QUIC UDP 443 ICMP unreachable, AAAA/HTTPS/SVCB suppressed) | 11/11 PASS |

---

## 3. Concrete Platform Nuances Locked into the Phase 2 Contract

Five non-obvious platform behaviours surfaced directly from live testing and code audits and are now locked into the Phase 2 implementation contract:

### 3.1 macOS `SCDynamicStore` `order : 103000` behaviour
- Interactive `/usr/sbin/scutil` supports `add State:/Network/Service/<id>/DNS temporary` with stdin kept open (`CGO_ENABLED=0`, zero cgo). When the parent process dies (`kill -9`), closing the pipe EOF exits `scutil` and `configd` removes the key in ~`46 ms`.
- Regardless of setting `SearchOrder : 50000` or `SupplementalMatchOrders # 50000`, macOS `configd` clamps standalone supplemental service DNS entries to **`order : 103000`**.
- **Why this still wins cleanly against Tailscale:** Tailscale on macOS routes all Split DNS domains through its unscoped global supplemental `resolver #1` (`order : 101400`, `100.100.100.100`). Because macOS matches **longest domain suffix first**, our per-domain `domain : corp.example` (`order : 103000`) wins deterministically over Tailscale's global `101400` resolver (confirmed live with `dscacheutil` and `curl`).
- **Diagnostic guard required:** Update `daemon/swd/src/vpn_gateway_dns.rs` to recognise the exact Layer 1 DNS IP (`198.19.252.2`) as a trusted owner, while keeping strict-subdomain checks active against `!is_trusted_owner()` (not `!is_pure_tailscale()`) so a more-specific competing suffix from Tailscale or another VPN is caught immediately.

### 3.2 Linux Tailscale exit-node policy routing trap (`table 52` at priority `5270`)
- Live `ip rule` on Linux places Tailscale's policy lookup (`5270: from all lookup 52`) **ahead** of `32766: from all lookup main`.
- Without an exit node, `table 52` holds only tailnet `/32`s and `198.18.0.0/20`, so `198.19.0.0/16` in `table main` works. **However, enabling a Tailscale exit node injects `default dev tailscale0` into `table 52`, which would preempt `198.19.0.0/16` in `table main`.**
- **Phase 2 requirement:** On Linux, `localgw` must install a policy rule `ip rule add to 198.19.0.0/16 lookup main prio 5200` (or route `198.19.0.0/16` in a dedicated table `< 5270`) and clean it up on exit.
- **Same-domain race:** When both `sw-local0` and `tailscale0` carry identical `~corp.example` routing domains, `systemd-resolved` queries both in parallel. Do not publish `~corp.example` to Tailscale Split DNS when Layer 2 sharing is off, and detect equal/more-specific `tailscale0` overlap in `vpn_gateway_dns.rs`.

### 3.3 Exact `198.19.0.0/16` slice-63 reservation in `sw-netd` / `somewhere-net`
- `somewhere-net@v0.1.9` partitions `HostLocalPartition` (`198.19.0.0/16`) into `64 × /22` slices (`slice 0 = 198.19.0.0/22` .. `slice 63 = 198.19.252.0/22`).
- **Locked Phase 2 address layout:**
  - Reserve **slice 63 (`198.19.252.0/22`)** out of profile allocation (`MaxHostSlices = 63` / excluded in `AddressBook`).
  - **Host TUN IP:** `198.19.252.1` (only accepted Layer 1 source IP; drops any forwarded LAN/Docker traffic).
  - **Local DNS service IP:** `198.19.252.2:53` (distinct from `.1` so Linux local delivery routes `:53` into the TUN rather than bypassing gVisor).
  - **Hostname synthetic IPs:** slices `0..62` (`198.19.0.0/22` .. `198.19.248.0/22`, `64,386` usable IPs), locked to `(owner_profile, policy_generation)`.

### 3.4 `wireguard-go/tun` framing & gVisor MTU
- Darwin `tun.Write` requires `offset >= 4` (writes the 4-byte `AF_INET` PI header into `buf[offset-4:offset]`); Linux `IFF_VNET_HDR` requires `>= 10` bytes headroom. Always reserve `tun.ReadPacketSpacing` (`64` bytes) on reads and writes.
- Default TUN MTU of **`1400`** or **`1500`** delivers `>590 MB/s` on macOS and `>260 MB/s` on Linux; `1400` avoids fragmentation overhead cleanly across typical VPN uplinks while keeping `>640 MB/s` on macOS.

### 3.5 `sw-netd` reuse & migration checklist for Phase 2
- **Reuse directly from `somewhere-net@v0.1.9` (zero duplication):** `routemon_darwin.go` (`PF_ROUTE`), `routemon_linux.go` (`NETLINK_ROUTE`), clock-jump wake detection (`routemon.go`), macOS `caffeinate` keep-awake (`power_darwin.go`), captive-portal probe (`netprobe/portal.go`), auth-safe self-heal (`router_selfheal.go`), and path-confined helper installer (`helper.go`).
- **Fix before cutting hosts over from `sw-vpnd-multi` to `sw-netd`:**
  1. Preserve `/Library/PrivilegedHelperTools/somewhere/openvpn` during legacy `multi-helper uninstall` (currently deleted at `clients/cli/pkg/cli/vpn_multi_helper.go:1376`).
  2. Add `launchctl bootout` before `bootstrap` in `helper.Install` so macOS helper upgrades succeed idempotently.
  3. Add `PUT /v1/desired-state` (monotonic revision) and synchronous Layer 1 attach inside `POST /v1/profiles/{id}/connect` in `runtime/cmd/sw-netd/http_mux.go`.
  4. Remove silent `9.9.9.9` DNS fallback and `defaultID` route fallback from `runtime/cmd/sw-netd/gateway_adapter.go` for Layer 1 traffic, and retire independent `desired-gateway.json` boot restore in `sw-netd/main.go`.

---

## 4. What's Next

Proceed directly into **Phase 2 (One Complete Local-First Vertical Slice)** on `sw-netd`:
1. Implement `runtime/internal/localgw/` (thin OS attachment: slice-63 TUN + source-IP locked gVisor TCP forwarder + `5s` TTL DNS + macOS supervised `scutil` + Linux D-Bus `systemd-resolved` + Linux `prio 5200` rule).
2. Wire `localgw` into `sw-netd` (`http_mux.go`, synchronous attach inside Connect, `PUT /v1/desired-state`, `swd` local DNS watchdog).
3. Update `vpn_gateway_dns.rs` precedence checks and `somewhere-desktop`'s honest profile health pill, then run the Phase 2 exit test with Tailscale completely stopped on both macOS and Linux.
