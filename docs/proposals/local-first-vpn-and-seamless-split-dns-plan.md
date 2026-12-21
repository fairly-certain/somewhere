# Local-First VPN & Seamless Split-DNS Plan

- **Status:** Peer-Reviewed Architecture & Implementation Plan (Reviewed by Claude Fable 5.2 & GPT-6.3 Astra)
- **Scope:** `somewhere` (`core/`, `daemon/`, `families/vpn/`, `runtime/cmd/sw-netd/`, `runtime/internal/workvpn/`, `runtime/internal/multivpn/`, `clients/cli/`) and `somewhere-desktop`
- **Invariant:** Core Somewhere remains 100% organisation-neutral. Organisation-specific domains, VPN templates, and secret bindings live exclusively in external BP2 packs or user host config.

---

## 1. Problem Statement & Root Architectural Diagnosis

Live macOS and Linux dogfooding surfaced a recurring class of failures where a person clicks **Connect**, sees a green **Connected** badge, and still cannot load internal work sites. Investigating a live macOS failure uncovered four immediate bugs (fixed in commit `4c5820a1`) **and** a deeper structural mistake:

1. **Local VPN use is coupled to Tailscale cloud sharing.**
   In `split_gateway` mode, OpenVPN strips `redirect-gateway def1` and disables `--dns-updown`, leaving the tunnel unreachable by normal host apps unless a 7-hop Tailscale cloud control-plane chain (`tsnet`, OAuth API, ACL tags, Split DNS PATCH, exact subnet route approval, and host Tailscale) is simultaneously healthy. If any cloud sharing piece drifts, **the laptop holding the OpenVPN tunnel stops loading work sites**.
2. **Two overlapping networking daemons and five competing state stores.**
   `swd` already prefers privileged `sw-netd` (`vpn_profiles_netd.rs`) while older hosts still run `sw-vpnd multi` (`LegacyMulti`), and desired state is fragmented across `vpns.yaml`, `config.toml`, `gateway.json`, `desired-gateway.json`, and helper-persisted profiles that can fight on boot.
3. **Disconnected manual actions and false-green health.**
   Connecting a profile, changing domains, toggling sharing, and reconciling Split DNS are separate actions with hidden ordering rules. Meanwhile Desktop turns the profile badge green from `is_connected()` alone and exposes 6 separate diagnostic/reconcile buttons across two panes.

---

## 2. North Star: Apple-Level "It Just Works" Experience

One primary control, one optional switch, one honest status, and zero incantations:

1. **Connect a VPN (Layer 1 — Local-First, Zero Tailscale Dependency).**
   - Clicking **Connect** (or `sw vpn connect`) brings up the tunnel, attaches local split routing, and verifies local reachability **atomically inside the connect transition**.
   - Green **Connected** means work sites actually resolve and connect locally on this computer — with zero Tailscale, zero OAuth, zero ACLs, and zero "Reconcile" clicks.
   - If anything fails (missing domains, captive portal, competing VPN route, missing corporate DNS, expired MFA), the profile card shows **Needs attention** with one plain-English sentence and one action button.
2. **Share with your other Tailscale devices (Layer 2 — Optional, Additive, Self-Reconciling).**
   - A single optional switch ("Share with your devices"), off by default.
   - Strictly additive: turning it on/off, losing OAuth, or failing route approval **never** degrades Layer 1 local access on the host running the VPN.
   - Order-independent: `swd`'s asynchronous Layer 2 reconciler converges sharing whenever profiles, domains, or the toggle change.

**Decisive Release Test:** A person imports a `.ovpn` profile, opens a work site, closes their laptop, changes Wi-Fi, returns later, and opens the same site again — without ever understanding DNS, routes, gateways, or reconciliation.

---

## 3. Target Architecture (Consolidated on `sw-netd`)

```mermaid
flowchart TB
    subgraph Control["Single Authority (swd)"]
        STATE["Canonical Desired State + Revision<br/>(vpns.yaml intent + config.toml defaults)<br/>One PUT snapshot -> sw-netd"]
        L2REC["Async Layer 2 Reconciler<br/>(Tailscale Split DNS + exact route approval)<br/>Never blocks Layer 1"]
        WD["Helper Watchdog<br/>Probes local DNS; SIGKILLs hung helper"]
    end

    subgraph Engine["Single Privileged Engine (sw-netd, adapter for legacy sw-vpnd)"]
        ATTACH["Thin OS Attachment (localgw)<br/>• Local TUN (distinct host IP + DNS IP)<br/>• macOS: supervised scutil temp SCDynamicStore<br/>• Linux: existing resolved D-Bus client<br/>• Source-IP locked gVisor TCP forwarder"]
        ROUTER["Unified Tunnel Router (DialHostVia)<br/>• OpenVPN (route-noexec + vetted kernel CIDRs)<br/>• WireGuard (userspace gVisor)<br/>• OpenConnect"]
        TSGW["Optional Layer 2 tsnet Bridge<br/>198.18.x.0/20 (disjoint AddressBook)"]
    end

    STATE -->|"PUT /v1/desired-state (rev N)"| Engine
    WD -.->|"Health probe"| ATTACH
    L2REC -.->|"Async convergence"| TSGW
    ATTACH --> ROUTER
    TSGW --> ROUTER
```

### Key Architectural Decisions (Locked After Peer Review)

| Decision | Choice | Why |
| --- | --- | --- |
| **Primary networking engine** | **`sw-netd`** (with thin capability-negotiated adapter during migration from `sw-vpnd multi`) | `sw-netd` already owns `DialHostVia`, route monitoring, wake detection, captive-portal probing, and self-heal (`vpn_profiles_netd.rs`, `runtime/cmd/sw-netd/gateway_adapter.go`). Avoid building a second engine inside legacy `sw-vpnd multi`. |
| **Local attachment (`localgw`)** | Thin OS attachment package (TUN + OS DNS registration) over a narrow router interface | Cleanly separates OS attachment from tunnel engines and avoids duplicating `somewhere-net`. |
| **Synthetic address layout** | Separate reserved host TUN IP and DNS service IP, **both explicitly excluded from allocation/persistence**, and aligned with `somewhere-net`'s `198.19.0.0/16` slice layout (`64 × /22`) — plus independent address books for Layer 1 (`198.19/16`) and Layer 2 (`198.18/17`). | Assigning `.1` to the host interface causes Linux local delivery to bypass the TUN into gVisor, and `workvpn/addresses.go` previously only reserved `.0` and `.255`. |
| **Proxy admission & owner locking** | Lock every synthetic IP to `(owner_profile, policy_generation)`. Enforce strict source check: **Layer 1 accepts ONLY packets sourced from the local TUN's host IP and drops forwarded packets** (never open-relaying LAN/Docker traffic when `ip_forward=1`). | Current `workvpn/proxy.go` uses `tailnetPeer` (which rejects local TUN flows) and re-resolves owner on retry. |
| **Phase 1 protocol contract (honest)** | **IPv4 hostname TCP + DNS (UDP/TCP)** for synthetic hostnames, plus **kernel routes** for vetted non-overlapping CIDRs on kernel-interface drivers (OpenVPN). UDP apps, ICMP echo, IPv6-only services, and userspace-tunnel CIDRs are gated Phase 3 capabilities. | Avoids overpromising while keeping raw IP / SSH / Postgres / HTTP2 gRPC fast and reliable. |
| **Sandbox / guest isolation** | **Never** auto-bridge host Layer 1 into containers or VMs. Keep explicit narrowed `sw vpn uplink` grants. | Preserves Somewhere's security boundary that sandboxes only receive explicitly granted uplinks. |
| **State ownership** | `swd` owns durable user intent (`vpns.yaml` editable intent + `config.toml` declarative defaults with provenance) and pushes a full versioned snapshot (`PUT /v1/desired-state`) to the helper. Retire `desired-gateway.json` as an independent boot authority so helper and `swd` never fight on boot. | Eliminates 5-way state drift and boot-time split brain. |

---

## 4. Deep Engineering Contracts & Hardened Edge Cases

### 4.1 Layer 1 OS Attachment (macOS & Linux)

1. **macOS (`SCDynamicStore` temporary key — zero cgo):**
   - Release builds use `CGO_ENABLED=0`. Spawn a supervised `scutil` child process over a pipe (or equivalent zero-cgo session) that writes `State:/Network/Service/dev.fairlycertain.somewhere.local/DNS` with **`add <key> temporary`** so the key is removed automatically if the helper dies or is `SIGKILL`ed.
   - Set **`SupplementalMatchDomainsNoSearch = 1`** alongside `SupplementalMatchDomains` so work suffixes are routing-only and never pollute unqualified hostname searches.
   - **Precedence honesty:** macOS resolves **longest matching suffix first**, then ascending `SearchOrder`. Update `daemon/swd/src/vpn_gateway_dns.rs` so a healthy local takeover is recognised as `OK` (not flagged as `SW_VPN_OS_DNS_HIJACKED`), while a more-specific competing tailnet/other suffix (e.g. `tools.corp.example` overriding local `corp.example`) IS flagged.
   - **Short TTL:** Use `proxyTTL = 5s` for Layer 1 (down from `60s`) so disconnected/crashed synthetic IPs expire rapidly from browser caches.
   - **Hang-safe watchdog:** Crash-safe is not hang-safe. `swd` periodically probes the local DNS address and `SIGKILL`s + restarts a wedged helper so a deadlocked process cannot permanently blackhole work DNS.
   - **No persistent `/etc/resolver` files:** On startup, sweep any legacy `/etc/resolver/*` files carrying Somewhere's marker so old installations clean up cleanly.

2. **Linux (`systemd-resolved` D-Bus + Tailscale race protection):**
   - Reuse the existing D-Bus client in [network_resolver_dbus_linux.go](../../runtime/internal/machined/network_resolver_dbus_linux.go) (passing `(domain, true)` for routing-only domains, with ownership checks and readback).
   - **Tailscale parallel-query race:** When both `sw-local0` and `tailscale0` carry the same `~corp.example` routing domain, `systemd-resolved` queries **both in parallel** and takes the first positive answer. Handle explicitly:
     - Detect the active race in diagnostics and avoid advertising overlapping local/Tailscale DNS domains on the same host when Layer 2 is off.
     - When THIS Linux host is both running Layer 1 and sharing Layer 2 to peers, ensure both paths resolve cleanly through the same owning tunnel (and verify no loop via Tailscale policy routing tables).
   - **Unsupported Linux resolver setups:** Detect non-stub `/etc/resolv.conf`, Tailscale direct mode, and containerised environments upfront and drop cleanly into an honest **"Proxy mode"** (existing local SOCKS5/HTTP proxy). Cut automatic NetworkManager `dnsmasq` drop-ins.

3. **Preflight & Transport Hardening:**
   - **Route-table preflight:** Before claiming `198.19.0.0/16` (or `198.18.x.0/20`), check host routes (including Linux policy routing tables, not just `main`) and name any collision (e.g. Clash/Surge fake-ip or another proxy using RFC 2544).
   - **OpenVPN route vetting:** Replace text-prefix `pull-filter` reliance with `route-noexec` + programmatic CIDR vetting so a misbehaving server cannot push `198.19.0.0`, `1.1.1.1`, or the user's LAN subnet. Install vetted non-overlapping corporate CIDRs as native kernel routes.
   - **Non-A DNS records:** Only suppress `AAAA`, `HTTPS`, and `SVCB` for proxied hostnames (preventing IPv6/QUIC bypass) while allowing `SRV`/`TXT` or explicitly documenting non-A policy rather than silently dropping every non-A record type.
   - **Dial-before-accept where possible / clean RST on upstream failure:** Avoid accepting TCP flows only to close immediately on unreachable backends so clients get fast connection errors.

### 4.2 Bootstrap, DNS Loops, Wake & Failure Recovery

1. **Dedicated VPN Endpoint Bootstrap Path (no hard-coded `1.1.1.1`):**
   - Resolve VPN server remotes (OpenVPN primary + alternate remotes, WireGuard endpoints) and `DirectDomains` answers through the **host's primary physical interface DNS servers bound to the primary physical interface** (never hard-coded `1.1.1.1`, which breaks on enterprise Wi-Fi blocking external UDP/53 and leaks corporate names to third parties, and never through an exit node or VPN tunnel).
   - Refresh endpoint resolution on network change / reconnect (instead of freezing an IP at launch) so DNS-rotated VPN concentrators keep working across roams.
   - Reject synthetic IPs as endpoint answers and enforce exact-match endpoint protection (never allow a proxy rule identical to the VPN endpoint FQDN to bypass `ProtectEndpoint`).

2. **No Silent `9.9.9.9` Fallback When Corporate DNS Is Missing:**
   - When an OpenVPN/WireGuard tunnel provides no corporate DNS server and none is configured, surface an explicit degraded diagnostic (`SW_VPN_UPSTREAM_DNS_MISSING`) instead of silently querying `9.9.9.9` through the tunnel while showing green `Connected`.

3. **Safe Sleep/Wake & Captive Portal Recovery:**
   - Use the existing clock-jump + OS route-change monitors (no cgo / no battery-API misuse).
   - On wake or Wi-Fi change, **immediately invalidate cached health** and classify the state cleanly: `offline`, `captive_portal` (with 1-click "Open sign-in page"), `reconnecting`, `needs_2fa`, or `routing_failed`.
   - **Auto-reconnect budget:** At most **1 automatic attempt per wake**, **never** retry automatically after `authentication_failed`, and respect the 30-second TOTP window so background wakes can never lock a corporate account.

4. **Safe Multi-Host Layer 2 Sharing Handoff:**
   - Fix slot allocation in `gateway_ledger.rs` to inspect **all** registered gateway devices (not just online peers) and fail closed on slot exhaustion instead of silently reusing slot 0.
   - Propagate `try_approve_device_route` results (never discard `let _ = ...`) and verify live `PrimaryRoutes` exact match before declaring sharing healthy.
   - Staged cross-host handoff (distinct `/20` slot -> verify candidate DNS `:53` -> approve exact `/20` route -> atomic Split DNS switch -> drain old host -> rollback on failure). Refuse automatic cross-host takeover until ownership revision checks exist so a waking laptop never steals Split DNS back from the active host.

### 4.3 Domain Discovery & Empty-Domain Guard

- Parse pushed `dhcp-option DOMAIN` and `dhcp-option DOMAIN-SEARCH` from OpenVPN `PUSH_REPLY` alongside pushed DNS and routes, filtering out public suffixes.
- On first connect of a profile with `domains: []`: discover domains from BP2 packs or `PUSH_REPLY`, apply valid org domains automatically, or if none exist, prompt the user to enter a work hostname/domain (or explicitly opt into **"Everything / full tunnel"**). Never silently connect a tunnel that routes zero traffic, and never infer consent to full-tunnel from an empty domain list.

### 4.4 Honest Connection Health & Calm UX

- **Profile health gate (inside Connect + background verification):**
  1. Tunnel authenticated and bound egress works.
  2. Effective Layer 1 routing policy installed (OS DNS + TUN route).
  3. Native OS lookup for canary / configured domain returns an expected Layer 1 synthetic IP (and a public control host stays outside `198.18.0.0/15`).
  4. When a canary host is known, TCP/TLS handshake succeeds through the owning profile (if no canary host is configured yet, report *"Tunnel connected · local routing ready (unverified)"* rather than faking full reachability).
- **Calm Desktop surface (`somewhere-desktop`):**
  - Replace the green `is_connected()` pill in `vpn_profiles.rs` with honest health (`Connected`, `Connecting…`, `Needs 2FA`, `Needs attention`, `Disconnected`).
  - Everyday profile card shows only: profile name + honest status, plain-English reachability line, optional **Sharing with your devices · Off/On** switch, and **Connect / Disconnect**.
  - Modes simplified to **"These sites"** vs **"Everything"** (plus direct exceptions; `prefer-vpn` hidden from primary UI).
  - Remove routine **Reconcile Split DNS**, **Clear stale DNS**, **Verify gateway**, **Test OAuth**, and **Manual IP override** buttons from the primary surface — surface a single contextual fix button only when degraded, and place **Check connection** (URL trace, sanitising paths/queries/credentials before recording diagnostics) inside the degraded flow / details drawer.
- **Everyday CLI:** Keep `sw vpn setup`, `connect`, `disconnect`, `status`, and `share` as the primary 5 verbs (retaining advanced subcommands for compatibility/support).

---

## 5. Revised Phased Execution Plan & Release Gates

| Phase | Gate / Goal | Deliverables | Exit Criteria (Empirical Release Gate) |
| --- | --- | --- | --- |
| **Phase 0 (Done — `4c5820a1`)** | Unblock current Tailscale split-DNS users today | Corporate parent domain support + `ProtectEndpoint` + `RuleDirect` public answer; default reconcile/audit profile domains; exact `enabledRoutes` match; prioritised `verify` checks. | `gitlab.tools.vsware.ie` loads `HTTP 302` on Mac and Linux; `make smoke` green. |
| **Phase 1: Platform Feasibility Spike** | De-risk OS primitives empirically before locking full code | Small runnable spike on macOS (Sequoia/Tahoe) + Linux proving: (1) zero-cgo supervised `scutil` `add <key> temporary` + `SupplementalMatchDomainsNoSearch = 1`, `SIGKILL` cleanup, `configd` restart, and coexistence with Tailscale (`utun4`) on identical & more-specific suffixes; (2) `wireguard-go/tun` + gVisor local forwarder throughput & MTU on macOS/Linux; (3) Linux `systemd-resolved` D-Bus per-link domains + Tailscale parallel-race handling; (4) behaviour under Chrome DoH / iCloud Private Relay / Umbrella. | Written spike report with measured numbers (throughput, latency, cleanup time on `kill -9`, DoH/Private Relay behaviour) confirming zero surprises before Phase 2. |
| **Phase 2: One Complete Local-First Vertical Slice** | Casual single-device user works with **Tailscale completely stopped** | Consolidate onto `sw-netd` (plus legacy helper capability check/upgrade prompt); implement `localgw` TUN (distinct host + DNS IPs, source-IP lock, owner+generation lock, `5s` Layer 1 TTL) + OS DNS attachment **synchronously inside Connect**; add `swd` watchdog; unify desired state (`PUT /v1/desired-state` rev N); `PUSH_REPLY` domain discovery + empty-domain guard; `route-noexec` + vetted kernel CIDRs; update `vpn_gateway_dns.rs` precedence parser; update Desktop profile card to honest health pill. | **With Tailscale completely stopped:** import `.ovpn` (`redirect-gateway def1`), discover/enter work domain, click Connect, load internal HTTPS in `curl` + Chrome, disconnect cleanly; `kill -9` helper clears OS DNS within seconds; `netstat -rn` / `ip route` has zero `0/1` hijack; zero open-relay packets accepted from LAN/Docker. |
| **Phase 3: Recovery, Hardening & Seamless Layer 2 Sharing** | Survive sleep/wake, Wi-Fi roams, captive portals, and multi-device sharing | Dedicated primary-interface endpoint bootstrap (no hardcoded `1.1.1.1`); explicit missing-VPN-DNS blocker (no silent `9.9.9.9`); wake/roam health invalidation + captive-portal classification + budgeted auto-reconnect (1/wake, never after auth fail, TOTP-aware); async `swd` Layer 2 reconciler with exact route approval + staged handoff + non-colliding slot allocator; collapse Desktop UI to 1 calm surface + sanitised **Check connection** URL tracer. | **Decisive release test passes:** import -> open work site -> close laptop -> switch Wi-Fi -> open same site again without touching DNS/routes/reconcile; revoked OAuth or Tailscale logout never breaks local Layer 1; `vpn-host-eval.sh` deterministic + live scorecards pass. |
| **Phase 4: Broader Protocols & Multi-VPN Scale** | Overlapping VPNs, UDP/ICMP, IPv6, and explicit sandbox uplinks | Simultaneous overlapping `10.0.0.0/8` profiles in Layer 1; UDP forwarder + ICMP echo + IPv6 handling; userspace-tunnel CIDR routing; throughput ratchet benchmarks (Git clone, SSH, Postgres, gRPC); explicit opt-in guest uplink wiring. | Two overlapping `10.0.0.0/8` VPNs serve distinct internal services concurrently; throughput ratchet passes against direct tunnel baseline. |

---

## What's Next

1. Commit this peer-reviewed plan to `main`.
2. Kick off **Phase 1 (Platform Feasibility Spike)** on your Mac and Linux host to empirically validate the zero-cgo `scutil` temporary key lifecycle, `SupplementalMatchDomainsNoSearch = 1`, `kill -9` cleanup, Tailscale coexistence, and local TUN throughput before writing the Phase 2 `sw-netd` vertical slice.
