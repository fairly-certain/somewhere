# Unified Plan: First-Class Secret Providers, Upgraded VPN Engine, and Anywhere Tailscale Split-Tunnel Gateway

- **Status:** Audited Architecture & Implementation Plan (Codebase-Verified)
- **Accepted Decisions:**
  1. Linux local gateway isolation: dedicated Linux network namespace (`sw-vpn-gw`) by default with `fwmark` policy-routing fallback.
  2. Default secret-binding approval policy: `policy = "ask"` by default (promotable per binding to `allow` or `saved-approvals.yaml`).
  3. Phase 1 password managers: `1password`, `bitwarden`, `keychain`, `secret-service`, and `env-file` (Tier 2: `keepassxc`, `pass`, `vault`, and BP2 `SecretRole` providers).
- **Scope:** `somewhere` (`core/`, `daemon/`, `families/`, `runtime/`, `clients/`, `testing/`), `somewhere-desktop`, and external Bundle Protocol 2 (BP2) workpacks.
- **Invariant:** Core Somewhere remains 100% organization-neutral. Organization-specific domains, VPN templates, and binding conventions live exclusively in external BP2 workpacks (acting as customer #1 of these generic platform features).

---

## 1. Executive Summary & North Star

Three tightly connected architectural gaps surfaced together during live Linux + macOS usage:

1. **Secrets & password managers are narrow, not first-class.** [families/accounts/src/store.rs](../../families/accounts/src/store.rs) supports only macOS Keychain and a single rigid 1Password vault (`Forge <account>`), [families/accounts/src/secrets.rs](../../families/accounts/src/secrets.rs) only checks flat `secrets.env`, and coding agents have no first-class way to discover or safely consume named secret/OTP bindings through Somewhere.
2. **VPN is split across two overlapping subsystems.** Somewhere ships both a legacy Work VPN gateway (`runtime/internal/workvpn/`, `families/vpn` gateway verbs) and a newer Multi-VPN runner (`runtime/internal/multivpn/`, `vpns.yaml`, `vpn.profile.*`). Imported `.ovpn` files obey `redirect-gateway def1`, hijacking the host default route (`0/1`, `128.0/1`), breaking macOS Tailscale, depending on host `$PATH` OpenVPN versions, and lacking binding-backed 2FA.
3. **Tailscale split-tunneling stops short of Linux-local and multi-profile unification.** Ironically, [runtime/internal/workvpn/native/gateway.go](../../runtime/internal/workvpn/native/gateway.go) *already* implements an OS-agnostic `tsnet` + `RegisterFallbackTCPHandler` + `198.18/19.0.0/16` hostname proxy, and [runtime/internal/netenv](../../runtime/internal/netenv/bind.go) *already* implements both macOS `IP_BOUND_IF` and Linux `SO_BINDTODEVICE` — yet `placement.Local` was left stubbed as `Unavailable`, `multivpn.Manager` was never wired into that gateway's `Dial` seam, and stale Tailscale Split DNS entries pointing to offline IPs silently stall lookups and deadlock OpenVPN.

### Target End State

1. **First-Class Secret Providers, Named Bindings & Zero-Leak Agent Consumption:** Configure any password manager once (`1password`, `bitwarden`, `keychain`, `secret-service`, `env-file`, plus Tier 2 `keepassxc`, `pass`, `vault`, and BP2 `SecretRole`). Every subsystem (VPN, `access.grant.v1`, `accounts`, `workspace.run.v1`, Desktop, CLI, MCP) consumes secrets by binding name through one `sw-compute` trait and `swd`'s existing kernel Decision lattice — **never exposing raw secrets to LLM prompts, transcripts, Operation receipts, Views, or guest disks**.
2. **One Unified, Bundled-Engine VPN Stack:** Merge legacy `work-vpn` and `multi-vpn` behind one `sw-vpnd` daemon, one privilege helper per OS, a pinned bundled `sw-openvpn` binary + embedded WireGuard, strict split-mode route isolation, DNS-deadlock immunity, binding-backed 2FA, and clean sleep/wake recovery.
3. **Optional, Anywhere-Deployable Tailscale Split-Tunnel Gateway:** Run the exact same `tsnet` Split-DNS + `198.19.0.0/16` hostname proxy on **Linux (`local-linux`)**, **macOS (`local-macos`)**, or a **remote cloud VM (`remote`)**, or leave it **`off`**. Switch placements cleanly with automatic Tailscale Split-DNS reconciliation and drift protection.
4. **BP2 Workpack as First Customer:** Contribute org-specific domain rules, VPN profile matchers, and recommended binding names via a typed BP2 `VpnPackRole` so customer #1 proves the exact contract any other team or individual can adopt.

---

## 2. Codebase Audit Findings (No Monkey-Patching)

A direct audit of the repository's boundaries, traits, and runtime packages uncovered seven load-bearing architectural constraints and reusable seams that shape the design below:

| Audit Finding | Evidence in Repo | Design Consequence |
| --- | --- | --- |
| **1. Strict workspace boundaries & zero cross-family edges** | [boundary.toml](../../boundary.toml) Rule 1 (`[allowed]`), Rule 2 (`[runtime_free]`), Rule 5 (families never depend on each other), Rule 12 (600-line file ceiling), Rule 13 (`testing/boundary/api/`). | `families/vpn`, `families/access`, `families/accounts`, and `families/workspace` **cannot** depend on `families/secrets`. Shared secret traits MUST live in `core/compute` (`sw-compute`, already depended on by every family) and be wired at the composition root (`daemon/swd`). |
| **2. `SecretReader` seam already exists in `sw-compute`** | [core/compute/src/deps.rs](../../core/compute/src/deps.rs#L398-L410) (`SecretReader::secret`, `secret_in_context`), implemented by `HostSecrets` in [daemon/swd/src/gcp_token.rs](../../daemon/swd/src/gcp_token.rs) and `ContextScopedSecrets` in [daemon/swd/src/contexts.rs](../../daemon/swd/src/contexts.rs). | Evolve `sw-compute`'s secret seam (with a zeroize-on-drop `SecretBytes` wrapper and typed `SecretKind`: `Secret` \| `Otp` \| `UsernamePassword`) rather than inventing a parallel trait. `access.grant.v1` (`sw-broker`) automatically gains every new password manager. |
| **3. Reuse `swd`'s kernel Decision lattice (no side-channel policy)** | [families/access/src/lib.rs](../../families/access/src/lib.rs#L94-L107) derives kernel resource `access:<principal>/<destination>` so Decisions, `saved-approvals.yaml`, Desktop `AutoApproveMode`, Context isolation, and `Sw-Delegation` apply automatically. | Map every secret binding to kernel resource `secret:<context>/<binding>`. `policy = "ask"` (default) and `policy = "allow"` work through `swd`'s existing policy engine with zero duplicate approval code. |
| **4. OS-agnostic `tsnet` gateway & `BoundDialer` already exist!** | [runtime/internal/workvpn/native/gateway.go](../../runtime/internal/workvpn/native/gateway.go) uses `tsnet.Server` + `RegisterFallbackTCPHandler` + pluggable `Dial`. [netenv/bind_darwin.go](../../runtime/internal/netenv/bind_darwin.go) (`IP_BOUND_IF`) and [netenv/bind_linux.go](../../runtime/internal/netenv/bind_linux.go) (`SO_BINDTODEVICE`) both exist. [placement/placement.go](../../runtime/internal/workvpn/placement/placement.go) already defines `Remote`, `Local`, and `Native`. | Do **not** build a second gateway. Refactor `workvpn/native.Gateway` into `workvpn/tsgateway` and plug `multivpn.Manager.DialVia(profileID)` into its `Dial` seam. One `sw-vpnd` + `tsnet` engine now powers **both Linux and macOS** across **OpenVPN, WireGuard, OpenConnect, and HostInterface**. |
| **5. Two diverging VPN config schemas** | [core/config/src/vpn.rs](../../core/config/src/vpn.rs#L140-L179) defines `VpnProfile` in `config.toml`, while [daemon/swd/src/vpn_profiles.rs](../../daemon/swd/src/vpn_profiles.rs) persists JSON into `vpns.yaml`. | Establish one authoritative schema: `core/config/src/vpn.rs` owns declarative `[vpn]` + `[vpns.<id>]` (including `routing_mode`, `otp_binding`, `password_binding`, `gateway.placement`); `vpns.yaml` holds imported/dynamic profile state reconciled deterministically (user override > imported > pack template). |
| **6. BP2 extensions use typed Roles, not ad-hoc JSON** | [daemon/bundle/src/role.rs](../../daemon/bundle/src/role.rs), [network_role.rs](../../daemon/bundle/src/network_role.rs), `code_role.rs`, `ingress_role.rs`, `registry_role.rs`, `ticket_role.rs`, wired via `sw_extensions::Roles` in [daemon/swd/src/bundle_registry.rs](../../daemon/swd/src/bundle_registry.rs). | Add typed `VpnPackRole` (`daemon/bundle/src/vpn_pack_role.rs`) for org workpack VPN rules/templates/bindings and `SecretRole` (`daemon/bundle/src/secret_role.rs`, Tier 2) for external secret-provider bundles — automatically inheriting Context scoping, digest pinning, and conformance testing. |
| **7. MCP profiles control what coding agents see** | [daemon/transport/src/mcp/mod.rs](../../daemon/transport/src/mcp/mod.rs#L116-L152): `Profile::All` and `Profile::Ops` list everything non-authoring; `Profile::Coding` whitelists `CODING_TOOLS` plus `view.read`. | Keep `Profile::Coding` lean and discoverable: expose `sw://views/secrets_bindings` through `view.read` (already in `Coding`), add `secrets: BTreeMap<String, String>` to `workspace.run.v1`, and document the pattern in MCP instructions + generated `sw-secrets` skill. |

---

## 3. Clean Boundary Matrix: Core vs. BP2 Workpack vs. Host Config

| Layer | Owns | Never Owns |
| --- | --- | --- |
| **Somewhere Core** (`somewhere`, `somewhere-desktop`) | `sw-compute` secret traits & `SecretBytes`; `families/secrets` providers, Views, capabilities & `sw-secrets` skill; unified `sw-vpnd` engine + bundled `sw-openvpn` + embedded WireGuard; optional `tsnet` Split-DNS & `198.19.0.0/16` proxy for `local-linux`, `local-macos`, `remote`; BP2 `VpnPackRole` & `SecretRole`; Desktop/CLI/MCP UX. | Company domain names, corporate VPN server addresses, private cluster hostnames, cloud project IDs, or hardcoded vault/item titles. |
| **External BP2 Workpack** (Customer #1 & future org packs) | Typed `vpn_pack_role` contribution: `rules` (private domains, direct exceptions, rationale), `profiles` (templates, Viscosity/OpenVPN import matchers, default `routing_mode = "split-gateway"`), and `recommended_bindings` (`work-vpn-otp`, `tailscale-dns-oauth`, etc.). | Custom daemon forks, secret values, personal vault names, or hardcoded host placement choices. |
| **User Host Config** (`~/.config/somewhere/config.toml` & context configs) | Configured `[secrets.providers.*]`; concrete `[secrets.bindings.*]` mappings; imported `.ovpn`/`.conf` payloads in `state/vpns/`; chosen `[vpn.gateway] placement` (`off` \| `local-linux` \| `local-macos` \| `remote`); personal rule overrides. | Plaintext passwords/tokens/OTP seeds in `config.toml` or committed org templates. |

---

## 4. Pillar 1: First-Class Secret Providers, Named Bindings & Agent-Safe Consumption

### 4.1 Core Vocabulary (`core/compute/src/secrets.rs` + `core/config/src/secrets.rs`)

Keep `core/compute` and `core/config` runtime-free (Rule 2 of `boundary.toml`):

1. **`SecretBytes` (`core/compute/src/secrets.rs`):**
   - Wraps `zeroize::Zeroizing<Vec<u8>>` (zeroized in memory on drop).
   - `fmt::Debug` and `fmt::Display` unconditionally output `"[REDACTED]"`.
   - Intentionally does **not** implement `serde::Serialize` so it is a compile-time error to embed a resolved secret in any verb `Output`, View row, Receipt, or error payload.
2. **Typed Resolution (`core/compute/src/secrets.rs`):**
   - `SecretKind`: `Secret`, `Otp`, `UsernamePassword`, `SshKey`, `CertBundle`.
   - `ResolvedSecret`: `{ bytes: SecretBytes, kind: SecretKind, ttl_seconds: Option<u32> }` (for TOTP codes, `ttl_seconds` reports remaining validity without exposing digits).
   - `SecretBindingMeta`: non-secret metadata (`name`, `provider`, `kind`, `policy`, `context`, `tags`, `last_used_at`).
   - `SecretProviderHealth`: `{ id, kind, state: Ready | Locked | MissingCli | Unauthenticated | Error, capabilities, remediation }`.
   - Extend `SecretReader` (keeping backwards compatibility for existing callers) with:
     - `resolve_binding(&self, context: &str, binding: &str, expected: Option<SecretKind>) -> EffectFuture<Result<ResolvedSecret, ProcessError>>`
     - `binding_meta(&self, context: &str, binding: &str) -> Option<SecretBindingMeta>`
3. **Config Schema (`core/config/src/secrets.rs`):**

```toml
[secrets.providers.work-op]
kind = "1password"              # 1password | bitwarden | keychain | secret-service | env-file
vault = "Work"                  # Tier 2: keepassxc | pass | vault | bundle:<id>
auth_mode = "desktop-biometric" # desktop-biometric | service-account | cli-session

[secrets.providers.personal-bw]
kind = "bitwarden"

[secrets.providers.host-keyring]
kind = "keychain"               # macOS login Keychain; on Linux maps cleanly to secret-service

[secrets.bindings.work-vpn-otp]
provider = "work-op"
item = "Corp OpenVPN"
kind = "otp"                    # secret | otp | username_password | ssh_key | cert_bundle
policy = "ask"                  # default: "ask" (accepted decision #2); promotable to "allow" | "deny"
tags = ["vpn", "work"]

[secrets.bindings.tailscale-dns-oauth]
provider = "work-op"
item = "Somewhere Tailscale OAuth"
fields = { client_id = "username", client_secret = "password" }
kind = "username_password"
policy = "ask"
tags = ["vpn", "tailscale"]
```

Per-context providers and bindings live under `[contexts.<name>.secrets.*]`. Context isolation is strict: a `work` context cannot resolve a `personal` binding (`SW_CONTEXT_BOUNDARY_VIOLATION`).

### 4.2 Family Implementation (`families/secrets`, new crate in `families/`)

Follow the exact structure of `families/accounts`, `families/access`, and `families/ingress` (every file <= 450 lines, `sw-verb` typed handlers, `#[serde(skip_serializing_if = "Option::is_none")]` on every `Option<T>` wire output, `SW_SECRET_*` wire error codes):

- **`providers/` module (Phase 1 — accepted decision #3):**
  - `onepassword.rs` — `op` CLI over stdin/stdout (supports arbitrary item/vault/field lookup AND `op item get <item> --vault <vault> --otp`, both desktop biometric and `OP_SERVICE_ACCOUNT_TOKEN`).
  - `bitwarden.rs` — `bw` CLI (`bw get password`, `bw get totp`, `bw get item` via stdin/stdout + `BW_SESSION` / unlocked status detection).
  - `keychain.rs` — macOS `/usr/bin/security` (generic passwords & named items via `-i` stdin, never CLI args).
  - `secret_service.rs` — Linux Freedesktop Secret Service (`secret-tool` / GNOME Keyring / KWallet via stdin/stdout, finally giving Linux a real native OS keystore instead of `NoKeychain`!).
  - `env_file.rs` — backwards-compatible `secrets.env` reader (names-only listing, `0600` permission check).
- **Tier 2 providers (follow-on):** `keepassxc` (`keepassxc-cli`), `pass` (`pass` / `age`), `vault` (Vault / OpenBao HTTP API), and BP2 `SecretRole` bundles.
- **Capabilities & Views registered by `families/secrets`:**

| Capability | Class | Resource / Policy | What it returns (never raw secrets) |
| --- | --- | --- | --- |
| `secrets.providers.observe.v1` | `RepeatableRead` | View `secrets_providers` | Provider IDs, `kind`, health `state`, supported capabilities (`otp`, `write`, `biometric`), remediation hint. |
| `secrets.bindings.observe.v1` | `RepeatableRead` | View `secrets_bindings` | Binding names, `provider`, `kind`, `policy`, `tags`, `context`, `last_used_at`. |
| `secrets.bind.v1` | `IdempotentWrite` | `secret:<context>/<name>` | Creates/updates non-secret binding metadata in `config.toml` (atomic write via `sw_store::durable`). |
| `secrets.unbind.v1` | `IdempotentWrite` | `secret:<context>/<name>` | Removes binding metadata. |
| `secrets.test.v1` | `RepeatableRead` | `secret:<context>/<name>` | Resolves inside `swd` to verify end-to-end health; returns `{ ok: true, kind, ttl_seconds }` or typed `SW_SECRET_*` failure. |
| `secrets.run.v1` | `Write` | Derived `secret:<context>/<bindings>` | Executes a host command with bindings injected as ephemeral env vars / `0600` tmpfs files, scrubbing resolved values from stdout/stderr before returning output. |

### 4.3 Composition-Root Wiring & Zero-Leak Consumers

1. **`daemon/swd/src/gcp_token.rs` + `daemon/swd/src/contexts.rs`:** Upgrade `HostSecrets` and `ContextScopedSecrets` to check registered `[secrets.bindings.*]` first (respecting Context boundaries), falling back seamlessly to legacy `UPPER_CASE_ENV`, `<account>/<field>`, and `gcloud[:<account>]`.
2. **`families/access` (`access.grant.v1`):** Zero breaking changes — `Destination.account` now accepts `binding:<name>` (or any registered binding name), immediately enabling 1Password/Bitwarden/Keychain/Secret-Service credentials in `sw-broker`.
3. **`families/accounts`:** Delegates store operations to the unified provider layer while keeping existing `accounts.observe.v1` / `aws.*` / `gcloud.*` contracts intact.
4. **`families/vpn`:** `vpn.profile.connect.v1` resolves `otp_binding` / `password_binding` via its injected `SecretReader` (gating through `swd`'s kernel Decision on `secret:<context>/<binding>`) and streams the value directly to `sw-vpnd` over the local Unix socket.
5. **`families/workspace` (`workspace.run.v1`):** Add optional `secrets: BTreeMap<String, String>` (`{ "DB_PASSWORD": "staging-db" }`) to `workspace.run.v1`. `swd` resolves the bindings under kernel policy + delegation ceiling, passes them over the private guest control channel into the process env (never writing to guest disk or shell argv), and applies a streaming redactor (`SecretScrubber`) over stdout/stderr before returning output to the agent.
6. **Agent Discoverability (MCP + `sw-secrets` skill):**
   - `make names skills` generates `sw-secrets/SKILL.md` teaching every agent: *"Never shell out to `op`/`bw` or ask the user to paste credentials in chat. Inspect `sw://views/secrets_bindings` and pass binding names to `workspace.run.v1`, `vpn.profile.connect.v1`, `access.grant.v1`, or `secrets.run.v1`."*
   - `Profile::Coding` in [daemon/transport/src/mcp/mod.rs](../../daemon/transport/src/mcp/mod.rs) keeps its compact tool list while advertising `sw://views/secrets_bindings` in coding instructions so coding agents use it naturally.

---

## 5. Pillar 2: Unified, High-Quality VPN Engine

### 5.1 One Unified Profile & Routing Model

Eliminate the split between `work-vpn` and `multi-vpn` by converging on one model in [core/config/src/vpn.rs](../../core/config/src/vpn.rs) and [families/vpn/src/profile_store.rs](../../families/vpn/src/profile_store.rs):

- Add to `VpnProfile` (and `StoredProfileRow`):
  - `routing_mode`: `split-gateway` (default for imported/pack work VPNs) | `proxy-only` | `full-tunnel` (explicit opt-in only).
  - `otp_binding: Option<String>` — logical binding name (e.g., `"work-vpn-otp"`).
  - `password_binding: Option<String>` — optional static password binding.
- Deterministic profile merge in `HostVpnProfileStore`:
  1. Active BP2 workpack `vpn_pack_role` profile templates (base defaults, matchers, recommended bindings).
  2. Imported runtime profiles in `~/.config/somewhere/vpns.yaml` + `~/.local/state/somewhere/vpns/profiles/<id>/` (`0600`).
  3. Explicit `[vpns.<id>]` overrides in `~/.config/somewhere/config.toml` (highest priority).

### 5.2 Bundled `sw-openvpn` + Embedded WireGuard

Stop relying on arbitrary system `$PATH` OpenVPN installations:

- **OpenVPN:** Build and ship a pinned, vetted `sw-openvpn` binary (OpenSSL 3, modern + legacy cipher support) alongside `sw-vpnd` via `make openvpn` / release artifacts / Homebrew / `.app` bundle, installed to `/usr/local/libexec/sw-vpn/sw-openvpn` (or `~/.local/libexec/sw-vpn/sw-openvpn`). Search order: explicit `vpn.openvpn_binary` override → bundled `sw-openvpn` → well-known system paths fallback.
- **WireGuard:** Embedded userspace `wireguard-go` in `sw-vpnd` (already zero external dependency).
- **Management Socket & Supervision:** Keep short `/tmp/sw-ovpn-<hex>.sock` paths (`0600`, <= 30 bytes, safe under macOS's 104-byte `sun_path` cap), dedicated process groups, and clean teardown on daemon exit.

### 5.3 Hardened Tunnel Correctness & Reliability

1. **Strict Route Isolation (Never Hijack Host or Tailscale):**
   - Whenever `routing_mode != full-tunnel`, `runtime/internal/multivpn/openvpn.go` strips any `redirect-gateway` / `redirect-private` directives from the rendered runtime `.ovpn` AND injects:
     ```text
     pull-filter ignore "redirect-gateway"
     pull-filter ignore "route-ipv6"
     pull-filter ignore "ifconfig-ipv6"
     route-nopull
     ```
     (or installs pushed routes *only* inside the isolated Linux netns / scoped table).
   - Host `0/1` and `128.0/1` are **never** touched in `split-gateway` or `proxy-only` mode — guaranteeing macOS and Linux Tailscale coordination traffic stays uninterrupted.
2. **DNS-Deadlock Immunity:**
   - Retain and extend our pre-resolution logic (`remote <host>` resolved via 2.5s OS DNS + public DNS fallback `1.1.1.1`/`9.9.9.9`/`8.8.8.8`), and automatically insert every active profile's VPN server hostname into the split-tunnel gateway's `direct_domains` exclusion list.
3. **Sleep/Wake, Network Roam & Typed State Machine:**
   - Clean states: `Disconnected`, `Connecting`, `NeedsAuth`, `Connected`, `Reconnecting`, `Degraded` (tunnel up, upstream DNS/probe failing), `Failed`.
   - Hook macOS power/reachability notifications and Linux `netlink`/sleep monitor so waking from sleep immediately transitions dead single-session MFA tunnels to `NeedsAuth` (or auto-reconnects when `otp_binding` has `policy = "allow"`), preventing silent "connected but dead" states.
4. **One Consolidated Privilege Helper per OS:**
   - Merge `runtime/cmd/sw-vpn-helper` and the `sw-vpnd multi` LaunchDaemon into **one** helper (`sw-vpnd helper` / `dev.fairlycertain.somewhere.vpnd` on macOS; `sw-vpnd.service` on Linux), reusing the existing `SO_PEERCRED` / `LOCAL_PEERCRED` UID enforcement in [runtime/internal/workvpn/helper/](../../runtime/internal/workvpn/helper/server.go).

---

## 6. Pillar 3: Optional Tailscale Split-Tunnel Gateway (Run Anywhere + BP2 Workpack)

### 6.1 Unifying `workvpn/native.Gateway` + `multivpn.Manager`

Because [runtime/internal/workvpn/native/gateway.go](../../runtime/internal/workvpn/native/gateway.go) already implements the in-process `tsnet` Split-DNS responder + `RegisterFallbackTCPHandler` synthetic `198.19.0.0/16` proxy over a single `Dial` callback, unifying the two Go packages is remarkably clean:

```mermaid
flowchart LR
    subgraph Clients["Any Tailnet Device (Linux, macOS, Firecracker/Docker VMs, Phones)"]
        C1["Browser / CLI / Coding Agent"]
    end

    subgraph TS["Tailscale Control Plane (Optional Feature)"]
        DNS["Split DNS Routes<br/>corp.example -> gw-ip<br/>internal.example -> gw-ip"]
        RT["Subnet Route<br/>198.19.0.0/16 -> gw-ip"]
    end

    subgraph GW["sw-vpnd Gateway (1 of 3 Symmetric Placements)"]
        direction TB
        TSN["tsnet Node (tag:sw-vpn-gateway)<br/>DNS :53 + Fallback TCP 198.19.0.0/16"]
        MV["multivpn.Manager.DialVia(profile)<br/>OpenVPN | WireGuard | OpenConnect"]
        ISO["OS Isolation Layer<br/>• local-linux: netns sw-vpn-gw (fwmark fallback)<br/>• local-macos: IP_BOUND_IF on utun<br/>• remote: cloud VM nftables + BBR"]
        TSN --> MV --> ISO
    end

    subgraph Upstreams["Destinations"]
        CORP["Private Corporate Network<br/>(matched domains & CIDRs only)"]
        INET["Public Internet<br/>(direct from every client)"]
    end

    C1 -->|"work domains -> 198.19.x.x"| TS --> TSN
    ISO -->|"bound to tunnel only"| CORP
    C1 -->|"everything else"| INET
```

### 6.2 Four Clean Placements (`[vpn.gateway] placement = ...`)

| Placement | Implementation | Isolation Guarantee | Notes |
| --- | --- | --- | --- |
| **`off`** *(default for fresh installs)* | Gateway disabled; profiles run in `proxy-only` or local mode. | N/A | Zero Tailscale requirement; `sw vpn status` never fails with missing `gcp.json`. |
| **`local-linux`** *(accepted decision #1)* | Host `sw-vpnd` runs the `tsnet` gateway node (`sw-gateway-<host>`), DNS :53 responder, and `198.19.0.0/16` proxy on the **host network namespace** (rock-solid WAN uplink, zero route conflict with VPNs), and dials corporate targets across a Unix domain socket (`/run/sw-vpn/dial-<profile>.sock`) into a lightweight isolated Linux network namespace **`sw-vpn-gw-<profile>`** that holds **only** the VPN tunnel (`sw-vpn0`) + `/32` endpoint route. Automatic fallback to **`fwmark` + dedicated routing table (`table 4600`) + `SO_BINDTODEVICE`** if unprivileged/containerized Linux disallows `netns`. | **True OS-level kill-switch & overlapping-CIDR isolation:** OpenVPN/WireGuard routes live solely inside `sw-vpn-gw-<profile>`; the Linux host's routing table, DNS, and host Tailscale daemon are never mutated, `tsnet` never competes with pushed corporate routes, and multiple VPNs with overlapping `10.0.0.0/8` CIDRs run simultaneously in separate namespaces. | Turns your Linux workstation into a `$0/mo` split-tunnel gateway for your Mac, Linux VMs, and phones. |
| **`local-macos`** | Unified `sw-vpnd` LaunchDaemon + `tsnet` node (`sw-gateway-<host>`), with `pull-filter ignore "redirect-gateway"`, `IP_BOUND_IF` socket binding ([netenv/bind_darwin.go](../../runtime/internal/netenv/bind_darwin.go)), and optional `/etc/resolver/<domain>` fail-closed guards. | Host `en0` default route and macOS Tailscale `utun` are never modified. | Replaces legacy `native` placement seamlessly (`native` remains accepted as a backwards-compatible alias). |
| **`remote`** | Pluggable remote Linux VM gateway (retaining GCP `e2-micro` driver in `runtime/internal/workvpn/gcp/` and abstracting VM lifecycle behind a driver interface so AWS/Hetzner/existing SSH Linux hosts plug in cleanly). | Linux `nftables` + `fwmark` + BBR congestion control. | Always-on gateway when workstations sleep. |

### 6.3 Automatic Tailscale Split-DNS Reconciliation & Drift Protection

- `vpn.observe.v1` inspects local `tailscale dns status` + `tailscale status --json` and emits typed health findings:
  - `SW_VPN_SPLIT_DNS_STALE`: Split DNS route points to an offline or unknown tailnet IP.
  - `SW_VPN_ROUTE_UNAPPROVED`: Gateway's `198.19.0.0/16` subnet route is advertised but unapproved.
  - `SW_VPN_FULL_TUNNEL_CONFLICT`: A local full-tunnel interface is shadowing Tailscale while split-tunneling is enabled.
- `vpn.gateway.use.v1` (`sw vpn gateway use <off|local-linux|local-macos|remote>`) and `vpn.gateway.reconcile.v1`:
  1. Starts/verifies the new placement and confirms its `tsnet` DNS responder answers on `:53`.
  2. Resolves `tailscale-dns-oauth` through Pillar 1's `SecretReader` (honoring `policy = "ask"` / `allow`) and atomically updates Tailscale Split DNS restricted nameservers to the active gateway IP (or removes them cleanly when switching to `off`).
  3. Stops the old placement and deletes its stale ephemeral tailnet node.
  4. Refreshes macOS `/etc/resolver` or Linux `systemd-resolved` fail-closed guards.

### 6.4 Typed BP2 `VpnPackRole` Contract (Customer #1 Blueprint)

Following `daemon/bundle/src/network_role.rs`, add **`daemon/bundle/src/vpn_pack_role.rs`** (`vpn_pack_role` member in a BP2 bundle manifest):

```jsonc
{
  "vpn_pack_role": {
    "rules": [
      { "domain": "corp.example", "action": "proxy", "reason": "Internal Git, CI, and portals" },
      { "domain": "internal.example", "action": "proxy", "reason": "Staging and QA environments" },
      { "domain": "www.corp.example", "action": "direct", "reason": "Public marketing site" }
    ],
    "profiles": [
      {
        "id": "corp-vpn",
        "label": "Corp Remote Access",
        "driver": "openvpn",
        "routing_mode": "split-gateway",
        "mfa_mode": "auto",
        "otp_binding": "work-vpn-otp",
        "discover_matchers": {
          "viscosity_name_contains": ["remote_access", "corp"],
          "remote_host_suffixes": [".tools.corp.example"]
        }
      }
    ],
    "recommended_bindings": [
      { "name": "work-vpn-otp", "kind": "otp", "purpose": "2FA code for corporate VPN" },
      { "name": "tailscale-dns-oauth", "kind": "username_password", "purpose": "Tailscale OAuth client (DNS write) for split-DNS sync" }
    ]
  }
}
```

- Loaded by `daemon/swd` via `sw_extensions::Roles`, **strictly scoped to the Context** in which the pack is enrolled.
- `sw vpn discover`, `sw vpn rules sync`, and Desktop's VPN onboarding wizard automatically surface the active pack's templates, rules, and missing recommended bindings — while a user with no pack installed gets the exact same engine with manual/config rules and zero errors.

---

## 7. Lane Ownership, Touch Map & Phased Execution Plan

Every phase respects [tools/internal/lane/lanes.toml](../../tools/internal/lane/lanes.toml) so worktrees land cleanly through `make land` without cross-lane commits:

| Phase | Lanes Touched (in order) | Primary Files / Crates |
| --- | --- | --- |
| **Phase 0: Immediate Host Stabilization** | Host ops only (no code edits) | Disconnect full-tunnel Mac profile; clear dead Split DNS entry in Tailscale admin so Mac & Linux recover immediately. |
| **Phase 1: First-Class Secrets & Named Bindings** | 1. `orchestrator` (`Cargo.toml`, `boundary.toml` for `sw-family-secrets`)<br>2. `core` (`core/compute/src/secrets.rs`, `core/config/src/secrets.rs`, `daemon/swd/src/gcp_token.rs`, `daemon/swd/src/contexts.rs`, `daemon/transport/src/mcp/`)<br>3. `families` (`families/secrets/`, `families/accounts/`, `families/access/`, `families/workspace/src/fs/run.rs`)<br>4. `interfaces` (`clients/cli/pkg/cli/secrets.go`) + `shared` (`make names skills`) | Zero-leak `SecretBytes`; Tier 1 providers (`1password`, `bitwarden`, `keychain`, `secret-service`, `env-file`); kernel `secret:<context>/<binding>` Decision resource; `secrets.*` verbs + Views + `sw-secrets` skill; `workspace.run.v1` `secrets` env injection + output redaction. |
| **Phase 2: Unified VPN Engine & Binding-Backed 2FA** | 1. `core` (`core/config/src/vpn.rs`, `daemon/swd/src/vpn_profiles.rs`)<br>2. `families` (`families/vpn/src/profile_store.rs`, `profile_verbs.rs`)<br>3. `interfaces` (`runtime/internal/multivpn/`, `runtime/internal/workvpn/helper/`, `runtime/cmd/sw-vpnd/`, `clients/cli/pkg/cli/vpn*.go`, `tools/mk/` bundled `sw-openvpn`) | `routing_mode` (`split-gateway` \| `proxy-only` \| `full-tunnel`); automatic `redirect-gateway` stripping; bundled `sw-openvpn`; `otp_binding` / `password_binding` resolution via `SecretReader`; single OS helper (`dev.fairlycertain.somewhere.vpnd` / `sw-vpnd.service`); sleep/wake state machine. |
| **Phase 3: Anywhere Tailscale Split-Tunnel Gateway** | 1. `interfaces` (`runtime/internal/workvpn/tsgateway/`, `runtime/internal/workvpn/placement/local_linux.go`, `runtime/internal/workvpn/netns_linux.go`, `runtime/cmd/sw-vpnd/`)<br>2. `families` (`families/vpn/src/placement.rs`, `observe.rs`, `gateway_reconcile.rs`)<br>3. `core` (`daemon/swd/src/vpn.rs`) | Plug `multivpn.Manager` into `tsgateway` (`tsnet` + DNS :53 + `198.19.0.0/16` proxy); implement **`local-linux`** (`sw-vpn-gw` netns + `fwmark` fallback); unify **`local-macos`**; make **`remote`** non-default & pluggable; add `SW_VPN_SPLIT_DNS_STALE` drift check & `vpn.gateway.reconcile.v1`. |
| **Phase 4: BP2 `VpnPackRole` & Customer #1 Pack** | 1. `core` (`daemon/bundle/src/vpn_pack_role.rs`, `daemon/extensions/`, `daemon/swd/src/bundle_registry.rs`)<br>2. `families` (`families/vpn/src/rules.rs`, `profile_discover.rs`)<br>3. External org workpack repo (out-of-tree) | Context-scoped BP2 `VpnPackRole` manifest validation & wiring; automatic pack rule sync & profile discovery; migrate customer #1 org pack to consume core Somewhere cleanly. |
| **Phase 5: Somewhere Desktop UX** | `somewhere-desktop` repo | **Settings → Secret Providers & Bindings** manager; unified **VPN** pane (profiles + 2FA binding picker + routing mode + optional Tailscale Split-Tunnel Gateway placement switcher + Split-DNS drift banner with one-click Reconcile + domain rules table). |

---

## 8. Validation, Static Guards & Quality Gates

Every phase must pass both automated static/unit verification and adversarial edge-case tests before landing:

### 8.1 Repo & Boundary Static Checks (Run per Phase)
- **Workspace boundaries:** `make rust-boundary` (verifies `boundary.toml` Rules 1, 2, 5, 12 `<= 600` non-test lines/file, and Rule 13 `testing/boundary/api/` signatures).
- **Schema & capability hygiene:** `SOMEWHERE_SCHEMA_BLESS=1 cargo test -p <family>`, `make names skills`, `make names-check skills-check`.
- **Static AST & lint checks:** `make smoke` (runs `ast-grep` rules including `capability-literal-rust.yml`, `capability-literal-go.yml`, `workspace-output-skip-none.yml`, `no-follow-entries-in-cli.yml`, `rust-time.yml`, plus `wiring_test.go` and `golangci-lint`).
- **New permanent static check (added in Phase 1):** Add a structural test / `ast-grep` rule guaranteeing `SecretBytes` never implements `Serialize` and no verb `Output` struct in `families/secrets` or `families/vpn` exposes a `password`, `token`, `otp`, or `secret_value` field.
- **Feature completion gate:** `make targeted` once at the end of each phase (no full `pre-push` or release CI until a milestone cut).

### 8.2 Security & Correctness Test Matrix
1. **Zero-Leak Secret Audit (Phase 1):**
   - Property/unit tests verifying that `Debug`, `Display`, error messages, Operation receipts, View rows, and `workspace.run.v1` stdout/stderr (even when a command intentionally echoes `$SECRET_VAR`!) never contain the resolved secret bytes.
   - Cross-context negative test confirming `work` context cannot resolve a `personal` binding (`SW_CONTEXT_BOUNDARY_VIOLATION`) and delegated subagents are refused outside their `Sw-Delegation` ceiling.
2. **Route & DNS Isolation Proof (Phase 2):**
   - Go `-race` tests in `runtime/internal/multivpn/` verifying `redirect-gateway def1`, `redirect-gateway`, and IPv6 redirects are stripped/ignored in `split-gateway` and `proxy-only` modes.
   - Fault-injection test where OS DNS hangs/fails for the VPN server hostname, proving public-DNS fallback resolves cleanly within 3s and never deadlocks in `RESOLVE`.
   - Live macOS + Linux verification: connect a `.ovpn` profile containing `redirect-gateway def1` in `split-gateway` mode → assert `netstat -rn` / `ip route` has **zero** `0/1` or `128.0/1` override and `tailscale status` remains `online`.
3. **Cross-Host Split-Tunnel Switching Matrix (Phase 3):**
   - **`local-linux` active:** Linux host runs `sw-vpn-gw` netns + `tsnet` gateway → verify both Linux and Mac resolve a split domain to `198.19.x.x`, reach internal HTTPS over VPN, resolve public domains directly, and show zero leaks on `ip route` / host Tailscale.
   - **Switch `local-linux` → `local-macos`:** Verify `vpn.gateway.use.v1` atomically updates Tailscale Split DNS to the Mac gateway IP, drains the Linux `tsnet` node, and leaves zero stale IPs in `tailscale dns status`.
   - **Switch `local-macos` → `remote` → `off`:** Verify clean teardown and direct DNS restoration on both hosts.
4. **Org-Neutrality & Pack Proof (Phase 4):**
   - Clean-host test with **no** BP2 pack installed: `sw vpn status`, `sw vpn discover`, `sw secrets bindings` all succeed cleanly with zero org references or missing-`gcp.json` errors.
   - Pack-enrolled test: customer #1 pack activates only in its enrolled Context; rules sync and profile matching work automatically.
5. **Desktop Visual & Interaction Verification (Phase 5):**
   - `make check` in `somewhere-desktop` (design token lint + 600-line ceiling + unit tests) and headless `--snap` visual audit at `1120×860` and `860×640` on both Linux and macOS.
