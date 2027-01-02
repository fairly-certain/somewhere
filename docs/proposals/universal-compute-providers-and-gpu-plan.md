# Universal Compute Providers, Full Daytona Coverage & First-Class GPU Plan

Status: proposed (2027-01-02)
Scope: `somewhere` (`core/compute`, `contract/bp2`, `daemon/broker`, `daemon/bundle`, `daemon/swd`, `daemon/transport`, `families/compute`, `families/machines`, `clients/cli-compute`, `providers/compute/*`, `sdk/rust`, `testing/conform`) and `somewhere-providers` (`sdk/bp2`, `sdk/stdio_runtime`, `providers/{daytona,modal,boat,reference}`, `tools/qualify`, `tools/check_frames.py`).

## 1. Diagnosis: What Is Sound vs Where the Primitives Break

### What is fundamentally sound (keep and build on)
- **Crash-safe effect & fencing seam:** `OperationContext` + `AttemptKey` (excluding `fence`), `LookupContext` (type-level absence of deadline), fail-closed `WireOp::check_expected_generation`, closed `SW_*` reason codes (`contract/bp2/reasons.json`), and TLA+ <-> Rust `Rule` parity (`spec/`).
- **Confinement & credential isolation:** Blood compile-time `caps: []` / `caps: [.Stdio]`, `sw-broker` stripping caller auth headers and holding zero persistent secrets, and `IngressActuator` separation.
- **Shift-left gates:** `boundary.toml`, `clippy.toml` disallowed-methods, `ast-grep`, `testing/conform`, `sw-qualify`, `tools/check_frames.py`, and `.offcut/contracts.toml`.
- **MCP token guardrails:** `Profile::{All, Coding, Ops}`, 4 KiB first-page `tools/list`, JSON schema collapsing, 38 KiB inline cap, and `view_text.rs`.

### Systemic failures found across all 8 compute providers
Auditing every provider (`daytona`, `modal`, `boat`, `reference`, `apple`, `docker`, `firecracker`, `hostdir`) showed that the Daytona gaps are **symptoms of shared contract and primitive gaps**:

1. **Flat kind-level `Constraints` cannot represent heterogeneous providers.**
   A single cloud account (Daytona, Modal, future GPU clouds) simultaneously offers persistent containers, persistent pausable/forkable Linux VMs, Windows/macOS VMs, and **ephemeral/spot GPU sandboxes** (auto-deleted on stop, state persisted via mounted volumes). Binary kind-level `Persistence` (`Persistent | Ephemeral`) and one `Isolation` value force providers to lie about capabilities or reject entire product lines.
2. **CPU/RAM-only `Spec`, `Resource`, `Narrowing`, `PriceTier`, `Quotas`, and `PlacementRequirements`.**
   - No `gpu`, `disk_mib`, `class`, `os`, `region`, `volumes`, `egress`, `env`, `secrets`, `expose_ports`, `public`, `ephemeral`, or `lifecycle_policy` in `Spec` (`core/compute/src/identity.rs`).
   - `Narrowing` (`daemon/bundle/src/role.rs`) only narrows `architectures` and `max_memory_mib`.
   - `Resource` drops observed `cpus`, `disk_mib`, `gpu`, `region`, `class`, `expires_at`, and per-machine allowed actions. `apple`, `firecracker`, `docker`, `modal`, and `daytona` all discard hardware facts they already have (or stamp config guesses instead of reading upstream responses).
   - `ProviderEconomics` (`core/compute/src/economics.rs`) silently drops `daytona`'s `resource_quotas` and `modal`'s `gpu_usd_per_hour`, and cannot express per-region/per-class quotas, GPU SKU spot/on-demand pricing, live GPU availability, or storage pricing.
3. **Silent clamping, silent downsizing, and unenforced `max_memory_mib`.**
   - `max_memory_mib` is declared in schema/manifest yet **never enforced on allocate** in 5 of 7 allocatable providers (`daytona`, `modal`, `reference`, `docker`, `firecracker` — only `boat` and `apple` enforce it consistently).
   - `daytona` advertises `65536` MiB in its manifest but silently caps everything `> 4096 MiB` to `daytona-large` (`8192 MiB`).
   - `boat` silently downsizes `24576 MiB -> 16384 MiB` (`large`), `12288 MiB -> 8192 MiB` (`default`), and ignores requested `memory_mib` completely whenever `cfg.size` is set.
   - `boat`, `daytona`, and `modal` silently clamp TTLs and exec timeouts (`[1, 600]`), ignore `env` and `pty` on exec, ignore caller `metadata` on `Create` (while preserving it on `Restore`), and blank `external_id`/`memory_mib`/`address` in `lifecycle_transition`.
   - `sw_sdk::Allocate` (`sdk/rust/src/types.rs`) omits `metadata`, `ttl_seconds`, `reap_action`, and `lease_until`, so `docker` drops them on `allocate`.
4. **Disconnected working features & wrong wire assumptions.**
   - `remote.rs:369` sets `instance.preview = Some(remote)` unconditionally even when a bundle does not declare `preview` in `manifest.caps`.
   - `modal`'s `bridge/app.py` already implements `encrypted_ports` + `/preview`, yet `modal/main.blood` refuses `preview_resolve`.
   - `boat` accepts `region` config and advertises it in `data_locality`, yet never sends it in `POST /sandboxes`.
   - `boat` and `modal` hardcode `residency: "us"` and `jurisdiction: "us_entity"` regardless of configured region.
   - `apple` implements APFS CoW cloning in `seeds.rs` without exposing `Captures`; `firecracker` refuses `suspended`/`resuming` states that `sw-machined` already tracks and uses inconsistent create (`8/12G`) vs restore (`2/4G`) defaults.
   - `daytona` has **two distinct wire APIs** (`v0` at `https://app.daytona.io/api` and `v2` at `https://api.daytona.com`), parses flat keys from `/organizations/{id}/usage` instead of `regionUsage[]`, calls `/files/upload` instead of v0's `/files/upload-v2`, omits `X-Daytona-Organization-ID` on `api_write`, shell-wraps `cwd` instead of using toolbox `cwd`/`envs`, and returns the unsafe sandbox-wide `preview-url` token instead of port-scoped `signed-preview-url`.
5. **Broker cannot route dynamic per-sandbox origins (`toolboxProxyUrl`).**
   `sw-broker` + `Destination` map one destination name to one static base URL. Daytona's `"earth"` GPU fleet, custom regions, and BYOC runners return dynamic per-sandbox `toolboxProxyUrl` origins, breaking hardcoded `daytona-toolbox-eu` / `daytona-toolbox-us` routing.
6. **Agent discovery cliff & CLI/skill drift.**
   Agents hit a cliff between 1.5 KiB `compute-brief` (no GPUs, regions, disk, volumes, or drilldown pointers when truncated) and 35 KiB raw JSON `providers` (which `view_text.rs` does not render and which refusal hints tell agents to read). `sw compute plan` omits 10 of 14 `Requirements` flags, `sw machine create` exposes ticket-VM flags (`--seed`, `--resource-profile` hardcoded to `standard`/`solver`) instead of generic compute flags, and generated skill reference docs leave parameters blank and contradict `SKILL.md`.

---

## 2. Target Primitives & Architectural Invariants

Every phase below upholds six invariants backed by mechanical checks:

1. **Offer-centric capability model (`ComputeOffer`):** Each provider instance advertises one or more typed offers (e.g. `container`, `linux-vm`, `windows-vm`, `gpu-on-demand`, `gpu-spot`, `macos`) carrying their own `isolation`, `os`, `architectures`, `persistence`, `lifecycle_ops`, resource bounds/presets, `gpu_offers`, `regions`, `volumes`, `egress_modes`, `preview_modes`, `ssh`, `ttl_bounds`, and `exec_timeout_bounds`. `Constraints` remains as the outer envelope + instance `Narrowing` (extended to narrow `regions`, `max_cpus`, `max_memory_mib`, `max_disk_mib`, `allowed_gpus`, `max_gpu_count`, `allow_spot`, `allow_classes`, `egress_ceiling`, `max_ttl_seconds`).
2. **Parse, don't validate — zero silent clamping:**
   - Invalid combinations are unrepresentable in Rust types (`EgressPolicy` enum, `SourceSpec` enum, `LifecyclePolicy` validated constructor banning non-zero `auto_stop_s` + `auto_pause_s` together or `auto_pause_s` with `ephemeral: true`, `GpuSpec` with `NonZeroU8` count).
   - No provider may silently downsize `memory_mib`, `cpus`, `disk_mib`, or `gpu`, or silently drop a requested capability (`volumes`, `egress`, `env`, `secrets`, `spot`). If an offer cannot meet the request, fail closed before any upstream write with a typed `SW_*` code naming the exact bound.
3. **Truthful `Resource` & `Economics`:** `create`, `inventory`, `restore`, and `lifecycle.transition` populate hardware fields (`cpus`, `memory_mib`, `disk_mib`, `gpu`, `class`, `region`, `ephemeral`, `actions`, `expires_at`, `address`, `external_id`) from actual upstream state, never config guesses. One canonical `region_to_locality()` owner replaces hardcoded `"us"` strings.
4. **Origin-constrained brokered HTTP (`allowed_hosts`):** `DestinationSpec` may declare `allowed_hosts: Vec<HostPattern>` (e.g. `["*.daytona.io", "*.daytona.com"]`). `sw-broker` + `forged` validate any per-request `origin` against `allowed_hosts`, enforce HTTPS-only, block private/link-local/loopback IPs and redirects, and bind credentials strictly to the destination.
5. **Manifest-to-handler parity:** `remote.rs` wires optional traits (`Preview`, `Volumes`, `SshAccess`, `Snapshots`, `WarmPools`, `LifecycleExt`, `NetworkPolicy`) **only** when declared in `manifest.caps`. Conformance tests reject both undeclared handlers and unimplemented declared caps.
6. **Progressive-disclosure token budget for agents:**
   - **Tier 0 (`compute-brief`, `<= 2 KiB` text):** Fleet, pools, GPU SKU availability summary, and explicit drilldown pointers when trimmed.
   - **Tier 1 (`providers` filtered / `provider.describe`, `<= 1.5 KiB` text per instance via `view_text.rs`):** Compact card of offers, GPU SKUs + live headroom + $/hr, regions, bounds, and caps.
   - **Tier 2 (`sw compute plan` / `sw machine create` / typed MCP):** Full ergonomic flags and self-correcting refusal hints that quote the violated bound and closest valid offer inline.

---

## 3. Phased Execution Plan

### Phase 0: Shift-Left Guardrails & Conformance Ratchets (Prove Defects Fail First)
**Goal:** Build the mechanical checks that fail on today's bugs before modifying provider logic, so every later phase turns red tests green and regressions stay impossible.

**Changes:**
- `somewhere/testing/conform/`:
  - Add conformance checks for:
    1. `max_memory_mib` enforcement on both `allocate` and `restore` (with a planted bypass test).
    2. Zero-silent-downsize check: requesting above a provider's largest tier or unsupported `cpus`/`gpu`/`class`/`region` must fail with `SW_SPEC_UNSUPPORTED` / `SW_PROVIDER_LIMIT`, never silently allocate smaller hardware.
    3. Manifest `caps` <-> RPC handler parity check (fails today on `remote.rs:369` unconditional `preview`).
    4. `Resource` fidelity check: `create`, `inventory`, and `lifecycle.transition` must preserve `external_id`, `memory_mib`, `cpus`, `gpu`, `address`.
    5. `Create` caller `metadata` + `ttl_seconds`/`reap_action`/`lease_until` round-trip check.
- `somewhere/daemon/bundle/src/remote.rs` & `role.rs`:
  - Gate `instance.preview` (and future optional traits) strictly on `BundleCap::Preview` emitted from `manifest.caps`.
- `somewhere/clients/cli-core/src/skills_gen/` (test suite):
  - Add a shift-left test that fails if any public field in `CreateParentShape` or `Requirements` lacks a non-empty schema description or contradicts `SKILL.md`.
- `somewhere-providers/tools/`:
  - Vendor pinned Daytona v0 OpenAPI subset schemas/fixtures (from `daytona.io/docs/openapi.json` and `toolbox-openapi.json`) under `providers/daytona/testdata/` for deterministic wire-contract tests without network access.
  - Extend `tools/check_frames.py` to support explicit per-provider `in_flight` budgets (default `1`, raisable only when a provider passes concurrent-flight conformance tests).

**Testable outcomes:**
- Running new conformance checks against current `daytona`, `modal`, `boat`, `docker`, `firecracker`, `reference` reproduces the exact audited defects (unenforced `max_memory_mib`, silent downsize, dropped `metadata`, blanked `lifecycle_transition` fields, `preview` mismatch).
- `make check` in `somewhere` and `make check-bp2 check test-confinement` in `somewhere-providers` pass with planted-defect self-tests green.

---

### Phase 1: Core Compute Primitives, BP2 v2.1 Contract & Dynamic Broker Origins
**Goal:** Upgrade the shared compute vocabulary, BP2 wire contract, `sw_sdk`, and `sw-broker` so every compute dimension is first-class, strongly typed, and backwards-compatible with existing persisted journals and bundles.

**Changes (`somewhere`):**
- `core/compute/src/identity.rs`:
  - Add typed value objects: `CpuSpec` (`millicpus: NonZeroU32` with whole-core helper), `GpuModel` (normalised canonical slugs: `t4`, `l4`, `l40s`, `a10g`, `a100-40gb`, `a100-80gb`, `h100`, `h200`, `b200`, `b300`, `gb10`, `rtx-4090`, `rtx-5090`, `rtx-pro-6000`, `mi355x`, plus `Custom(String)`), `GpuSpec { count: NonZeroU8, models: Vec<GpuModel>, min_vram_mib: Option<u32>, spot: bool }`, `ObservedGpu { model, count, spot, evicted_at }`, `ComputeClass` (`Container | LinuxVm | WindowsVm | Macos | Custom(String)`), `SourceSpec` (`Default | Snapshot(String) | Image(String) | Build { dockerfile: String, context_hashes: Vec<String> }`), `VolumeMount { volume: String, mount_path: String, subpath: Option<String>, read_only: bool }`, `EgressPolicy` (`Open | BlockAll | AllowCidrs(Vec<String>) | AllowDomains(Vec<String>)`), `NetworkSpec { egress: EgressPolicy, outbound_proxy_url: Option<String>, public: Option<bool>, expose_ports: Vec<u16> }`, `SecretRef { env_var: String, secret_name: String }`, `LifecyclePolicy` (parse-don't-validate constructor enforcing mutual exclusion of `auto_stop_seconds` and `auto_pause_seconds`, and rejecting `auto_pause_seconds` when `ephemeral == true`), `Persistence` extended additively (`Persistent | Ephemeral | EphemeralOnStop`).
  - Extend `Spec` additively (`#[serde(default, skip_serializing_if = "Option::is_none")]`): `disk_mib`, `gpu`, `class`, `os`, `region`, `size`, `source_spec` (keeping legacy `source: Option<String>` alias), `volumes`, `network`, `env`, `secrets`, `lifecycle`, `kvm`.
  - Extend `Resource` additively: `cpus`, `disk_mib`, `gpu`, `class`, `region`, `ephemeral`, `expires_at`, `endpoints`, `actions` (per-machine supported verbs).
  - Add `ComputeOffer` and extend `Constraints` with `offers: Vec<ComputeOffer>`, `max_cpus`, `max_disk_mib`, `regions`, `allowed_gpus`, `max_gpu_count`, `allow_spot`, `allow_classes`, `ttl_bounds`, `exec_timeout_bounds`. Update `Constraints::refuses(&Spec)` to validate every axis fail-closed with specific `SW_*` reasons.
- `core/compute/src/economics.rs`:
  - Add `GpuOffer`, `RegionalQuota` (per-region, per-class CPU/RAM/Disk/GPU/Snapshot/Volume used/limit + `max_per_sandbox` + `allowed_gpu_types`), `StoragePricing`, and `OfferPricing` to `ProviderEconomics`.
  - Add canonical `DataLocality::from_region(region, jurisdiction)` helper (handling `eu*`, `uk*`, `ch*`, `us*`, `ap*`, `earth` -> `Global`) so no provider hardcodes `"us"`.
- `core/compute/src/traits.rs` & `core/compute/src/factory.rs`:
  - Add optional capability traits (gated by `Instance` `Option<Arc<...>>`):
    - `Volumes` (`list`, `get`, `create`, `delete`)
    - `LifecycleExt` (`pause`, `resume`, `archive`, `resize`, `fork`, `recover`, `update_policy`, `update_network`, `update_secrets`)
    - `SshAccess` (`grant`, `revoke`)
    - `Snapshots` (`list`, `get`, `create_from_source`, `delete`, `activate`, `deactivate`)
    - `WarmPools` (`list`, `create`, `update`, `delete`)
  - Extend `Preview` with optional `signed_preview(machine, port, expires_in_seconds)` + `revoke_preview(machine, port, token)`.
  - Extend `Captures` with `include_memory: bool` option on `capture`.
  - Extend `ExecRequest` documentation/semantics for `env`, `dir`, `terminal`/PTY, and explicit timeout validation.
- `sdk/rust/src/types.rs`:
  - Add `metadata`, `ttl_seconds`, `reap_action`, `lease_until`, and full `Spec` fields to `sw_sdk::Allocate`.
- `daemon/broker/src/` & `families/access/src/destination.rs` & `daemon/bundle/src/`:
  - Add optional `allowed_hosts: Vec<String>` to `DestinationSpec` and `Destination`.
  - Allow `deps.http` requests to supply an optional `origin` (scheme + host + optional port) validated by `forged` + `sw-broker`: must be `https://`, match `allowed_hosts` (exact or `*.suffix` wildcard), resolve to non-private/non-loopback/non-link-local IP (unless test loopback override in harness), and never follow redirects.
  - Extend `Narrowing` (`daemon/bundle/src/role.rs`) beyond `architectures`/`max_memory_mib` to support `max_cpus`, `max_disk_mib`, `regions`, `allowed_gpus`, `max_gpu_count`, `allow_spot`, `allow_classes`, `max_ttl_seconds`.
- `contract/bp2/` & `somewhere-providers/sdk/bp2/` & `sdk/stdio_runtime/`:
  - Bump BP2 contract additively (all new JSON fields optional with `skip_serializing_if`, preserving backwards compatibility with existing bundles).
  - Vendor updated `contract/bp2/` into `somewhere-providers`, regenerate `sdk/bp2/wire_gen.blood`, add Blood types for `ComputeOffer`, `GpuSpec`, `VolumeMount`, `EgressPolicy`, `LifecyclePolicy`, `RegionalQuota`, `GpuOffer`, and add optional `ProviderAdapter` dispatch hooks for `volumes.*`, `lifecycle.{pause,resume,archive,resize,fork,recover}`, `network.update`, `secrets.update`, `access.{preview_sign,preview_revoke,ssh_grant,ssh_revoke}`, `snapshots.*`, and `warm_pools.*`.

**Testable outcomes:**
- `cargo test -p sw-compute -p sw-bundle -p sw-broker -p sw-boundary --locked` passes (with updated `testing/boundary/api/*.txt`).
- Property tests (`proptest`) on `LifecyclePolicy`, `EgressPolicy`, `GpuSpec`, `Constraints::refuses`, and `allowed_hosts` host-matching (including SSRF planted defects: `http://`, `evil.daytona.io.attacker.com`, `169.254.169.254`, `127.0.0.1`, redirects -> all refused).
- `make check-bp2 check test-confinement test-smoke` passes in `somewhere-providers`.
- Persisted journal / `ORIGINS` compatibility tests confirm zero breaking schema changes to existing SQLite journals.

---

### Phase 2: Full Daytona v0 Provider (Complete API Coverage + v2 Seam)
**Goal:** Bring `providers/daytona` to 100% Daytona v0 capability coverage (including every feature beyond Tier 2, inferred cleanly from the official v0 OpenAPI spec), eliminate all silent clamping and hardcoding, and prepare a clean boundary for Daytona v2 (`api.daytona.com`).

**Changes (`somewhere-providers/providers/daytona/`):**
1. **Dynamic toolbox routing via `allowed_hosts`:**
   - Replace hardcoded `daytona-toolbox-eu` / `daytona-toolbox-us` split with a brokered `daytona-toolbox` destination pinned to `allowed_hosts: ["*.daytona.io", "*.daytona.com"]` (plus configurable custom/BYOC proxy host in instance config), routing every toolbox call directly to the sandbox's `toolboxProxyUrl` (fetched from sandbox DTO or `GET /sandbox/{id}/toolbox-proxy-url`). Works seamlessly for `eu`, `us`, `earth` GPU sandboxes, and BYOC regions.
2. **Complete `POST /sandbox` create payload & zero silent clamping:**
   - Support BOTH creation modes cleanly:
     - **Snapshot mode** (when `source` is `Snapshot` or explicit `size` preset): send `snapshot` (`daytona-small`/`medium`/`large`/`gpu`/`vm-*`/`windows-*` or custom snapshot), never sending conflicting `cpu`/`memory`/`disk`. Refuse fail-closed if caller asks for resources exceeding the selected snapshot without allowing image creation!
     - **Custom resource / image mode** (when caller requests custom `cpus`, `memory_mib`, `disk_mib`, `gpu`, `image`, or `build` Dockerfile, or when `memory_mib > 8192`): omit `snapshot` and send top-level `cpu`, `memory` (GiB, rounded up cleanly with exact validation or refused if non-GiB unless rounding opted-in), `disk` (GiB), `gpu`, `gpuType` (array of uppercase v0 slugs: `H100`, `H200`, `B200`, `B300`, `L40S`, `RTX-PRO-6000`, `RTX-4090`, `RTX-5090`, `MI355X`), `spot`, `buildInfo: { dockerfileContent, contextHashes }`.
   - Wire all remaining `CreateSandbox` wire fields: `user`, `env`, `labels` (preserving caller `metadata`), `secrets` (`[{ENV: org_secret}]`), `public`, `target` (defaulting to `"earth"` or omitted when `gpu > 0` and no dedicated region is pinned), `kvm`, `autoStopInterval`, `autoPauseInterval`, `autoArchiveInterval`, `autoDeleteInterval` (`0` for `ephemeral`), `ttlMinutes`, `queueTimeout`, `volumes` (`[{volumeId, mountPath, subpath}]`), `networkBlockAll` / `networkAllowList` / `domainAllowList` (mutually exclusive via `EgressPolicy`), `outboundProxyUrl`, and optional multi-node (`cpuPerNode`/`memoryPerNode`/`diskPerNode`) when requested.
   - Parse and enforce `max_memory_mib` (plus all new `Narrowing` bounds) inside `DaytonaConfig.configure()`, `allocator_apply`, and `captures_apply`.
   - Pass `X-Daytona-Organization-ID` on **both** `api_get` and `api_write`.
3. **Truthful `Sandbox` parsing & full state machine:**
   - Parse actual `cpu`, `memory` (GiB -> MiB), `disk` (GiB -> MiB), `gpu`, `gpuType`, `spot`, `spotEvictedAt`, `sandboxClass`, `target`, `toolboxProxyUrl`, `autoDestroyAt`, `volumes`, `errorReason`, `recoverable`, and `sw.generation` label across `GET /sandbox`, `GET /sandbox/{id}`, `POST /sandbox`, and `lifecycle_transition`.
   - Map all 22 v0 `SandboxState` values faithfully into `(MachineState, state_kind)` (distinguishing `paused`, `archived`, `resizing`, `snapshotting`, `forking`, `pending_build`, `pulling_snapshot`, `spot_evicted`).
   - Populate per-machine `actions` accurately: e.g. for ephemeral GPU sandboxes (`gpu > 0` or `autoDeleteInterval == 0`), advertise `delete` + `run` + `exec` + `transfer` + `preview` + `ssh`, and **omit** `stop`/`start`/`pause`/`archive`/`fork`/`capture` so `swd` refuses destructive/unsupported transitions before touching the wire.
4. **Complete control-plane capability coverage:**
   - **Lifecycle:** `stop?force=...`, `pause` (`POST /sandbox/{id}/pause`), `start`/resume (`POST /sandbox/{id}/start`), `archive` (`POST /sandbox/{id}/archive`), `recover` (`POST /sandbox/{id}/recover`), `resize` (`POST /sandbox/{id}/resize`), `fork` (`POST /sandbox/{id}/fork`, Linux VM only), `snapshot` (`POST /sandbox/{id}/snapshot` with `includeMemory` for hot VM snapshots), live policy updates (`autostop`/`autopause`/`autoarchive`/`autodelete`/`ttl`), `network-settings`, `public/{isPublic}`, `secrets`.
   - **Access & security:** Switch default `preview_resolve` to port-scoped **`GET /sandbox/{id}/ports/{port}/signed-preview-url?expiresInSeconds=...`** (plus `expire` revocation) with name->ID resolution first, eliminating the sandbox-wide `x-daytona-preview-token` exposure on ports 22222/2280/33333! Add `ssh.grant` (`POST /sandbox/{id}/ssh-access`) and `ssh.revoke` (`DELETE /sandbox/{id}/ssh-access`).
   - **Volumes, Snapshots & Warm Pools:** Wire `volumes.{list,get,create,delete}` (`/volumes`), `snapshots.{list,get,create,delete,activate,deactivate}` (`/snapshots`), and `warm_pools.{list,create,update,delete}` (`/warm-pools`).
5. **Toolbox upgrades:**
   - Switch single-file upload to v0's canonical `POST /{id}/files/upload-v2?path=...` (with fallback check if an older runner returns 404).
   - Pass `cwd` and `envs` natively to `POST /{id}/process/execute` (removing shell-wrapping for `dir`).
   - Wire PTY sessions (`/process/pty`) and stateful async sessions (`/process/session`) where exec requests `terminal` or streaming.
   - Surface declared `exec_timeout_bounds` and fail closed instead of silently clamping out-of-range timeouts.
6. **Live Org Discovery & Economics:**
   - Parse `GET /organizations/{id}/usage` `regionUsage[]` (per-region, per-`sandboxClass` CPU/RAM/Disk/GPU usage & quotas, `maxCpu/Memory/DiskPerSandbox`, `allowedGpuTypes`, `totalSnapshotQuota`, `totalVolumeQuota`) alongside legacy top-level fallback.
   - Call `GET /organizations/{id}/available-sandbox-classes` and `GET /organizations/{id}/gpu-capacity` (cached 5s upstream) to emit real-time `ComputeOffer`s and `GpuOffer`s (on-demand + spot availability and pricing across all 9 v0 GPUs + `"earth"`).
   - Derive `DataLocality` from region via the shared locality mapper.
7. **Daytona v2 Readiness (`api.daytona.com`):**
   - Keep v0 wire codecs isolated in `providers/daytona/v0_wire.blood` so a sibling `providers/daytona-v2` bundle (for `https://api.daytona.com` `snake_case`, MiB, `/sandboxes/gpu`, `/sandboxes/macos`, `/gpu-catalog`, `/orgs/{id}/limits`, v2 toolbox `/processes` + `/files/upload`) can be added cleanly without ever mixing v0 and v2 paths or schemas.

**Testable outcomes:**
- Full unit + FakeBroker test suite in `providers/daytona/daytona_tests.blood` and `tools/test_smoke.py` covering every v0 endpoint, all 9 GPU types, `spot`, `target: "earth"`, mutual-exclusion refusals, `regionUsage[]` parsing, `signed-preview-url`, `volumes`, `snapshots`, `resize`/`pause`/`fork`/`archive`, and `allowed_hosts` routing.
- `sw-qualify --provider daytona --tier full` passes on Tier 2 account (plus live GPU + volume + custom-size checks gated on Tier 2 GPU credits, with non-Tier-2 features like Tier 3 egress overrides & KVM verified against OpenAPI fixtures in FakeBroker).

---

### Phase 3: Bring Modal & Boat Up to Full Parity (Cloud BP2 Providers)
**Goal:** Eliminate the exact same clamping, dropped-field, and disconnected-feature bugs in `modal` and `boat` so GPU and large-CPU placement works cleanly across all cloud providers.

**Changes (`somewhere-providers/providers/modal/` + `bridge/app.py`):**
- Parse and enforce `max_memory_mib` (and all new `Narrowing` bounds) in `ModalConfig.configure()`, `allocator_apply`, and `captures_apply`.
- Wire `Spec.gpu` (`GpuSpec` count, canonical model preference list -> Modal `"A100,H100"` fallback string or `"H100:2"`, case-insensitive lookup, fail closed on unknown GPU instead of `$0.00` rate), `Spec.cpus` (fractional millicpus), `Spec.disk_mib` (if supported/ephemeral disk), `Spec.region` / `cloud`, `Spec.source` (`Image` / `Snapshot`), `Spec.env`, `Spec.secrets`, `Spec.volumes` (`modal.Volume` / `network_file_systems`), `Spec.network` (`block_network`, `cidr_allowlist`, `encrypted_ports`, `unencrypted_ports`), `Spec.lifecycle` (`idle_timeout` vs hard `timeout` — fail closed or surface fixed-wall-clock semantics instead of silently accepting `ttl_mode = "sliding"`).
- **Connect already-built previews:** Wire `preview_resolve` in `modal/main.blood` to `bridge/app.py`'s existing `/v1/sandboxes/{id}/preview` + `encrypted_ports` and declare `"preview"` in `manifest.caps`.
- Fix `bridge/app.py` correctness bugs: stop swallowing exceptions in `list_sandboxes` and `delete_sandbox`, bump `generation` on state change, honour `force` on `stop`, stop fabricating `im-empty-<hex>` on snapshot, delete underlying Modal image objects on `delete_snapshot`, and return full `Resource` fields (`cpu`, `memory_mib`, `gpu`, `region`, `tunnels`, `external_id`, `address`) on every response including `lifecycle_transition`.
- Complete `Modal` economics: emit structured `ComputeOffer`s (including `builder` 16 GiB + continuous CPU/RAM range) and `GpuOffer`s (`T4`..`B200` with `gpu_max_count`), real `DataLocality` from `cfg.cloud_region`, and real `account_scope`.
- Wire `volumes.*` (Modal Volumes CRUD) and native `env` on `exec`.

**Changes (`somewhere-providers/providers/boat/`):**
- Fix silent downsizing: `memory_mib_to_boat_type` must **ceiling-select** the smallest available machine type `>= requested_mem_mib` (never downsize `24576 -> 16384` or `12288 -> 8192`) and never ignore `requested_mem_mib` when `cfg.size` is set as a default fallback. Fail closed if `requested_mem_mib` exceeds the largest available type.
- Actually send `cfg.cloud_region` (or `Spec.region`) in `POST /sandboxes` and derive `DataLocality` from region instead of hardcoding `"us"` / `"us_entity"`.
- Parse dynamic machine types from Boat's `/limits` response into `ComputeOffer`s instead of hardcoding only 4 names and guessed price ratios.
- Preserve caller `metadata` on `Create`, pass `env` on `exec`, fix `parse_resource_or_fallback` to read `memoryGB`/`memory_gb`, return full `Resource` fields in `lifecycle_transition`, preserve `archived`/`suspended`/`paused_disk` in `state_kind`, and fail closed on out-of-range TTL/exec timeouts instead of silently clamping.

**Changes (`somewhere-providers/providers/reference/`):**
- Enforce `max_memory_mib` and all `Narrowing` rules, support `Spec.cpus`/`gpu`/`disk_mib`/`volumes`/`egress`/`ephemeral`, align `verbs` with `Engine.capture`/`restore`, and serve as the gold-standard conformance reference for every new BP2 capability.

**Testable outcomes:**
- `testing/conform` passes across `daytona`, `modal`, `boat`, and `reference` with zero skipped capability/clamping checks.
- Cross-provider GPU placement tests prove `placement.plan.v1` compares Daytona (`earth`, on-demand + spot) vs Modal (on-demand, per-second) on the same `GpuSpec` and selects accurately by cost, headroom, and persistence requirements.

---

### Phase 4: Local Compute Providers Parity (`apple`, `docker`, `firecracker`, `hostdir`)
**Goal:** Close every local-provider parity gap found in the audit so local and remote providers obey the exact same invariants.

**Changes (`somewhere/providers/compute/`):**
- **`docker`:**
  - Wire updated `sw_sdk::Allocate` so `metadata`, `ttl_seconds`, `reap_action`, and `lease_until` are persisted on `allocate` (not just `restore`).
  - Enforce `max_memory_mib` (and `Constraints::refuses`) in `allocate()` / `ensure()`.
  - Pass `Spec.cpus` (`NanoCpus`), `Spec.gpu` (`HostConfig.DeviceRequests` for NVIDIA/CDI GPUs when host Docker advertises GPU runtime!), `Spec.volumes` (validated binds/named volumes), `Spec.network` (`NetworkMode: "none"` for `EgressPolicy::BlockAll`, port bindings), and `Spec.env` on create.
  - Report actual `cpus`, `memory_mib`, `gpu`, and crate-level `LocalFreeEconomics` directly from the Docker provider.
- **`firecracker`:**
  - Add `max_memory_mib` (and `max_cpus`) to `Configuration` and `constraints()` narrowing.
  - Unify create and restore defaults, honour `spec.cpus` on `RestoreInto::New`, and merge `ttl_seconds` in `merge_machine_metadata`.
  - Expose `sw-machined`'s existing suspend/resume states cleanly via `LifecycleExt` (`pause`/`resume`) instead of refusing them.
  - Report real `cpus`, `memory_mib`, and `disk_mib` on `Resource`, and replace the synthetic `available_mib / 1024` `active_sandboxes` quota hack with real `RegionalQuota` memory/CPU headroom.
- **`apple`:**
  - Report `Machine.cpus` and `Machine.disk_size` (already deserialised in `tools.rs`) on `Resource`.
  - Persist/honour `metadata`, `ttl_seconds`, `reap_action`, and `lease_until`.
  - Expose `Captures` backed by `seeds.rs`'s existing APFS CoW `/bin/cp -c` cloning (and opt-in `volumes` / directory mounts where policy permits).
  - Support `request.force` stop where appropriate and remove implicit `<alpha>-<digits>` `SOMEWHERE_TICKET` magic from generic compute providers (keep ticket env injection inside the ticket provisioning family).
- **`hostdir`:**
  - Report host CPU/RAM/GPU capabilities in `ComputeOffer` / `Resource` (so agents know when a local hostdir has an attached GPU like Apple Silicon Metal / Linux CUDA) without weakening `Allocation::Enroll` or `Isolation::Process`.

**Testable outcomes:**
- Every local provider passes the Phase 0 conformance suite (`max_memory_mib`, zero silent clamping, `Resource` fidelity, `metadata`/TTL round-trip).
- `make targeted` passes across `core/compute`, `providers/compute/*`, and `daemon/swd`.

---

### Phase 5: Placement Engine, Machine Lifecycle & Token-Efficient Agent Surface
**Goal:** Make the entire compute matrix — CPU, GPU, spot, ephemeral, VMs, containers, volumes, egress, previews, SSH, snapshots — effortless and token-efficient for both humans and agents to discover and invoke.

**Changes (`somewhere`):**
1. **Placement engine (`families/compute/src/`):**
   - Extend `Requirements` with `cpus`, `disk_mib`, `gpu: Option<GpuRequirement>`, `allow_spot: Option<bool>`, `class`, `os`, `volumes_required: Option<bool>`, `egress`, `preview_required: Option<bool>`, `ssh_required: Option<bool>`, `ephemeral_ok: Option<bool>`.
   - Add `WorkloadShape` variants: `GpuTrain`, `GpuInfer`, `SpotBatch` (in addition to `BurstCpu`, `Interactive`, `LongBuild`, `Fanout`).
   - Evaluate candidates against `ComputeOffer`s + `GpuOffer`s + `RegionalQuota` headroom (so placement picks e.g. Daytona `earth` spot H100 vs Daytona on-demand vs Modal H100 with exact $/hr, live card count, and ephemeral-vs-persistent awareness).
   - Add typed `ReasonCode` variants (`NoMatchingGpu`, `GpuCapacityExhausted`, `SpotUnsupported`, `ClassUnsupported`, `DiskTooLarge`, `CpusTooLarge`, `VolumesUnsupported`, `EgressPolicyUnsupported`) with inline remediation data.
2. **Decouple generic compute creation from ticket-VM profiles (`families/machines/src/`):**
   - Replace hardcoded `"standard" => (8, 12288)` / `"solver" => (16, 24576)` in `stages/profile.rs` with configurable named profiles backed by full `ComputeSpec` (retaining `"standard"` and `"solver"` as backwards-compatible defaults, plus adding generic compute flags directly on `machine.create.v1`).
   - Expose first-class verbs for the new optional capabilities (auto-registered cleanly under skill groups in `clients/cli-core/src/skills_gen/groups.rs`):
     - `machine.resize.v1`, `machine.pause.v1`, `machine.resume.v1`, `machine.archive.v1`, `machine.fork.v1`, `machine.network.v1`, `machine.ssh.v1`
     - `volume.create.v1`, `volume.list.v1`, `volume.delete.v1`
     - `snapshot.create.v1`, `snapshot.list.v1`, `snapshot.delete.v1`
     - `provider.describe.v1` (single-instance / filtered compact capability card)
3. **Token-efficient 3-tier discovery (`daemon/transport/src/mcp/view_text.rs`, `families/compute/src/compute_brief*.rs`):**
   - **Tier 0 (`compute-brief`, `<= 2 KiB`):** Add compact GPU SKU summary line, preserve explicit `truncated: ["pools", ...]` + `drilldown: "sw provider describe <id>"` when `shrink_to_budget` trims anything, and fix `cli-compute`'s `BriefPool` struct drift (`profiles_omitted`).
   - **Tier 1 (`view_text.rs` for `providers` & `placements` + `provider.describe`):** Render filtered `providers?instance=<id>` and `providers?gpu=true` as `<= 1.5 KiB` plain-text capability cards (offers, CPU/RAM/disk/GPU ranges, live spot/on-demand headroom, $/hr, regions, caps, bounds) instead of 35 KiB indented JSON.
   - **Self-correcting error hints (`core/compute/src/error.rs`):** Replace every `"Read the providers View"` hint with exact inline bounds + compact filtered command (`sw provider describe <instance>` or `sw compute plan --gpu <sku>`).
4. **Expressive 1-shot CLI & zero-drift skills (`clients/cli-compute/`, `clients/assets/skills/`):**
   - Wire full flags onto `sw compute plan` and `sw machine create`:
     - `--cpus`, `--memory` (accepts `8GiB` or `--memory-mib`), `--disk`, `--gpu <MODEL[:COUNT]>` (e.g. `--gpu H100:2` or `--gpu H100,A100`), `--spot`, `--class`, `--region`, `--size`, `--image` / `--snapshot` / `--dockerfile`, `--volume <NAME:/mount[:subpath]>`, `--egress <open|block|cidr:...|domain:...>`, `--proxy-url`, `--env KEY=VAL`, `--secret ENV=SECRET`, `--port`, `--public`, `--ephemeral`, `--auto-pause`, `--auto-archive`, `--ttl`.
   - Add `sw volume {create,list,delete}`, `sw machine {resize,pause,resume,archive,fork,ssh,network}`, `sw provider describe <id>`.
   - Run `SOMEWHERE_SCHEMA_BLESS=1 cargo test`, `SOMEWHERE_API_BLESS=1 cargo test -p sw-boundary --test api`, and `make names skills` — resolving all blank parameter descriptions and the `SKILL.md` vs `placement.plan.v1.md` contradiction.

**Testable outcomes:**
- Token-budget regression test asserts:
  - `compute-brief` stays `<= 2 KiB` even with 16+ providers and full GPU catalogues.
  - `view_text` rendering of `providers?instance=daytona` stays `<= 1.5 KiB` while containing all offers, GPUs, regions, quotas, and caps.
  - `tools/list` first page stays `<= 4 KiB` under `coding` and `ops` profiles (new verbs grouped cleanly so coding profile stays lean).
- `sw-eval` Tier 0 + Tier 1 pass; skill-drift CI test passes with zero undocumented parameters.

---

### Phase 6: Qualification Suite Expansion & Live Verification
**Goal:** Extend `sw-qualify` so every new capability has repeatable, zero-leak live verification and regression diffing.

**Changes (`somewhere-providers/tools/qualify/` & `somewhere/docs/provider-qualification.md`):**
- Add capability-gated qualification check groups (auto-skipped only when a provider's manifest explicitly declares the capability absent, never silently skipped when declared):
  - `sizing.*`: exact CPU/RAM/disk allocation, verified inside guest (`nproc`, `/proc/meminfo`, `df`), plus over-limit fail-closed refusal.
  - `gpu.*`: GPU allocation (`nvidia-smi` / `rocm-smi`), `spot` opt-in, ephemeral stop-deletes semantics, and persistence via mounted `volume`.
  - `volumes.*`: create volume -> mount on sandbox A -> write file -> destroy sandbox A -> mount on sandbox B -> verify SHA-256 -> delete volume.
  - `lifecycle_ext.*`: `pause`/`resume` (VM), `resize` (live memory/CPU/disk bump), `fork` (CoW isolation check), `archive`/restore.
  - `access.*`: port-scoped `signed-preview-url` (verify token works on target port and fails on other ports / after revoke), `ssh` token grant & revoke.
  - `egress.*`: `block_all` denies outbound HTTP; `allow_domains` permits allowlisted host and blocks others (gated on org tier capability).
  - `env_secrets.*`: `env` reaches process; `secrets` injects only on allowlisted outbound HTTPS host.
- Guarantee cleanup tracks volumes, snapshots, warm pools, and SSH tokens alongside machines (`cleanup_ok: false` if anything leaks).

**Testable outcomes:**
- `tools/scripts/test-provider-qualify.sh` passes against the fake `sw` shim for all new check groups including leak detection.
- Live `sw-qualify` runs cleanly against `daytona` (Tier 2), `modal`, `boat`, and local providers with `0` leaked resources (`sw provider list --refresh`).

---

## 4. Confirmed Design Decisions

All four decisions are confirmed and locked for implementation:

1. **Daytona v0 first, v2 isolated:** Build complete **v0** (`https://app.daytona.io/api`, where Tier 2 + full GPU/spot exist today) in Phase 2, keeping v0 wire codecs isolated in `v0_wire.blood` so a sibling `daytona-v2` (`https://api.daytona.com`) codec/bundle can ship cleanly once Daytona finishes v2 GPU rollout, with zero mixing of v0 and v2 paths or schemas.
2. **Ephemeral GPU `stop` safety:** Refuse `sw machine stop` on ephemeral GPU sandboxes by default (`SW_ACTION_DESTRUCTIVE_EPHEMERAL`, pointing to `sw machine destroy --yes`) rather than letting `stop` silently delete the sandbox.
3. **CPU units on the wire:** Represent `Spec.cpus` as `millicpus: NonZeroU32` (with whole-core parsing/formatting helpers) so Modal fractional CPUs (`0.5`, `1.5`) and integer-core providers (Daytona, Firecracker, Apple, Boat) share one lossless type; integer-only providers refuse non-whole millicpus fail-closed.
4. **MCP profile budget:** Keep the `coding` MCP profile tight (`<= 4 KiB` first page) by placing `volume.*`, `snapshot.*`, `provider.describe`, and extended lifecycle verbs (`pause`, `resume`, `archive`, `resize`, `fork`, `ssh`, `network`) in `ops`/`all` profiles while exposing every verb via the `sw` CLI in all sessions.

---

## 5. Execution & Verification Workflow

### 5.1 Subagent Roster & Responsibilities

| Role | Harness & Target | Settings | Responsibility |
| --- | --- | --- | --- |
| **Orchestrator (this thread)** | Antigravity (`gemini-4-neon`) | `thought_level: "high"` | Owns phase sequencing, cross-repo BP2 contract sync, lane/worktree coordination, verification synthesis, review triage, and final integration. |
| **Implementation workers** | `delegate_task` -> `pi` (`fireworks/accounts/fireworks/routers/deepseek-v4p1-flash-1214-ultrafast`) | `options: { "thinking": "max" }`, `role: "implementation"` | Executes scoped vertical slices (crate/provider/test/fuzz changes) in isolated worktrees (`isolation: "worktree"`) with dedicated `CARGO_TARGET_DIR` when running in parallel. |
| **Research workers** | Native `invoke_subagent` (`self`, read-only brief) | `Model: "Gemini Helium (High)"` | Live API/OpenAPI verification (Daytona v0/v2, Modal SDK, Boat API), crate/schema deep-dives, and targeted doc checks without polluting orchestrator context. |
| **Checkpoint reviewers** | Fresh `delegate_task` -> `antigravity` (`gemini-4-carbon`) | `options: { "thought_level": "high" }`, `role: "review"` | Independent architectural, correctness, security, and token-efficiency review at the end of every major checkpoint (never reusing the implementer thread). |

### 5.2 Repository, Lane & Worktree Discipline
- **Respect uncommitted work:** `/Users/micheal/Development/fairly-certain/somewhere` currently has in-progress `file_transfer` changes on its working tree. All `somewhere` implementation delegates launch with `isolation: "worktree"` (branched cleanly from `HEAD`) so uncommitted edits are never mixed or overwritten.
- **Respect `lanes.toml`:** Parallel `somewhere` work respects ownership in `tools/internal/lane/lanes.toml` (`core`, `families`, `providers`, `interfaces`, `checks`, `scenarios`) and uses per-worker `CARGO_TARGET_DIR` so concurrent Cargo invocations never stall on build locks.
- **Atomic phase commits:** Small conventional commits (`feat(phase-N): ...`, `fix(phase-N): ...`, `test(phase-N): ...`) kept strictly inside their owning repository (`somewhere` vs `somewhere-providers`), never bypassing pre-commit/pre-push hooks (`--no-verify` forbidden).
- **BP2 contract sync rule:** Whenever `somewhere/contract/bp2/` changes, vendor verbatim into `somewhere-providers/contract/bp2/`, update `contract/bp2/index.json` digest, regenerate `sdk/bp2/wire_gen.blood` via `make gen-bp2`, and verify `make check-bp2` before any provider edits begin.

### 5.3 Mandatory Pre-Review Quality Gate (Before Every Carbon High Review)
No checkpoint is sent to Carbon High until **all five layers** below are green and captured in the checkpoint packet:

1. **Static checks, confinement & schema ratchets:**
   - `somewhere`: `make smoke` (formatting, `clippy` + `disallowed-methods`, `ast-grep` + `ast-grep_test.sh` if rules changed, lane/boundary checks, `cargo test -p sw-boundary --locked`), `make doc-links spellcheck` on touched docs, and `SOMEWHERE_SCHEMA_BLESS=1` + `make names skills` whenever verbs/schemas change.
   - `somewhere-providers`: `make check-bp2 check lint test-confinement` (BP2 digest & `wire_gen.blood` drift, `tools/check_frames.py` + `--self-test`, compile-time Blood `caps: []` / `caps: [.Stdio]` confinement).
2. **Planted-defect proofs:**
   - Every new high-risk guard (`max_memory_mib` enforcement, zero silent downsizing, `BundleCap` parity, `allowed_hosts` SSRF rejection, ephemeral GPU `stop` refusal, mutually exclusive `EgressPolicy`/`LifecyclePolicy`, skill/CLI drift check) is proven by planting the defect once, observing the exact test fail, and restoring the fix.
3. **Property-based testing (`proptest`):**
   - Deterministic property suites (printing one copy-pasteable replay seed on failure) for:
     - `ComputeSpec`, `CpuSpec` (`millicpus`), `GpuSpec`, `EgressPolicy`, `LifecyclePolicy` parse-don't-validate invariants and JSON round-trips.
     - `Constraints::refuses` and `Narrowing` monotonicity (narrowing can only restrict, never widen).
     - `sw-broker` `allowed_hosts` origin matcher (host suffix boundaries, port/scheme rejection, IP/CIDR/IPv6-mapped rejection, redirect rejection).
     - `DataLocality::from_region` and `compute-brief` staged budget shrinking (`<= 2 KiB` invariant across randomised provider fleets).
     - `placement` candidate ranking & cost/headroom monotonicity across mixed CPU/GPU/spot/persistent offers.
4. **Fuzzing & fuzzy-error fault injection:**
   - Rust `cargo-fuzz` targets under `somewhere/fuzz/fuzz_targets/` (`make rust-fuzz`), adding targeted harnesses for:
     - `compute_spec_decode` (untrusted JSON -> `Spec`/`Requirements`/`ComputeOffer` decode + `Constraints::refuses`).
     - `broker_origin_check` (arbitrary `origin` + `allowed_hosts` combinations proving zero SSRF bypasses).
     - `bp2_compute_envelope` (malformed BP2 NDJSON frames, 4 MiB boundary, chunked streams).
   - **Fuzzy upstream error & malformed-response testing** in `somewhere-providers` (`blood test --dev`, `blood test --release`, and `tools/test_smoke.py` `FakeBroker`): inject truncated/non-JSON error bodies, HTTP `400/401/402/404/409/412/422/429/500/501/503`, malformed `generation` (string/float/null/negative), missing/unexpected `SandboxState`, partial `regionUsage[]`, invalid/evil `toolboxProxyUrl`, spot eviction mid-exec (`spotEvictedAt`), and pipe EOF/restart recovery.
5. **Instance testing, conformance & live service benchmarking:**
   - Out-of-process BP2 conformance (`somewhere/testing/conform/`) across `daytona`, `modal`, `boat`, and `reference` with real `sw-broker`, macOS `sandbox-exec` / confinement, manual clock, and pipe fault injection.
   - Real-world provider instance testing & benchmarking via `sw-qualify` (`make provider-qualify PROVIDER=<name> TIER=<smoke|standard|full> OUT=qualify BASELINE=<prev.json>`):
     - Benchmark and record create latency (p50/p95), exec round-trip overhead, transfer upload/download MB/s (`0B`, `100K`, `5M`, `20M`), preview/signed-preview latency, volume mount/persist round-trip, and GPU allocation + `nvidia-smi` startup latency against live Daytona (Tier 2), Modal, Boat, and local providers where accessible.
     - Always verify `cleanup_ok: true` and `0` leaked resources (`sw provider list --refresh`) after every live run, and save scorecards outside Git (`~/.local/state/somewhere/qualify/` or scratch) for `--baseline` regression diffing.

### 5.4 Major Checkpoints & Carbon High Review Cadence

Each checkpoint finishes with a fresh **Carbon High** (`antigravity` / `gemini-4-carbon`, `thought_level: "high"`) review subagent receiving: (a) the checkpoint brief and invariants, (b) the exact git diff / commit range, (c) full static + property + fuzz + conformance + benchmark results, and (d) any prior review findings/objections on re-check. Blocking findings are fixed by Pi DeepSeek workers (or small fixes directly) and re-checked before moving to the next checkpoint.

| Checkpoint | Phases Covered | Key Verification & Benchmark Evidence | Carbon High Review Focus |
| --- | --- | --- | --- |
| **CP-1** | Phase 0 (Shift-left guardrails) | Planted-defect red/green proofs across `testing/conform`, `remote.rs` `BundleCap::Preview`, `check_frames.py`, skill-drift gate, Daytona OpenAPI fixtures. | Conformance completeness, zero false positives, no weakened ratchets. |
| **CP-2** | Phase 1 (Core primitives, BP2 v2.1 & broker `allowed_hosts`) | `proptest` + `cargo-fuzz` (`compute_spec_decode`, `broker_origin_check`, `bp2_compute_envelope`), `sw-boundary` API diff, `ORIGINS`/journal compat tests, `make check-bp2 test-confinement`. | Type-level unrepresentability, SSRF/confinement soundness in `sw-broker`, backwards compatibility with persisted journals & older bundles. |
| **CP-3** | Phase 2 (Full Daytona v0 + v2 seam) | Complete FakeBroker fuzzy-error matrix, OpenAPI fixture parity, live Tier 2 `sw-qualify` (`sizing`, `gpu`, `volumes`, `access`, `lifecycle_ext`, transfer & startup benchmarks, 0 leaks). | Wire accuracy vs v0 OpenAPI, zero silent clamping, `signed-preview-url` security, ephemeral GPU safety, v0/v2 isolation. |
| **CP-4** | Phase 3 (Modal, Boat & Reference parity) | Cross-provider conformance (`modal`, `boat`, `reference`), fuzzy error injection, live `sw-qualify` + Daytona vs Modal GPU benchmark comparison (0 leaks). | Modal GPU/preview/bridge error handling, Boat ceiling sizing & region routing, uniform `Resource`/`Economics` truthfulness. |
| **CP-5** | Phase 4 (Local providers: `docker`, `firecracker`, `apple`, `hostdir`) | Local provider conformance suite, `make targeted` across `providers/compute/*`, Docker GPU/offline & Apple APFS CoW capture tests. | Local/remote invariant symmetry, `sw_sdk::Allocate` completeness, zero ticket-VM leakage in generic providers. |
| **CP-6** | Phase 5 & Phase 6 (Placement, CLI, token-efficient agent surface & full qualification) | Token-budget assertions (`compute-brief <= 2 KiB`, `providers?instance <= 1.5 KiB`, `coding` MCP first page `<= 4 KiB`), `sw-eval` Tier 0/1, full `sw-qualify` baseline suite across all providers. | Agent ergonomics & token efficiency, self-correcting error messages, placement accuracy across mixed CPU/GPU/spot/ephemeral fleets, zero leaks. |

---

## 6. What's Next

1. Launch **CP-1 (Phase 0)** implementation via Pi DeepSeek V4.1 Flash 1214 Ultra-fast (`thinking: "max"`) in isolated worktrees across `somewhere` and `somewhere-providers` (with Helium High researching any OpenAPI edge cases on demand).
2. Run the Phase 0 planted-defect + static verification battery and send **CP-1** to **Carbon High** for review.
3. Proceed sequentially through **CP-2 -> CP-3 -> CP-4 -> CP-5 -> CP-6**, verifying static checks, property tests, fuzz/fuzzy-error tests, conformance, and live `sw-qualify` benchmarks before each Carbon High checkpoint review.
