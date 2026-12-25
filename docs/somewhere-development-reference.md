# Somewhere development reference

Read the answer for your task, then follow its linked procedure. Check the installed Somewhere version and live state before changing machines.
The [documentation index](README.md) covers other topics.

## Orientation

Check `sw version`, `sw doctor`, `sw provider list` and `sw machine list` for binary, role, provider, locality and targets.
Use a provider-qualified machine (`kind/name` or `instance/name`) when names overlap. Run application work inside the guest with `sw exec` or inspect/edit guest files with `sw fs read|write|patch|ls` and `sw machine cp`.
Reconcile declarative TypeScript blueprints (`somewhere.env.ts`, `blueprints/*.env.ts`) with `sw env diff|up|down`.
See [execution and guest files](cli/exec.md), [remote providers](machines/remote-providers.md) and [provider setup](machines/README.md#compute-providers-and-sdks).

## Configuration and host updates

`sw config show` reports effective settings and their sources. `sw config explain KEY` includes scope and application timing.
Precedence is embedded defaults, global config (`~/.config/somewhere/config.toml`), project config (`<repo>/somewhere.toml`), explicit config, then `SOMEWHERE_*` environment overrides.
`sw update` verifies signed `release-manifest.json` releases offline over HTTPS across `stable`, `beta` and `canary` (`--channel`, `--stage-only`, `--wait-for-drain`, `--if-idle`), or installs local builds via `make dev-install` (`sw update --from dist --apply-daemon`). Run `sudo sw update finalize-privileged` only when a release changes a root-owned helper.
Read [configuration](cli/config.md) before changing provisioning, update or scheduled settings, and the [release runbook](contributing/releases.md) when cutting or promoting releases.

## Machine creation and branch selection

A branch or ticket key does not prove that a branch exists. Verify every repository's selected branch and commit after creation.
Apple uses stopped, published base disks. Omit `--from`. The base does not need to run.
Follow [host operations](machines/operations.md) for provider prerequisites and lifecycle checks.

## Base refresh and inherited state

Audit repository state first. Refreshes prepare future machines. Existing machine disks and local data remain independent.
Linux imported bases support [code-only refresh, freshness and rollback](machines/base-refresh.md).
Use the selected [provider workflow](machines/README.md#compute-providers-and-sdks).

## AWS sessions

`sw aws session` shows the source session as `swd` last verified it, and `--refresh` verifies it now. The user renews it through interactive `sw aws login`, then syncs the selected temporary profile.
Seeds never receive those credentials.

## Builds and local services

Read the [guest service guide](guest/local-services.md) for local overrides, bounded builds and memory diagnosis.

## Work VPN and reachability

Check `sw vpn status`, `sw vpn gateway verify` and the client route separately.
Tailnet membership does not establish work VPN authentication or accepted routes.
Use the [gateway runbook](vpn/work-vpn-gateway.md) for multi-VPN configuration, operations and recovery.

`sw-netd` serves the `sw.net.v1` multi-VPN control plane, Split-DNS router, optional Tailscale Split-Tunnel Gateway, and `--compat-vpnd` compatibility bridge (`sw-netd serve`, `sw-netd helper plan|verify|install|uninstall`).
Manage scoped per-sandbox data-plane sockets with `sw vpn uplink create --profile <id>`, `sw vpn uplink list`, and `sw vpn uplink revoke <uplink-id>`.
When fetching or tidying private Go dependencies in `runtime/` (such as `github.com/fairly-certain/somewhere-net`), set `GOPRIVATE=github.com/fairly-certain/*`.

## Disk size and caches

Distinguish logical capacity from allocated space. Sparse files and APFS clones make file length an unreliable measure of physical cost.
Check [Apple disk generations](machines/apple-container.md) or [Linux storage](runtime/storage/storage.md) before pruning caches or recovery inputs.

## Development structure and verification

Keep CLI adapters thin and domain behaviour in its owning package. Use the shared process boundary and generated app contract.
Read [CLI architecture](../clients/cli/README.md), [Desktop app architecture](https://github.com/fairly-certain/somewhere-desktop/blob/main/docs/architecture.md), [client boundaries](../clients/core/README.md) or the [API contract](../contract/README.md) for the affected area.
The [contributor guide](contributing/README.md) owns checks and commit policy. [Runners](contributing/github-actions-runner.md) owns CI and signing prerequisites.

## Check tiers

Run `make smoke` after every change. It compiles every crate and Go package touched, then formats, lints and tests only what the change touches, with the unit tests of the direct dependants. A small change takes under a minute warm.
Run `make targeted` once at the end of a feature. It adds the crash-sweep files, extra tests and gates that the change reaches, from the map in `tools/internal/checktier/targets.go`. A path that the map cannot place runs the whole sweep. Targeted runs no live gate. It prints each live gate command that the change reaches for the owner to approve.
Both tiers measure the change from the merge base with `origin/main`, committed or not. `BASE=HEAD` measures the working tree alone, and `PLAN=1` prints the choice without running it.
The full gates run only at a milestone cut with the owner's permission: `make pre-push`, the whole kill gate, the Mac gate and the live Firecracker gates. The kill gate keeps a pass record for each scenario under `target/live-docker-kill/passes` and resumes from it. `SOMEWHERE_DOCKER_KILL_FRESH=1` ignores the records. `SOMEWHERE_DOCKER_KILL_PARALLEL` sets how many scenarios run at once, and `1` runs them one at a time. The [quality loop](contributing/gates.md) gives the details.

## Rust components

The client core is in `clients/core` and the Rust guest agent is in `guest/sw-guestd`. Both are members of the one Cargo workspace at the repository root, with one `Cargo.lock`, the workspace lints, `deny.toml` and `boundary.toml`; the [workspace design](proposals/forge/core-platform/rust-workspace.md) owns it. The floor is Rust 1.100, which the root `rust-toolchain.toml` selects with `rustfmt`, `clippy` and the musl target: rustup installs them on first use. Build output goes to `target/` at the root.
The guest agent is a static musl binary. Rust's bundled musl links it, so `cargo-zigbuild` is not needed for x86_64.
`make rust` runs every workspace gate: format, clippy with warnings denied, the tests, `cargo-deny` and the boundary check. It is part of the full gates; `make smoke` and `make targeted` are the quick tiers. `make client-core` and `make guestd-rust` run one crate's checks. The second also builds the guest agent with the `dist` profile and runs the guest control conformance checks; see the [guest agent README](../guest/sw-guestd/README.md).

## Daemon log, traces and profiles

`swd` writes `swd.log` beside its store, by default `~/.local/state/somewhere/swd.log`, on both hosts. `sw daemon status` prints the path. Each line has a time and a level, at info and above, and no flag changes the level. Past 8 MiB the file is kept once as `swd.log.1`.
`sw operation list` shows Operations, the one that changed last first; `--running` keeps those at work now, and the last line gives the command that reads further back. `sw mcp read operations --arg order=newest` is the same read, and `--arg before_seq=<scan_seq>` continues it.
`sw operation export <operation> --format otlp-json` prints an Operation tree's journal as OTLP spans, and `--format atif` prints it as an agent trajectory. Nothing sends either to a collector.
`sw-machined` logs to the systemd journal: `journalctl -u sw-machined.service`.
`make p7-quick` and `make p7` measure latency, and `tools/scripts/p7-idle.sh` measures idle memory and CPU. See the [gates reference](contributing/gates.md) for measurements and limits.
