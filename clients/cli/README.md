# Forge

Forge is the versioned control plane for Somewhere development machines: Apple container
on Apple Silicon and Firecracker on Linux.
Its implementation, tests, embedded assets, installer, and compatibility
wrappers live in this directory. See [the Apple runbook](../../docs/machines/apple-container.md) for its
pinned image, optional offline Git seed and validation evidence.

Current workflows are indexed in [the documentation guide](../../docs/README.md).

## Development

```bash
cd cli
make build
./bin/forge version
make pre-push
```

Current requirements:

- Go 1.26.11;
- network access on the first lint, workflow-lint, secret-scan, and vulncheck run so the pinned tools can be cached;
- Bash and either ShellCheck or Docker for retained and embedded shell assets.

`make pre-push` is the same gate CI runs. Linter selection lives in [`.golangci.yml`](../../.golangci.yml).
There is no baseline of accepted findings. Its reviewed exclusions explain specific false positives.

Cross-platform builds:

```bash
make build-all
```

On Linux, `make build-all` also builds the static musl Rust `sw-guestd` binary for this
host's architecture (`make guestd-dist`). The control agent has its own
[vsock protocol](../../runtime/internal/guestcontrol/README.md) and [guest service unit](pkg/assets/provision/guest/sw-guestd.service).
`sw-guestd --version` reads its build identity and protocol without starting the service.

Release builds package Rust `sw-guestd` as `sw-guestd_linux_amd64.tar.gz` and
`sw-guestd_linux_arm64.tar.gz` (hashed in `guest-agent-checksums.txt`) and the standalone
`forge-guest` companion as `forge-guest_linux_amd64.tar.gz` and `forge-guest_linux_arm64.tar.gz`
(hashed in `guest-companion-checksums.txt`). The CLI's `checksums.txt` retains its three
entries so older updaters can still install releases.

`forge host runtime build-image` builds the pinned Linux bootstrap filesystem using a native Docker
builder. `forge host runtime verify-image DIRECTORY` checks its artifact bytes without starting a VM.
See the [image recipe and verification limits](pkg/assets/runtime/image/README.md).
Runtime admission and live boot integration remain part of the Firecracker migration.

`forge host runtime build-kernel` compiles the pinned guest kernel on a native Linux Docker builder.
`forge host runtime verify-kernel DIRECTORY` checks the exported bundle without booting it.
See the [kernel source, features and validation limits](pkg/assets/runtime/kernel/README.md).

`forge host runtime import-image` and `import-kernel` copy approved artifacts into the runtime's private
store. `artifacts` and `imports` read stored receipts and recovery history. See the
[artifact storage and registry upgrade runbook](../../docs/runtime/artifacts.md).

`forge host runtime prepare-vmm` and `verify-vmm` check the pinned upstream Firecracker/jailer release.
`import-vmm` stores only host executables approved by the management service's embedded catalog.
`vmm-status` checks the retained native release without booting a VM. See the
[approved host executable policy](../../runtime/internal/runtimevmm/README.md).

`forge host runtime define` records bootstrap inputs and explicit CPU, RAM and disk limits.
`machines` reads their retained definitions. These commands reserve identities without starting VMs.
See the [runtime definitions and recovery rules](../../runtime/internal/machined/README.md).

`forge host runtime storage init` reviews a separate ZFS pool setup. Add `--apply`
to prepare it through the management service. `storage status` reads its journal
and pool observation. See [storage ownership and qualification limits](../../docs/runtime/storage/storage.md).

`forge host runtime prepare-disk` prepares the defined machine's independent root.
`disks` reads image-template and root preparation records. See
[bootstrap disk preparation and qualification limits](../../docs/runtime/storage/disks.md).

`forge host runtime prepare-identity` reserves its dedicated locked host account.
`forge host runtime launch-plan` checks launch inputs and reviews a proposed jail and unit.
See [host identities and launch review](../../docs/runtime/execution/launch.md).
`canary-start` and `canary-stop` operate an owned bootstrap guest through a
journalled unit. `launches` reads its retained attempts.
See [canary limits and recovery](../../docs/runtime/canary.md).
`forge host runtime network init` reviews a dedicated bridge and non-conflicting
subnet. Add `--apply` to prepare the topology. `prepare-network` reserves a stable
address and persistent TAP for a defined machine with a prepared host identity.
`network services` reviews the shared DHCP/DNS service. Add `--apply` to prepare
it and check its configuration acknowledgement. `network firewall` reviews the
owned NAT, source guards and IPv4 hooks. Its `--apply` checks policy readback.
Native packet qualification and host resolver routing remain outstanding.
See [firewall preparation](../../docs/runtime/network/firewall.md). Canaries can opt into their reserved NIC with `canary-start --network`. See [network topology](../../docs/runtime/network/network.md).

`forge host runtime exec` streams commands to a verified running generation.
See [guest execution and boot binding](../../docs/runtime/execution/execution.md).

Generated executables belong in `cli/bin/` or `cli/dist/` and are not committed.

## Install and update

Published releases are private and downloaded through an authenticated GitHub CLI:

```bash
gh auth login --hostname github.com
./cli/scripts/install.sh
forge update --check
forge update
forge rollback
```

Run installation, update checks, updates, and rollback on a host (the Mac or a Linux Firecracker host). Machines never receive GitHub credentials; copy the host-selected companion with `forge machine sync-cli <name>` or the base-first `forge machine sync-cli --all` workflow.

`make install-local` installs this checkout instead (`forge update --from dist`, named
`dev-<install stamp>-<commit>`, refused on a dirty tree); rollback and later updates treat it like a release.
`build-all` also builds `forged`, the Rust daemon in `daemon/swd`, for this host only, into
`dist/<os>-<arch>/swd` (`make swd-dist`). It is versioned `dev-<commit time in
UTC>-<commit>` by `cli/scripts/build-version.sh`, as the app's bundled `forged` is, so `forge
daemon install` and the app order local daemons by commit. Install it with `forge daemon install
--build cli/dist/<os>-<arch>/forged`.

Use `./cli/scripts/install.sh --version v0.1.0` or `forge update --version v0.1.0`
to select an exact release. Forge installs without `sudo`, keeps Darwin and Linux
ARM64 companions under `~/.local/share/somewhere/versions/`, and atomically
links the host binary at `~/.local/bin/forge`. It reports when that directory is
not in `PATH`; it never edits shell startup files or replaces an unrelated command.

## Architecture

- `cmd/forge` is the process entry point.
- `internal/cli` owns Cobra adapters only.
- domain packages own behavior and return typed results;
- `internal/runner` is the only general external-process boundary. It splits interactive delegation (a command the user drives through Forge's own streams, marked `Interactive`, which runs until the user ends it) from background commands Forge waits on, whose context deadlines are honoured within `runner.WaitDelay` even when a descendant keeps the output pipes open;
- `internal/tui/repositorypicker` owns the Bubble Tea repository launcher and no machine mutations;
- `internal/tui/scriptpicker` owns interactive package-script selection;
- `internal/herdr` owns Herdr terminal layout and holds no machine knowledge;
- `internal/config`, `output`, `version`, and `clierror` provide narrow shared concerns;
- `internal/assets` contains versioned defaults, the repository manifest, and the self-contained provisioning bundle.
- `internal/database`, `machine`, `stack`, `deploy`, `jenkins`, `scanner`, and `credentials` own coherent domain workflows;
- `internal/fleet` aggregates hosts and machines (local provider plus remote Forge over SSH) into one snapshot;
- `internal/dashboard` serves that snapshot over HTTP with embedded templates and static assets; it holds no provider knowledge;
- `internal/tailnet` wraps tsnet so a command can listen on the Tailscale network.

Forge is the primary interface. Legacy scripts remain as compatibility/parity material through two compatible minor releases and a successful burn-in; destructive, deployment, database, and provisioning integration gates still require explicit real targets.

`forge machine open <machine>` starts a live fuzzy repository picker on a terminal. Direct repository and `--all` forms remain non-interactive. Use `--plain` for the accessible line-oriented selector, `--action editor|terminal|copy` to choose the operation, and `--editor` to override the configured editor. Full keys and configuration are documented in [the repository launcher reference](../../docs/cli/open.md).

`forge config show | explain <key> | validate | schema` answers configuration questions from the installed binary alone: every setting with its value and source, what a key means and which `FORGE_*` variable overrides it, whether a file resolves, and the JSON Schema of `forge.yaml`. None of them touches a provider or the network. See [the configuration reference](../../docs/cli/config.md).

`forge run <machine> <repository> [script]` executes only scripts declared by that repository's `package.json` inside the selected machine. The shorthand `forge 8920 frontend dev` expands to the same command. See [the package-script runner reference](../../docs/cli/run.md).
