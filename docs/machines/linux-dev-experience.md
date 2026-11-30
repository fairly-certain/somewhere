# Linux developer workbench

Somewhere keeps editors on the host and builds inside the guest. It does not require a
guest desktop or a separate VM management GUI.

## Developer home screen

Run `sw dashboard`, then select a machine in the fleet. Its workbench shows:

- guest MIS/frontend addresses, desktop editor handoff and a copyable SSH command;
- start/stop/restart controls for MIS, frontend, PostgreSQL and Memcached;
- filtered live logs, repository branches/commits/changes;
- database mode, the completed local tenant-181 marker, fetch timestamp and slice age;
- lifecycle stages, elapsed time and safe failure codes;
- source snapshot, guest Somewhere version, configured limits and host capacity.

Reads never wake sleeping machines. Sleeping or outdated guests can still show host
metadata; unavailable guest details are explicit. A completed slice marker is not proof
that a QA database is reachable. Database/cache service indicators report listeners.

Guest URLs are **guest addresses**, not guaranteed to work on a remote viewer's device.
Native editor links are offered for local machines. For remote hosts, configure an SSH
alias with `ProxyJump` on your own desktop before using an editor. The copied terminal
command includes the jump host.

The setup checklist is at `/setup` on the dashboard of the host it checks. It is passive:
privileged setup and database replacement are deliberately not browser actions. The
workbench pages serve this host's machines only; another host's machines are its own
daemon's, and `sw logs <machine>` follows their output from any enrolled host.

## Remote applications, database and debugger ports

Start forwards on the computer where you want to use the applications. `--host` is
the SSH destination of the host that runs the machine, as `~/.ssh/config` names it;
`sw fleet` shows which host each machine is on:

```sh
sw connect int-8899 --host lab
sw connect int-8899 --host lab --action status
sw connect int-8899 --host lab --action stop
```

The default bindings are:

| Application | Viewer-side loopback | Guest target |
| --- | --- | --- |
| MIS | 127.0.0.1:38080 | guest-IP:8080 |
| Frontend | 127.0.0.1:39000 | guest-IP:30000 |
| PostgreSQL | 127.0.0.1:35432 | guest-IP:5432 |

Use `--wake` only if you intend to wake a sleeping machine. For custom ports, supply
the complete mapping list; repeated `--port` flags replace the defaults:

```sh
sw connect int-8899 --host lab --port 38080:8080 --port 39000:30000 \
  --port 35432:5432 --port 35005:5005
```

Forwarding supports SSH-reachable remote guests. It uses private owned SSH control
sockets, binds only to loopback and fails on port conflicts. Stop affects only the owned
session, never arbitrary SSH processes. If a process is forcibly killed while an operation
holds its `.lock`, confirm no operation is active before removing that lock under
`~/.local/state/somewhere/forwards/`.

A dashboard-created forward lives on the **dashboard server**, not on a laptop viewing
it over the tailnet. Loopback browser links are only offered when the dashboard itself
is opened through localhost. Otherwise copy the command and run it on your computer.

For remote editors, use a local SSH alias along these lines, substituting the guest's
actual address from its workbench:

```sshconfig
Host sw-lab-int-8899
    HostName <observed-guest-IP>
    User dev
    ProxyJump lab
```

Test it with `ssh -o BatchMode=yes sw-lab-int-8899 true`. VS Code Remote SSH,
Cursor and Zed can use that alias. JetBrains Gateway: choose SSH, the same alias/user,
and a project directory under `/home/dev/stack`; the IDE backend belongs inside the
guest, not in a second clone on the host. On a local Firecracker host, generate the managed SSH configuration and use
`dev@int-8899.sw.test`.

## Editor and desktop integration

`sw machine open` performs a bounded batch-mode SSH login check before launching
a remote editor. A failed login leaves the editor unopened and reports recovery hints.

Linux terminal adapters cover GNOME Terminal, Kitty, WezTerm and Konsole, with the
existing `x-terminal-emulator` / `$TERMINAL` fallback.

Export a VS Code/Cursor multi-root workspace:

```sh
sw machine workspace int-8899
sw machine workspace int-8899 --all
```

The default includes MIS, frontend, ticket branches and dirty repositories. `--all`
includes every present repository. Mount-less guests use SSH remote URIs. The resulting
workspace is private under `~/.config/somewhere/workspaces/`; the machine must already
be running for guest repository inspection.

The desktop launcher is optional and user-level:

```sh
sw host desktop             # preview only
sw host desktop --install   # write to ~/.local/share/applications
```

## VM resources

`firecracker.cpus` and `firecracker.memory_mib` set the default resources for new
Linux machines. Defaults are 8 CPUs and 12288 MiB. Existing machines keep their
concrete allocations.

Choose a sizing preset for a new ticket:

```sh
sw machine create int-8899 --branch INT-8899 --from base --resource-profile standard
sw machine create int-8900 --branch INT-8900 --from base --resource-profile solver
sw host resources -o json
```

`standard` is 8 CPUs / 12 GiB; `solver` is 16 CPUs / 24 GiB. Limits apply to the
ticket VM, never to the reserved seed through this path.

Fleet/workbench capacity includes available versus total host memory and optional
owned Firecracker pool storage usage. CLI wake prints a pressure warning; the workbench asks for
confirmation when the target limit is likely to exhaust available memory. Warnings
are advisory, not a scheduler or a promise that an overcommitted host is safe.

## Provisioning and logs

Lifecycle stage records are atomically written under
`~/.local/state/somewhere/progress/`. They contain stage names, timings and safe
failure codes, not captured provisioning output. The guest records its most recent
provisioning phase separately. A recorded process that has exited without completing
is reported as interrupted; inspect the guest before retrying.

Read a machine's service and build logs through `swd` without starting anything:

```sh
sw logs dev-box
sw logs dev-box api web worker --filter ERROR --follow
sw logs dev-box build-web --follow
sw logs dev-box --since 10m -o json
```

Without `--follow` the command prints the current batch and the `--cursor` to continue
from. When another enrolled daemon owns the machine, `swd` relays its logs from that
daemon. An owner that cannot be reached is refused with its name and when it was last
seen. Pass component names as positional arguments after the machine name (for example, `sw logs int-8899 app web`).

Component names refer to files under the guest's `~/stack/logs/`, without the
`.log` suffix. `build-<name>` reads the newest log of build `<name>`'s records. Reads are bounded, track inode/offset cursors, handle rotation and
truncation, reject path/symlink escapes, and redact common secret-field patterns.
Redaction is best-effort: logs can still contain sensitive application data. Do not
publish them indiscriminately. Browser output is capped, concurrent SSE subscriptions
are limited to eight, sessions end after ten minutes, and hidden pages stop following.

## Guided Linux setup

```sh
sw host setup
sw host setup --step prerequisites --apply --yes
sw host setup --step bootstrap --apply --yes
```

The first command is read-only. Each modifying step requires `--apply --yes`.
The checklist reads native management, storage, network, base and idle-policy
observations. It does not wake guests to make a check pass. Bootstrap installs the
pinned management service; runtime storage, artifacts, networking and an application
base still need their own preparation. See [Linux host setup](linux-host.md) and
[the backend guide](somewhere-firecracker-backend.md#linux-host-setup).

Start a fresh login or agent session if the account belongs to `sw-admin` but
the current process does not. Setup checkpoints remain private under
`~/.local/state/somewhere/setup/firecracker/`; readiness is checked independently.
The dashboard checklist is passive and does not request sudo authentication.

A public base refresh uses `sw machine refresh base --refresh-db`. That explicit
flag replaces prepared shared data and requires QA access. Imported clean seed
generations retain their prepared local data without refreshing QA.

## Implementation boundaries and validation

- `dashboard/features/fleet`: overview and its collection cache/actions.
- `dashboard/features/machines`: developer home, controls and desktop handoff.
- `dashboard/features/logs`: bounded SSE and its separate client module.
- `dashboard/features/setup`: passive guided checklist.
- `dashboard/httpui`: shared HTTP safety, responses and styles.
- `workbench`: validated dispatch to this host's machines, and to the SSH destination `sw connect`
  names for forwards; no browser-supplied shell commands.
- `forward`, `capacity`, `progress`, `logstream`, `onboarding`: independently
  testable operational logic.

Dashboard mutations require an approved same-origin action request, this host,
validated machine names and bounded contexts. Seed maintenance,
destructive database replacement and machine deletion stay outside the workbench.

Validation uses unit/HTTP/CLI fixtures, JavaScript syntax checks and the full
`make pre-push` gate. Implementation validation does not provision real
machines, refresh databases or install host-level services.
