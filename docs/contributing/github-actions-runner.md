# Local GitHub Actions runners

Somewhere CI runs on self-hosted Linux (`X64`) and macOS (`ARM64`) repository runners for
`fairly-certain/somewhere`. No job uses GitHub-hosted runners.

Linux is the primary runner. It runs the Linux test, lint, PostgreSQL rollback, fuzz,
vulnerability scan, and the release verify and publish jobs. The Mac runs the macOS test
and both arm64 release builds: darwin/arm64, and linux/arm64 cross-compiled and
verified in an Apple container, because the Linux host cannot execute arm64. A release
therefore needs the Mac awake, logged in, with its login keychain unlocked: the release
signs the darwin binary with the Apple Development identity named by the
`SOMEWHERE_CODESIGN_IDENTITY` repository variable (identifier `dev.fairlycertain.somewhere`), which keeps
macOS Local Network access for the web proxy across updates. The macOS CI test job signs
a build too, so a runner that has lost the identity fails on an ordinary push first. The custom labels are declared in
[`.github/actionlint.yaml`](../../.github/actionlint.yaml) for `make workflow-lint`.

The runners have no root access, so jobs use host tools instead of `apt-get install`:
the Linux host provides ShellCheck, zsh, jq, gh, git and mold. A Linux x86_64 runner without
mold fails every Rust build at its link (`sudo apt install mold`, once, by its administrator). The rollback job extracts the
`postgresql-16` package with `apt-get download` and `dpkg -x` into the job's temporary
directory, so `apt-get download` must work on that host.

These runners are native host processes, not containers.
See both runners and their availability in
[Settings → Actions → Runners](https://github.com/fairly-certain/somewhere/settings/actions/runners),
and build steps and logs in [Actions](https://github.com/fairly-certain/somewhere/actions).

Each runner is installed at
`~/.local/share/github-actions/somewhere` and runs under the dedicated local build account on each host.
Keep these runners scoped to trusted repository work.
Registration credentials and build workspaces stay outside this checkout.

The Linux user systemd unit is
`~/.config/systemd/user/github-actions-somewhere.service`. It is enabled, and
user lingering is enabled so it starts at boot without an interactive login.
Runner updates use GitHub's default automatic update behavior.
The service uses `UMask=0022`, matching normal build environments. A restrictive
mask changes files created by permission tests and makes those tests fail;
the runner installation directory itself remains private to the account.
The self-hosted test jobs keep Go caches on disk and disable GitHub cache uploads
to avoid archiving the host's existing development caches after each build.
The Linux runner reads the account's Cargo configuration, `~/.cargo/config.toml`. Once
`make sccache-setup` has run, every Cargo build of a job goes through the account's
sccache ([sccache for every build](README.md#sccache-for-every-build)), except the release
workflow's daemon build, which sets `RUSTC_WRAPPER` empty.

## CI workload

In **Actions → Somewhere CI → Run workflow**, choose **Quick** or **Full**.
Full is the default. Manual runs check the selected branch regardless of which
files changed. Quick runs only on Linux and cannot cancel an automatic full run.
Automatic code runs and release checks retain the full suite.

Run `make quick` locally for formatting, vet, selected configuration,
output, error and role tests, a native build and CLI smoke checks. Quick omits
race detection, runtime/database recovery, installer and security checks, and
cross-compilation. It is feedback for development, not release evidence.

The smoke check runs the built binary with a temporary home and configuration.
It verifies command help, JSON version output, valid configuration overrides
and rejection of an unknown configuration key. It does not start machines or
contact live services. `make cli-smoke` runs it separately. `make smoke`
is the check tier for every change; the [contributor guide](README.md) describes it.

Only a release tag (`v1.2.3`) starts CI automatically, so pushes to `main` and pull
requests use no runner time. To check a commit before tagging it, start the workflow by hand
(`gh workflow run somewhere-ci.yml --ref main -f suite=Full`, or `Quick`). A tag push has no base
commit, so the first job runs every check. The workflow has no path filter: its first job reads the
complete change and chooses the jobs. The Rust job also runs
`make contract-check`, which needs Go and the Rust toolchain.

A newer run on the same ref cancels the older one.

Changes confined to `docs/` or Markdown files run link and spelling checks on Linux.
They skip race tests, cross-compilation and database checks.
Embedded documents under `clients/cli/pkg/assets`, skill inputs under
`.agents`, and the canonical guest brief still run the full pipeline because
they ship inside Somewhere or its provisioning bundle. Mixed code/documentation
changes also run the full pipeline.

The provisioning audit sets `SOMEWHERE_AUDIT_SKIP_GO_CHECKS=1` in CI. The test job
already owns formatting, race tests and vet, so the audit does not repeat them.
Manual audit invocations retain the full checks by default.

The Linux runner currently has a persistent four-CPU quota, CPU weight 20,
nice level 10 and best-effort I/O priority 7. These host settings leave room for
interactive work without removing test coverage.

```console
systemctl --user status github-actions-somewhere.service
journalctl --user -u github-actions-somewhere.service -n 30
systemctl --user restart github-actions-somewhere.service
systemctl --user stop github-actions-somewhere.service
```

For a shell without a user bus environment, set `XDG_RUNTIME_DIR=/run/user/$(id -u)`
and `DBUS_SESSION_BUS_ADDRESS=unix:path=$XDG_RUNTIME_DIR/bus` first.

On the Mac, GitHub's `svc.sh` installs a launchd agent in `~/Library/LaunchAgents`.
It starts when the build account logs in, and restarts the runner when it exits. The Mac
must be awake and connected; a sleeping or powered-off laptop cannot run jobs.
The runner's `.service` file records its launchd service name.

`svc.sh` writes `SessionCreate=true` into the agent's plist, which starts the runner in a
new security session that cannot use the login keychain, so `codesign` fails with
`errSecInternalComponent`. Remove that key after any `svc.sh install` so the runner joins the
logged-in session:

```console
P=~/Library/LaunchAgents/<runner-service>.plist
/usr/libexec/PlistBuddy -c 'Delete :SessionCreate' "$P"
launchctl bootout "gui/$(id -u)/<runner-service>"
launchctl bootstrap "gui/$(id -u)" "$P"
```

```console
ssh mac 'cd ~/.local/share/github-actions/somewhere && ./svc.sh status'
ssh mac 'cd ~/.local/share/github-actions/somewhere && ./svc.sh stop'
ssh mac 'cd ~/.local/share/github-actions/somewhere && ./svc.sh start'
```

Runner diagnostics are in `~/.local/share/github-actions/somewhere/_diag` on
each host. The Mac's launchd output is in `~/Library/Logs/<runner-service>/`.

GitHub reports runner availability under the repository's **Settings → Actions →
Runners**. Registration alone does not change job routing: the workflow change
must reach GitHub before the Linux test job uses this host.
