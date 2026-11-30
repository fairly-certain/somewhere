# Weekly Somewhere host sweep

Run when requested, or before finishing Somewhere/environment work if the last sweep is missing or over
seven days old. Finish the user's main task first. Require a Somewhere host; defer host cleanup from a
guest. Work on the current host; include another host only when the request covers it. A sweep must
not wake, refresh or delete VMs.

## Inspect before removing

- Inspect `~/.local/share/somewhere/versions`, the active `~/.local/bin/somewhere` and `~/.local/bin/sw` links and the
  store's `previous` link. Resolve the actual targets rather than inferring them from version names.
- Check running executable paths and references from command links and Somewhere-owned launchd/systemd
  units. On macOS, use `lsof`; on Linux, inspect `/proc/*/exe`. If inspection is unavailable, defer
  removal. Do not prune during an update, rollback or release build.
- Check the Somewhere block in `~/.ssh/config`. Its `KnownHostsCommand` names a versioned build, which
  can be older than the rollback. Run `sw machine ssh-config --write` before removing that build.
- Check Somewhere-owned command aliases, helper programs, login jobs, sockets and logs for retired
  implementations. Verify ownership, their consumers and the working replacement. Inspect metadata
  first; do not load secrets or dump configuration and log contents into context.
- Review current instructions for retired commands. Treat dated plans, user notes, deployment rollback
  records and evidence for active work as useful until their contents prove otherwise.

## Clean only confirmed leftovers

- Keep the active installation, one working rollback installation, and any additional version still
  used by a process or configuration. Remove only unused directories in Somewhere's managed version store
  containing the expected platform binaries. Defer unknown files, ownership or symlinks.
- Remove retired Somewhere-owned programs, aliases, jobs and their disposable state only after checking
  that no consumer needs them. Unload the exact retired job before removing its files. Never act on a
  generic process name or remove another program's files, credentials, VM data or shared caches.
- Existing permission rows in macOS Settings can outlive their executable paths. Count installed files,
  not permission rows. Do not reset privacy permissions or introduce replacement services to tidy the list.
- Update stale current instructions. Remove completed, superseded reports only when authorized and
  after checking their references. Keep the result scoped to maintenance.

These confirmed Somewhere-owned leftovers are within the routine cleanup scope. Defer uncertain items
with a short reason rather than guessing or expanding the sweep into an unrelated repair.

## Check the weekly mutants report

The mutants report has no schedule ([the weekly mutants report](gates.md#the-weekly-mutants-report)):
the owner starts it on demand, with `make mutants-kernel` on a Linux host or the `mutants`
input of the fuzz workflow. Do not start it in a sweep. Record how old the last whole run
is, and name the command if it is older than the owner wants. It takes about four hours,
so the sweep does not start it.

## Verify and record

On a Linux build host, run `make sccache-setup-check`: when it warns that the Cargo
configuration names an sccache that is not on `PATH`, every Cargo build fails; reinstall it or run
`make sccache-unset` ([sccache for every build](README.md#sccache-for-every-build)).

On a build host, run `make worktree-prune DRY_RUN=1`, read it, then run
`make worktree-prune`. It bounds the Cargo targets, the Go build cache and Docker's
orphan volumes ([agent worktrees](README.md#agent-worktrees)). Verify that the background
15-minute build-cache watermark guard (`workstation-storage-maintenance` via `systemd --user` on
Linux or `launchd` on macOS) is loaded ([regular workstation build-cache guard](README.md#regular-workstation-build-cache-guard-macos--linux)).

Check `sw version`, the active and rollback targets, and any affected service or host URL against
its state before the cleanup. A pre-existing service failure is a deferred finding, not a new task.
Run the relevant repository checks if files changed, then follow `AGENTS.md` for commits and publishing.

Store only the latest result in `~/.local/state/somewhere/maintenance/host-sweep.json`, with private
permissions and an atomic replacement. Record UTC `completed_at`, retained versions, removed counts,
space freed and a short `deferred` list. Mark it complete after the review and verification, including
explicitly deferred findings; never stamp it merely because the skill was opened.

Keep this state small and outside Git. Report a few lines to the user; do not add a new Markdown report
or an unbounded maintenance history to the repository. A requested sweep runs even if the marker is recent.
