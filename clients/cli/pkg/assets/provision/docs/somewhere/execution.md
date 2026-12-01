# Guest execution and provider access

Read this guide for this task. Read `~/stack/AGENTS.md` for shared rules.

Check `sw doctor` and the selected provider first. `uname -s` alone cannot distinguish a Linux host from a guest.

- **Guest**: paths are `~/stack/...`. Run application commands here.
- **Linux host**: Firecracker guests have no host mount of `~/stack`. Use `sw exec <machine> -- <command>`,
  `sw fs`, or `workspace.*` MCP tools to work inside the guest. The explicit host role marker identifies hosts independently of provider tools.
  The machine is `$SOMEWHERE_MACHINE`, the ticket `$SOMEWHERE_TICKET`. Mac hosts use Apple guest access.

Run searches and application commands inside the guest.
Herdr tracks agents in panes it owns. An agent started inside a guest may not appear in the host's agent list.

1. Scope every search: `rg --glob '*.tsx' useState src/features/reports`, never a bare `grep -r` over the repo.
2. Never run installs, builds, `tsc`, `vite`, `mvn`, or Playwright over a host mount. Send arbitrary commands into
   the machine with `sw exec $SOMEWHERE_MACHINE --repo <repo> -- <command>`, or use `sw run <machine> <repo> <script>` for a declared
   package script (it refuses undeclared ones). `sw exec` is backend-neutral, preserves the guest exit status,
   and does not add shell parsing. The command and its subprocesses get the
   default Node with pnpm, codex, pi and omp, SDKMAN's default JDK and Maven, without a login shell. Use
   `sh -c` only when shell behavior is required, and `bash -lc` only for mise or SDKMAN functions
   (`mise use`, `sdk use`).
3. Application-specific stack and database commands are provided by the installed workload pack inside the machine.

## Apple base disks

Apple machines have independent disk copies. The stored base does not need to run while work machines are created or used.
On the Mac host, `sw machine refresh <base>` updates and checks a temporary
copy, then publishes a new stopped base disk. `--offline` uses cached default-branch
refs. Existing machine disks and local database changes stay with those machines.

## Firecracker application bases

On a Firecracker host, `base` names an immutable published generation. It is not an interactive guest.
Normal machine creation clones the complete prepared disks, including an independent local database.
Keep credentials and private configuration out of reusable bases.
Run application and repository checks in the target guest. Protected builders and recovery fixtures are not work machines.
On the host, `sw machine refresh base` refreshes an imported generation's code
while retaining its prepared database. `--refresh-db` explicitly prepares fresh
data through protected public construction. Existing machine databases stay independent.
Use host `sw machine base status --check-remotes` for an explicit remote check.
Ordinary status and dashboard polling use cached observations without waking guests.
A copied generation records inherited provenance, not the machine's current files.

## Layout and commands

- Checkouts live under `~/stack/` and service logs under `~/stack/logs/` (streamable from the host with `sw logs <machine> [component...]`).
- Use `uv` for Python environments, Ruff/Pyright to check helpers, and `yq` for YAML inspection.
- Use `strace`/sysstat for VM diagnosis and the service's JDK tools/JFR or async-profiler for JVM diagnosis; check tool availability first.
- Agent skills live in `~/.agents/skills/<name>` (Agent Skills format; Codex reads it directly) with links from
  `~/.claude/skills` and `~/.codex/skills`. They are installed from the Somewhere binary (`sw skills install`,
  run by provisioning and `sw machine sync-docs`); `sw skills list` names them.
- Claude Code here uses a long-lived token from `~/.config/somewhere/agent-tokens.env` (`CLAUDE_CODE_OAUTH_TOKEN`),
  loaded by every shell; it has no claude.ai connectors or Remote Control. If Claude is not signed in, ask the user to
  run `sw auth setup claude` or `sw auth sync <machine>` **on the host**, then restart Claude. Do not run
  `/login` or copy credential files: a copied OAuth login signs out the host. Codex, Pi, OMP and OpenCode OAuth are
  this machine's own logins; the user makes them with `sw auth login <machine> <agent>` on the host.
- Machines sleep: the host stops a machine after 30 minutes with no Forge command, no attached tmux or SSH
  client, no active proxied web session, and low load. Any host `sw machine open`, `sw run`,
  `sw exec` or `sw machine wake` starts it again. Keep a tmux client attached or a build running if a long
  unattended step must not be interrupted; on the host `sw fleet` shows each machine's idle time and "sleeping soon".
  `forged`'s idle sweep (`machine.idle-sweep.v1`) does the stopping every five minutes, as an ordinary `machine.stop.v1`.
- Machine memory limits depend on the provider and machine. On a Firecracker host, read
  `sw --backend firecracker machine inspect <machine> --output json` for its configured resources.
  Preserve existing limits during conversion. A process can be killed when
  the guest exhausts memory. Close headless browsers when done.
  From the host, `sw machine top <machine>` shows the heaviest processes
  by role (`browser`, `postgres`, `memcached`, `agent`, `build`); `sw machine kill <machine> <pid>` sends SIGTERM to one of them.
- Reach guest web apps from a browser on the host via `http://<machine>.sw.localhost:<port>/`.
  The host's `forged` serves each port that `~/.config/somewhere/routes` declares at
  `http://<machine>.sw.localhost:<port>/` (and the legacy `http://<machine>.localhost:<port>/` alias), on the same port as in the machine.
  To expose another dev server (Storybook, a docs server, Mailpit), add
  `<service> <port>` outside the managed block and bind it to `0.0.0.0`; a rewrite keeps your lines. SSH uses `$SOMEWHERE_SSH_HOST` (`<machine>.forge.test` on Firecracker).
  `.sw.localhost` is a secure context in browsers with a shared parent domain for password managers, so apps get `navigator.locks` and `crypto.randomUUID()`
  without a certificate or the Chrome flag `--unsafely-treat-insecure-origin-as-secure`. The links work only in a
  browser on the machine's own host.
  On the host, `sw machine proxy write-routes <machine>` writes or refreshes the managed routes block into a running machine.
- **Offline caches.** Published Apple disks contain Linux dependency caches prepared during base refresh.
  Refresh the base through its checked workflow. Do not use an inspection copy to make persistent cache changes.
- `sw machine sync-cli <apple-machine>` updates the guest companion and re-copies trusted host keys.
- Java is managed via sdkman (`sdk use java ...`), Node via mise (`mise use` picks up `.miserc`), and package managers via corepack (`pnpm`, `yarn`).
