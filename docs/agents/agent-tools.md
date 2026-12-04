# Somewhere agent tools

For agent logins in VMs, see [agent logins in VMs](agent-auth.md) (`sw auth setup`, `sw auth login`).
Tool registration and login sync are separate operations.

For Somewhere's own daemon capabilities and Views, `somewhere mcp serve` exposes `swd`'s MCP server directly over stdio (`sw mcp call|read|evidence` from the shell), and `sw skills` manages the Agent Skills tree (`~/.agents/skills/sw-*`).

## Global agent awareness (`sw agent setup`)

To make coding agents aware of Somewhere across every repository without bloating their context window, install Somewhere's Agent Skills globally:

```sh
sw agent setup --dry-run
sw agent setup
```

`sw agent setup` follows progressive disclosure:

- **Default (Skills + CLI, recommended):** Installs Somewhere's embedded Agent Skills into `~/.agents/skills/sw-*` and links detected per-harness skill directories (`~/.claude/skills`, `~/.codex/skills`, `~/.cursor/skills`, `~/.config/opencode/skills`, `~/.pi/agent/skills`). Agents see only ~600–800 tokens of lightweight YAML descriptions at startup, load a domain's `SKILL.md` on demand, and invoke `sw` CLI commands directly. Works in every harness, offline, with zero Node.js or Python dependencies.
- **Opt-in narrow MCP (`--mcp`):** Pass `sw agent setup --mcp` to also register the `somewhere` MCP server (`somewhere mcp serve --profile coding`, exposing only the 10 workspace + View tools rather than the full ~100-tool catalog) across installed harnesses (Claude Code including alternate profiles, Codex, OpenCode, Cursor, pi, and oh-my-pi). Override with `--mcp-profile ops` or `--mcp-profile all`, or target specific harnesses with `--clients claude,codex`. Legacy `forge` entries running `mcp serve` are migrated automatically while unrelated servers are preserved.
- **Clean removal (`--uninstall`):** `sw agent setup --uninstall` (or `sw skills uninstall` for skills alone) removes Somewhere-managed skills, symlinks, and `somewhere` MCP entries without touching unrelated user skills or servers.
- **Automatic freshness:** Once global skills are installed, `sw update` (and `sw rollback`) refresh `~/.agents/skills/sw-*` automatically from the newly activated binary, and `sw doctor` reports drift (`host/agent-skills`) with `fix: sw agent setup`. Run `sw skills sync` when you want to refresh skills directly from a live `swd` daemon (including installed external packs).

## Chrome DevTools MCP and full host sync

Somewhere pins Chrome DevTools MCP in `toolchain.chrome_devtools_mcp` in
`clients/cli/pkg/assets/default-config.yaml`. The host configuration can override it with an exact
stable version (`x.y.z`), or `SOMEWHERE_CHROME_DEVTOOLS_MCP_VERSION`. Provisioning, host sync and machine
sync use the same installer. There is no automatic upgrade during an agent session.

Sync the current user's tools (including Chrome DevTools MCP) on a Linux or macOS host:

```sh
sw host sync-agent-tools --dry-run
sw host sync-agent-tools
```

This registers both `chrome-devtools` and `somewhere` (`<somewhere> mcp serve --profile coding` by default; override with `--mcp-profile ops|all`) for all five clients across
that user's host projects, migrating legacy `forge` (`mcp serve`) entries while preserving other servers and settings. When the active Somewhere binary is
installed via `~/.local/bin/somewhere`, host sync records that stable launcher path so client
registrations survive upgrades. It does not access a machine provider or update guests. The host
needs Node.js, npm, Python 3.11 or newer, and a supported Chrome installation. It can use an
existing mise default when npm or Node is absent from PATH. Install the clients and browser
separately. `--dry-run` reports the configured version, launcher path, MCP profile, and `somewhere` binary without
staging files, downloading packages or editing configuration. Installer progress goes to stderr;
`--output json` and `--output yaml` report the version, launcher path, binary path, MCP profile, and dry-run
state on stdout.

Sync guest machines separately:

```sh
sw machine sync-agent-tools demo-app --dry-run
sw machine sync-agent-tools demo-app
sw machine sync-agent-tools --all
```

Run a Somewhere build containing the new pin and installer. The command only installs and registers
agent tooling; it does not provision repositories, restart application services, or refresh data.
`--all` visits running machines on the selected local provider. It reports stopped machines and
immutable seed snapshots as skipped. Sync stopped machines after waking them; new machines receive
the pin during provisioning. Refresh the seed through the normal base workflow when desired.
`--dry-run` checks machine state and reports the requested version; it does not download or test it.

The installer needs Node.js, npm and Python 3.11 or newer. Somewhere installs the package into a version
directory under `~/.local/share/somewhere/chrome-devtools-mcp/`, verifies its reported version, then switches
`~/.local/bin/sw-chrome-devtools-mcp` to it. The launcher uses absolute Node and package paths,
so MCP clients do not depend on an interactive shell or `npx` fetching packages at session startup.
Old versions remain available for rollback. Restore the previous pin and run the sync again.

The launcher enables headless mode, isolated temporary browser profiles, and disables usage statistics,
CrUX lookups and package update notifications. It discovers Chrome/Chromium on PATH, then Playwright's
cached Chromium, including both `chrome-linux` and `chrome-linux64` layouts. Set
`SOMEWHERE_CHROME_EXECUTABLE_PATH` in the client environment to override discovery. Upstream officially
supports Google Chrome and Chrome for Testing; validate the guest's Chromium build during updates.

Registrations are user-wide in the host or guest where the sync runs:

| Client | Configuration |
| --- | --- |
| Claude Code | `~/.claude.json` |
| Codex | `~/.codex/config.toml` (or `CODEX_HOME`) |
| OpenCode | `~/.config/opencode/opencode.json`, or existing `opencode.jsonc` (`XDG_CONFIG_HOME` supported) |
| pi | `~/.pi/agent/mcp.json` (`PI_CODING_AGENT_DIR` supported) |
| oh-my-pi | `~/.omp/agent/mcp.json` |

Somewhere manages the `chrome-devtools` entry (and `somewhere` on host sync) while preserving other servers
and client settings. JSONC is rewritten as formatted JSON, so comments are removed. In Codex TOML,
Somewhere updates only `command` and `args` inside its dedicated `[mcp_servers.chrome-devtools]` and
`[mcp_servers.somewhere]` tables, preserving user-owned keys (such as `enabled = false` or
`[mcp_servers.<name>.env]`), and independently parses the result to check that unrelated settings
survive. Existing inline entries or ambiguous layouts are refused;
convert the entry to a dedicated `[mcp_servers.chrome-devtools]` or `[mcp_servers.somewhere]` table
first. Invalid configurations fail before registration changes.
Shared directories and file symlinks are detached along the affected path so guest registration
never rewrites mounted host files;
sibling entries remain linked. Configuration overrides outside the current user's home are rejected.
Restart agent sessions after syncing; current pi also supports `/reload`. Older pi versions may need
an MCP extension; use a version with native MCP support. Client-specific disabling and project
overrides can still prevent tools from loading. Registration does not install the agent clients.

## Updating the pin

1. Run the report-only `toolchain-drift-audit` periodically. Compare the npm version and upstream
   release notes with Node/browser requirements and Somewhere's launcher flags.
2. Change the default pin in a focused branch. Use a disposable guest home or test machine with the
   candidate version; preserve the active machines' client configuration during verification.
3. Verify the MCP handshake and tool listing, open a local page, read console messages and network
   requests, and record/stop a performance trace. Check discovery in the supported client versions,
   configuration preservation, repeat sync and a failed download retaining the previous launcher.
   After installing in a test machine, run the repository's repeatable MCP smoke check:

   ```sh
   sw exec demo-app -- python3 - < tools/scripts/verify-agent-tools.py
   ```

   For a host installation, run `python3 tools/scripts/verify-agent-tools.py` locally instead.

4. Run `make pre-push`, commit the verified update, and build/release Somewhere through the normal
   workflow. Run `sw host sync-agent-tools` on hosts and sync existing machines explicitly, then
   restart their client sessions. Update briefs and installed audit skills separately with
   `sw machine sync-docs <machine>`.

Sources: [MCP configuration](https://github.com/ChromeDevTools/chrome-devtools-mcp/blob/main/docs/configuration.md),
[concurrent sessions](https://github.com/ChromeDevTools/chrome-devtools-mcp/blob/main/docs/advanced-usage.md#concurrent-sessions),
[releases](https://github.com/ChromeDevTools/chrome-devtools-mcp/releases).

## Machine-readable `sw exec` results

`sw exec` streams the command's own output unchanged and passes its exit status through. For
telemetry and harness adapters it can also record each call, beside the output rather than in it:

- `--result-file <host path>` writes one JSON record for that call.
- `SOMEWHERE_EXEC_RESULTS=<absolute directory>` appends one record per call to `exec-results.jsonl` there,
  so a harness can collect every call without changing commands.

Each record has schema `sw.exec-result/1`: an event id, start and end times, host, Somewhere version,
provider, machine, repository and working directory, the command name and argument count, whether the
call woke the machine, and host-measured milliseconds for the `locate`, `probe` (working-directory
check) and `command` phases. `status` is `completed`, `failed` (the command exited nonzero, with
`exit_code`) or `error` (Somewhere could not run the command, or lost it: `exit_code` is null and
`failed_phase` and `error_code` say where). Arguments are not recorded because they can carry
credentials. A record that cannot be written produces one warning on stderr and never changes the
command's exit status.

## Session facts before working in a machine

`sw machine facts <machine> [--repo <repo>] [--groups checkout,toolchain,...]` asks `swd` for a
`facts.observe.v1` read and prints a `sw.machine-facts/2` document: the Operations it ran and the
`facts` View. The read goes through the passive probe path. It never starts a stopped machine and never
counts as activity. The View has one row per fact: identity, the repository's checkout, the toolchain
resolved in a login shell and a plain process, listeners, readiness probes, the database marker and
allow-listed configuration. Each row carries its collector's coverage, its freshness and an evidence
selector into the retained read. `--groups` collects only the groups named, and `--repo` reads one
repository alone.

A stopped machine is reported as stopped, with `machine.start.v1` as a next action. `--wake` submits that
start first and reports it as its own action. A machine recreated or stopped since the read makes the
read's rows stale. A guest without a facts collector is `unsupported`, and the View gives the exact
`sw machine sync-cli` command. Agents read the same View with `GET /v1/views/facts?machine=&repo=&fields=`
at the 8 KiB agent budget (or `sw mcp read facts --arg machine=<machine>`).

A running service's listener row also carries its `source`: `current`, `stale` or `unknown`, with the
reasons when it is stale. A service build records the commit and uncommitted changes of the service and
its libraries, and the service launcher copies that record on start. The service is stale when its checkout has moved on: a new
commit, different uncommitted changes, or a rebuild that has not been restarted. Rebuild and restart a stale service before testing a change.
A process started outside the managed launcher is not attributed, and dev servers that hot-reload their checkout record nothing.

## Symptom diagnosis

`sw machine diagnose <machine> --profile network` asks `swd` for a diagnosis and prints the
`diagnosis` View (`GET /v1/views/diagnosis?profile=&machine=`, 8 KiB). The rows keep evidence and
inferred causes apart. Each check is an `observed` row with its status and an evidence selector. Each
cause is an `inferred` row with `interpretation: true` that names the checks it is based on. The
`verdict` row is `fault_found`, `no_fault_in_checked_evidence` or `unknown`. `unknown` means a required
check did not run: it is missing evidence, not a healthy result.

- `network` keeps the accounts, the VPN tunnel, the route, DNS and each destination apart. A tunnel
  waiting on a code is a VPN login. A route that fails while the tunnel is up and names resolve is a
  route failure.

Diagnosing starts no machine and changes no data, credential, route or DNS setting. Recoveries are next
actions with a target, a reason and an effect class. The command does not run them, and it exits
nonzero for a fault or missing evidence.

## Build plans and build records

From the host, an agent reads build plans and build records without starting the machine:
- `build.plan.v1` serves `GET /v1/views/build-plan?machine=&component=` (`sw mcp read build-plan`), listing ordered steps, runtimes, argv, working directory, expected outputs, preparation writes, missing inputs, and machine limits without running or locking anything.
- `build.records.observe.v1` serves `GET /v1/views/build-record?machine=` (`sw mcp read build-record`), reporting each record's outcome and failure kind (`missing_jdk`, `dependency`, `compilation`, `timeout`, `oom`). A failed build's log is a next action: a Read evidence of the retained lines at the record's `/records/<n>/log_tail` selector.

## Domain packs and pipelines

Universal pipeline observations live in `swd` (`pipelines.observe.v1` and the `pipelines` View, backed by any enrolled code-host bundle implementing `CodeRole`). Domain-specific workflows (such as QA planning/deployment or company issue trackers) are supplied by external Bundle Protocol 2 packs rather than built-in `somewhere` subcommands, and are surfaced automatically through `sw mcp call` and `sw mcp read` once the pack is active.

## Somewhere's own MCP export

`swd` exports its capabilities, Views and evidence over MCP, pinned to the stateless
[2026-07-28 revision](https://modelcontextprotocol.io/specification/2026-07-28/changelog). The daemon
records the revision as its `mcp` protocol Generation. A harness that launches MCP servers as
subprocesses runs `somewhere mcp serve` (prefer `--profile coding` for coding agents). That command relays newline-delimited JSON-RPC on stdin and stdout to
the socket's `POST /v1/mcp`, which serves the revision's Streamable HTTP binding without sessions.

- You are the caller. `--delegation <granted_by>` makes the caller the agent run that a
  `sw agent grant` delegated to, within its ceiling until its expiry.
- `server/discover` replaces the `initialize` handshake. `swd` refuses `initialize` with
  `UnsupportedProtocolVersionError` naming `2026-07-28`, so a client that speaks only an earlier
  revision cannot connect.
- Each capability you may see is one tool. Its schemas come from the registry and its annotations from the
  effect class. Name the Intent key in `_meta` as `dev.fairlycertain.somewhere/key` to retry a call safely. A
  client that cannot set `_meta` passes it as the reserved argument `intent_key`. A call that names
  no key gets a derived one. The same write sent again by the same caller is the same Operation
  while it runs, or once it succeeded if that caller made no other write since. Otherwise it is a new
  Operation, and a failed one is tried anew.
- A note, cancel, answer, steer, queue, abandon or migrate answers with its own outcome. It reports what
  it recorded, such as a note's revision, and the ID and current state of the Operation it is on. It
  never returns that Operation's result, so a note on a failed Operation is not a failed call. An undo
  answers with the compensation it starts.
- A long Operation returns as a task of the `io.modelcontextprotocol/tasks` extension, polled with
  `tasks/get`. A short ask addressed to you returns as an elicitation that the client retries with the
  answer. Any other ask is a pending task that points at the decisions queue, `sw://views/decisions`.
- The Views are resources at `sw://views/<name>`, and evidence is at `sw://evidence/<ref>`.
  The Rust daemon also lists one tool, `view.read`, first, for a harness that reaches tools but
  not resources. It takes `{"view": "<name>", "arguments": {…}}`, or a `sw://` URI as `view`, and
  answers the same page. `"describe": true` answers the View's arguments and the shape of its rows.

`sw mcp call <capability> '<arguments>' --key <key>` makes one call through the same endpoint and
follows its task to the end. `sw mcp read <view> --arg <name>=<value>` reads one View, and
`sw mcp evidence <ref> --selector <pointer>` reads the evidence a result links. Each is one
`resources/read`. The generated skills allow these three commands. Their examples, the Views to read
first and the reads after a call use them.
