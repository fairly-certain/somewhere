# Somewhere exec

`sw exec` runs an arbitrary command directly inside one development machine. It is the backend-neutral path
for host-side agents and operators who need more than the declared package scripts accepted by `sw run`.

```sh
sw exec demo-app -- git status --short
sw exec demo-app --repo frontend -- pnpm exec tsc --noEmit
sw exec demo-app --cwd /workspace/api -- cargo test
```

Machine references and `--repo` values normalize like `sw run` and `sw machine open`.
A unique repository basename or complete manifest path resolves to the matching guest directory.
Without `--repo` or `--cwd`, the command runs at the guest workspace root.

## Process contract

- Everything after `--` is passed as an argument vector. Somewhere does not expand variables, split words, or
  interpret redirection: the guest runs `sh -c 'PATH="$HOME/.local/bin:$PATH"; exec "$@"'` with your arguments as
  positional parameters, so the guest `somewhere`/`sw` companion is on `PATH` and every argument arrives verbatim. Use
  `sh -lc '...'` explicitly when shell behavior is intentional.
- A stopped machine is started first (`sw machine wake` does the same on its own); a machine the provider
  reports as stopping is refused with `SW_MACHINE_UNAVAILABLE`.
- Stdin, stdout, and stderr pass through. A guest exit status such as 7 becomes Somewhere's exit status 7, so the
  command composes with scripts and CI.
- `--output quiet` suppresses Somewhere's diagnostic line. JSON and YAML are rejected because arbitrary command
  output cannot be wrapped without changing its byte stream.
- A stopped machine is started before execution. Snapshot and
  otherwise unavailable states are rejected.
- The working directory must exist. `--cwd` accepts only a clean absolute guest path; `--repo` and `--cwd` are
  mutually exclusive.
- Only `SOMEWHERE_MACHINE` and, for tagged machines, `SOMEWHERE_TICKET` are forwarded. Host credentials and `HERDR_*`
  variables are never copied into the guest by this command.

## Agent usage

Use `sw sh` for an interactive shell and `sw exec` for discrete commands whose output and completion an
agent must observe. Prefer `sw run` for package scripts because it validates the declaration and dependency
state, and prefer `sw fs` (or MCP `workspace.*` tools) for reading, searching, and patching files. Run installs, builds, test suites and broad repository searches inside the guest.

Examples suitable for automation:

```sh
sw exec demo-app --output quiet --repo frontend -- pnpm test
sw exec demo-app --output quiet -- sh -lc 'printf "%s\n" "$SOMEWHERE_MACHINE"'
if sw exec demo-app --output quiet --repo frontend -- git diff --quiet; then
  echo clean
fi
```

The default output is deliberately line-oriented and meaningful without color. Help and shell completion do not
require a TTY, and every operation has a non-interactive form.

## Guest file operations (`sw fs` and `sw machine cp`)

Prefer `sw fs` and `sw machine cp` over shell heredocs or `sed`/`python3` one-liners inside `sw exec`:

```sh
# Read a whole file or 1-indexed inclusive line range (supports --repo and -o json)
sw fs read demo-app src/App.tsx --repo frontend --lines 1:80

# Write or atomically patch a file without shell quoting or 4 KiB payload limits
sw fs write demo-app src/config.json --repo frontend < ./config.json
sw fs patch demo-app src/App.tsx --repo frontend --old "OldTitle" --new "NewTitle"

# List directory entries inside a machine
sw fs ls demo-app src --repo frontend

# Copy arbitrary binary archives in either direction with SHA-256 verification
sw machine cp ./bundle.tar.gz demo-app:/tmp/bundle.tar.gz
sw machine cp demo-app:/tmp/report.html ./report.html
```

`sw fs` delegates through `swd`'s `workspace.*` capabilities (`workspace.read.v1`, `workspace.search.v1`, `workspace.patch.v1`, `workspace.eval.v1`, `workspace.run.v1`) over the persistent multiplexed `vsock` channel (see the [Fast agent workspace plan](exec.md)).
