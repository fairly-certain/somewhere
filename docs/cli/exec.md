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
- The target machine must already be running; `sw exec` never wakes a stopped machine (start it first with
  `sw machine start` or `sw machine wake`). Stopped, stopping, snapshot, or otherwise unavailable states are refused.
- Stdin, stdout, and stderr pass through. A guest exit status such as 7 becomes Somewhere's exit status 7, so the
  command composes with scripts and CI.
- Piped input is read to its end and passed to the command, at any size (`echo x | sw exec demo-app -- cat`). The
  command starts once the input has ended, so it never runs with part of its input or with none by mistake.
  - A pipe is waited for however slow its writer is. After 2 seconds without input, one line on stderr says that the
    command has not started and what it waits for. A program that starts `sw` and leaves its own idle pipe as stdin
    makes it wait for ever: pass `--stdin none` or `</dev/null` there.
  - A socket that sends nothing for 2 seconds counts as no input, and one line on stderr says so. Some programs give
    every child a socket they never use or close.
  - `--stdin wait` waits for a socket too. `--stdin none` ignores stdin and skips the wait, as `</dev/null` does.
  - Input that a socket sends after the command started without it fails the call with `SW_EXEC_STDIN_LATE`, even when
    the command itself exited 0. After the first byte there is no limit, so an input that sends something must close.
- On a cloud machine `swd` collects the whole input, up to 64 MiB, before it sends the command. All the input it is
  collecting may take 512 MiB. Past that, `sw exec` waits for room until the command's `--timeout`, and fails with
  `SW_PROVIDER_TIMEOUT` if none came. The operation's result keeps the first 16 MiB of stdout and of stderr. When many
  commands print a lot at once it may keep less, never under 1 MiB of each, and says `truncated`. That
  changes nothing about the output streamed to you.
- Under load a command can queue before it starts. `sw exec` waits for it as long as `swd` says its operation is in
  flight, up to `--timeout` (300 seconds by default) plus 30 seconds.
- `--output quiet` suppresses Somewhere's diagnostic line. JSON and YAML are rejected because arbitrary command
  output cannot be wrapped without changing its byte stream.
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
