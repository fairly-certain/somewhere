# Somewhere repository launcher

`sw machine open` (and `sw open`) resolves repositories inside the selected Apple, Firecracker, or remote guest and opens supported editors through SSH.

## Interactive picker

Run without a repository to start the full-screen Bubble Tea picker:

```sh
sw machine open demo-app
sw machine open demo-app --editor zed
sw machine open demo-app --action terminal
```

Repository metadata loads concurrently after the list appears. Each row shows its category, current branch, clean or modified state, and a known local service URL when applicable.

| Key | Action |
|---|---|
| typing | Start or extend fuzzy filtering |
| `/` | Explicitly enter filtering mode; useful for reserved letters |
| `up` / `down`, `j` / `k` | Move selection |
| `enter` | Apply a filter or perform the selected action |
| `e` | Cycle the configured editors while browsing |
| `a` | Cycle `editor`, `terminal`, and `copy` actions while browsing |
| `.` | Target the entire workspace |
| `esc` | Clear the filter; cancel when no filter is active |
| `?` | Toggle expanded help |
| `q`, `ctrl+c` | Cancel without performing an action |

Cancelling prints nothing and exits with status 130, so a script can tell a cancel from a failure.

The letters `e`, `a`, `q`, `j`, and `k` are browsing shortcuts. Press `/` before entering a filter that starts with one of them.

## Non-interactive forms

Explicit targets never require a terminal and are suitable for scripts:

```sh
sw machine open demo-app frontends/frontend --editor code
sw machine open demo-app frontend --editor code
sw machine open demo-app backends/services/trigger-service --editor idea
sw machine open demo-app --all --editor webstorm
sw machine open demo-app frontends/frontend --action terminal
sw machine open demo-app frontends/frontend --action copy --output json
```

The `copy` action copies the SSH URI for the guest path. The `terminal` action opens a guest shell at that directory. Structured results remain on stdout; interactive rendering and diagnostics use stderr.

## Accessible and non-TTY operation

Use the line-oriented selector when a full-screen TUI is unsuitable:

```sh
sw machine open demo-app --plain
sw machine open demo-app --plain --no-color
```

Without a terminal, Somewhere requires a repository, `--all`, or `--plain`. `--no-color` and the standard `NO_COLOR` environment variable disable picker colours.

## Configuration

Defaults live in `~/.config/somewhere/config.toml` (or project `<repo>/somewhere.toml`):

```toml
editor = "zed"
open_action = "editor"
```

Environment overrides:

```sh
export SOMEWHERE_EDITOR=idea
export SOMEWHERE_OPEN_ACTION=terminal
```

Supported editor identifiers are printed by `sw machine open --help`. They include `code`, `zed`, `cursor`, IntelliJ IDEA, and the JetBrains IDE suite. Aliases such as `z`, `vscode`, `intellij`, and `studio` normalize to safe registered editors.

Repository references accept their complete manifest path or a unique repository basename such as `trigger-service`.
