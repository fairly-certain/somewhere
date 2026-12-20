# Harness adapters

An adapter runs one agent on one task pack and leaves its evidence in a run directory.
`scripts/run-task.sh` seeds the task's tree, calls the adapter, reads the tree back and grades
it. An adapter never grades and never writes a scorecard row.

| Adapter | Agent | Surface | Reaches the code through |
| --- | --- | --- | --- |
| `claude-mcp.sh` | Claude Code (`claude -p`), `claude-opus-5-5` by default | `mcp` | `sw mcp serve`, with only the `mcp__sw__workspace_*` tools allowed |
| `opencode-mcp.sh` | OpenCode (`opencode run`), `opencode-go/deepseek-v4.1-flash` at variant `high` by default | `mcp` | `sw mcp serve`, with every tool denied but `sw_*` and the global OpenCode config replaced |
| `antigravity-mcp.sh` | Antigravity CLI (`agy -p`), `gemini-4-hydrogen-high` by default | `mcp` | `sw mcp serve`, with `GEMINI_HOME` isolated to the run directory and built-in host tools disabled via `--settings` |
| `antigravity-cli.sh` | Antigravity, `gemini-4-neon` by default | `cli` | `sw fs <verb> <machine> --root <dir>` |
| `stock-shell.sh` | Claude Code (`claude -p`), `claude-opus-5-5` by default | `stock-shell` | plain sandbox bash/shell (`sw exec <machine> -- sh -lc ...`) with zero `sw` MCP or `sw fs` helpers (Arm A of the Deletion Test) |
| `host-baseline.sh` | Claude Code on a local copy | `host` | native Read, Edit, Grep and Bash: the Direct Host ceiling |

## Contract

```text
<adapter> --task <task-dir> --out <run-dir> [--machine <machine> --root <dir under ~>]
          [--model <model>] [--trial <n>] [--dry-run]
<adapter> --smoke
```

- `--machine` and `--root` name where the task's tree already is. `host-baseline.sh` takes
  neither: it works in `<run-dir>/work`, which it prepares when it is missing.
- `--dry-run` writes the prompt and prints the agent command without running it.
- `--smoke` only checks that the adapter's programs are installed. It runs nothing, costs
  nothing and is safe in CI.
- The exit status is the agent's.

An adapter writes these files into `<run-dir>`:

| File | Contents |
| --- | --- |
| `prompt.md` | the task prompt, with the machine and root prepended for a machine surface |
| `transcript.jsonl` or `transcript.log` | the agent's raw output |
| `answer.md` | the agent's final answer, which a read-only task's grader reads |
| `metrics.json` | `eval.WorkspaceMetrics` members the adapter could see, plus `items` |
| `meta.json` | `harness`, `surface`, `model`, `wall_ms`, `trial`, `exit_status` |

The Claude adapters derive `metrics.json` from the stream-json transcript (`lib.sh`,
`claude_stream_metrics`): tool errors, spilled tool results, `jq` unpacking, patch attempts and
first-try patches, tokens and the reported cost. These are readings of the transcript, not
measurements of the machine; the comment on `claude_stream_metrics` says how each is counted.

`opencode-mcp.sh` runs `opencode --standalone run --format json`, so the per-run environment
reaches a private server rather than the background service. `OPENCODE_CONFIG_DIR` points at a
per-run `opencode-config/` that replaces `~/.config/opencode`: its `opencode.json` denies every
tool, then allows `sw_*` from the one `sw` MCP server. `OPENCODE_DISABLE_PROJECT_CONFIG` and
`OPENCODE_DISABLE_CLAUDE_CODE` keep project and Claude Code instructions out, and the agent
starts in an empty `opencode-work/`. Provider auth stays in OpenCode's data directory. OpenCode
2.4.1 still registers its `skill` tool; it lists no skills and refuses every call. Set
`OPENCODE_VARIANT` to change the reasoning variant, or to empty for the model's default.
`opencode_stream_metrics` reads the same `metrics.json` keys from its JSONL stream; its comment
says how tokens, cost and `llm_thinking_ms` are counted.

`antigravity-mcp.sh` runs `agy -p --model <model> --output-format stream-json --mode auto --dangerously-skip-permissions --disable-slash-commands --settings <run-dir>/settings.json` inside an empty `<run-dir>/agy-work` directory with `GEMINI_HOME=<run-dir>/gemini-home`. Its per-run `gemini-home/config/mcp_config.json` registers only the `sw` stdio MCP server (`sw mcp serve --profile $MCP_PROFILE`), and `settings.json` disables built-in host filesystem, shell, web, and subagent tools. `antigravity_stream_metrics` derives `metrics.json` and `answer.md` from `transcript.jsonl`.

The Antigravity CLI's flags change between builds, and some builds open the desktop app on
any flag, so `antigravity-cli.sh` never probes it. Its invocation is the template in
`ANTIGRAVITY_CMD`, run with `sh -c` and given `PROMPT_FILE`, `MODEL` and `OUT_DIR`. The
template must write `$OUT_DIR/answer.md` and may write `$OUT_DIR/metrics.json`. Set it to match
the installed version before a live run.

## Add an adapter

Copy `host-baseline.sh`, `claude-mcp.sh` or `opencode-mcp.sh`, keep the contract above, source `lib.sh` for the
argument parsing, support `--dry-run` and `--smoke`, keep it `shellcheck`-clean, and add a case
for it in `scripts/run-task.sh`.
