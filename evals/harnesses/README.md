# Harness adapters

An adapter runs one agent on one task pack and leaves its evidence in a run directory.
`scripts/run-task.sh` seeds the task's tree, calls the adapter, reads the tree back and grades
it. An adapter never grades and never writes a scorecard row.

| Adapter | Agent | Surface | Reaches the code through |
| --- | --- | --- | --- |
| `claude-mcp.sh` | Claude Code (`claude -p`), `claude-opus-5-5` by default | `mcp` | `forge mcp serve`, with only the `mcp__forge__workspace_*` tools allowed |
| `antigravity-cli.sh` | Antigravity, `gemini-4-neon` by default | `cli` | `forge fs <verb> <machine> --root <dir>` |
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

The Antigravity CLI's flags change between builds, and some builds open the desktop app on
any flag, so `antigravity-cli.sh` never probes it. Its invocation is the template in
`ANTIGRAVITY_CMD`, run with `sh -c` and given `PROMPT_FILE`, `MODEL` and `OUT_DIR`. The
template must write `$OUT_DIR/answer.md` and may write `$OUT_DIR/metrics.json`. Set it to match
the installed version before a live run.

## Add an adapter

Copy `host-baseline.sh` or `claude-mcp.sh`, keep the contract above, source `lib.sh` for the
argument parsing, support `--dry-run` and `--smoke`, keep it `shellcheck`-clean, and add a case
for it in `scripts/run-task.sh`.
