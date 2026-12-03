# workspace.run.v1

Run a command, or ordered or parallel steps such as typecheck, lint and test, in a running machine without a login shell, answering each step's exit code, clean output and time.

- Effect: non_replayable; holds a workspace Lease only when `exclusive_write: true` (no Lease by default).
- Use when: Building, testing or checking guest code; parallel: true runs independent verification steps concurrently, and exclusive_write: true keeps every other writer out while it runs.
- Avoid when: Editing files, which is workspace.patch.v1: a run's changes cannot be reverted.
- Prerequisite, the machine is running.
- Arguments:
  - `machine` string, required
  - `command` array: One argument vector to run, never a shell string.
  - `context_lines` integer: Lines of context kept on each side of every grep match (default 2, max 20).
  - `env` object: Variables added to every step's environment.
  - `exclusive_write` boolean: Hold the workspace's writer Lease while it runs, as an edit does.
  - `grep` string: Optional case-insensitive substring filter (separate alternatives with '|', e.g. 'not ok|FAIL|Error') to keep only matching lines and surrounding context before tail capping.
  - `instance` string
  - `max_output_bytes` integer: Output kept per stream and step: 32768 by default.
  - `omit_stderr_on_success` boolean: True by default: drop the stderr of a step that exits 0, keeping its stdout, so warnings from a passing step do not crowd the answer.
  - `parallel` boolean: False by default: when true, run all steps concurrently and return their results in input order.
  - `repositories` array
  - `repository` string
  - `root` string
  - `secrets` object: Map of ENV_VAR -> named secret binding (from `sw mcp read secrets_bindings`) resolved on the host, injected into step env, and scrubbed from returned stdout/stderr.
  - `stderr_tail_lines` integer: Trailing stderr lines kept on each step; tail_lines when absent.
  - `stdout_tail_lines` integer: Trailing stdout lines kept on each step; tail_lines when absent.
  - `steps` array: Instead of command, steps: each a command, with env, timeout_seconds and a directory under the scope.
  - `stop_on_error` boolean: True by default: stop at the first step that fails (ignored when parallel is true).
  - `strip_ansi` boolean: True by default: strip ANSI escape codes and carriage-return progress redraws from stdout and stderr.
  - `tail_lines` integer: Optional maximum trailing lines kept per stream on each step.
  - `timeout_seconds` integer: The whole run's limit: 600 by default, 1200 at most.

```sh
sw mcp call workspace.run.v1 '{"machine":"firecracker/int-9313","parallel":true,"repository":"frontends/frontend","steps":[{"command":["pnpm","typecheck"]},{"command":["pnpm","lint"]}]}' --key <key>
```
