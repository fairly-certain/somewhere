# workspace.run.v1

Run a command, or ordered or parallel steps such as typecheck, lint and test, in a running machine without a login shell, answering each step's exit code, clean output and time.

- Effect: non_replayable; holds a workspace Lease only when `exclusive_write: true` (no Lease by default).
- Use when: Building, testing or checking code; parallel: true runs steps concurrently; exclusive_write: true holds writer Lease.
- Avoid when: Editing files (use workspace.patch.v1, which can revert).
- Prerequisite, the machine is running.
- Arguments:
  - `machine` string, required
  - `command` array: Argv to run (not a shell string).
  - `context_lines` integer: Context lines around grep matches (default 2, max 20).
  - `env` object: Extra env vars for every step.
  - `exclusive_write` boolean: Hold writer Lease while running.
  - `grep` string: Case-insensitive '|' filter keeping matching lines + context before tailing.
  - `instance` string
  - `max_output_bytes` integer: Max bytes per stream/step (default 32768).
  - `omit_stderr_on_success` boolean: Drop stderr on exit 0 (default true).
  - `parallel` boolean: Run steps concurrently, returning results in order (default false).
  - `repositories` array: Extra repositories in scope.
  - `repository` string
  - `root` string
  - `secrets` object: ENV_VAR -> secret binding name (host-resolved, scrubbed from output).
  - `stderr_tail_lines` integer: Max trailing stderr lines (default: tail_lines).
  - `stdout_tail_lines` integer: Max trailing stdout lines (default: tail_lines).
  - `steps` array: Multiple steps (command, env, timeout_seconds, directory).
  - `stop_on_error` boolean: Stop on first failure (default true; ignored when parallel).
  - `strip_ansi` boolean: Strip ANSI/CR redraws (default true).
  - `tail_lines` integer: Max trailing lines per stream per step.
  - `timeout_seconds` integer: Total timeout in seconds (default 600, max 1200).

```sh
sw mcp call workspace.run.v1 '{"machine":"firecracker/int-9313","parallel":true,"repository":"frontends/frontend","steps":[{"command":["pnpm","typecheck"]},{"command":["pnpm","lint"]}]}' --key <key>
```
