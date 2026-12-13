# workspace.eval.v1

Run a short JavaScript (Node.js) or Python Code-Mode script inside a running machine with a pre-loaded typed `ws` SDK (list, search, read, readMany, readMeta, outline, json, run, fs, path, and transactional write/replace when write: true).

- Effect: non_replayable; holds a workspace Lease.
- Use when: Batching multi-file exploration or mechanical refactors into one call instead of 5-15 round-trips.
- Avoid when: Single reads (workspace.read.v1) or revertable edits (workspace.patch.v1).
- Prerequisite, the machine is running.
- Arguments:
  - `code` string, required: Async JS (`ws` in scope, `return val;`) or Python (`ws.emit(val)`). With write: true, writes roll back on throw. Keep return < 24 KB.
  - `machine` string, required
  - `instance` string
  - `language` string: "js" (default) or "python".
  - `max_output_bytes` integer: Max stdout/stderr bytes (default 24576, max 65536).
  - `omit_stderr_on_success` boolean: Drop stderr when script succeeds (default false).
  - `repositories` array: Extra repositories in scope.
  - `repository` string
  - `root` string
  - `strip_ansi` boolean: Strip ANSI/CR redraws (default true).
  - `timeout_seconds` integer: Timeout in seconds (default 30, max 120).
  - `write` boolean: Enable transactional ws.write/ws.replace under writer Lease (default false).

```sh
sw mcp call workspace.eval.v1 '{"code":"const files = ws.list('\''src/routes/billing'\'', { ext: ['\''tsx'\''] }); return files.map(f => ws.outline(f.path));","language":"js","machine":"docker/dev-box","repository":"packages/web"}' --key <key>
```
