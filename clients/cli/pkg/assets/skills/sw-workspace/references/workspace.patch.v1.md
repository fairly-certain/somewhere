# workspace.patch.v1

Apply several structured edits to files in a running machine all or not at all, as the workspace's one writer; workspace.revert.v1 undoes the step.

- Effect: non_replayable; holds a workspace Lease.
- Use when: Editing guest source (replace_exact, replace_range, write_file, delete_file) guarded by sha256 from workspace.read.v1.
- Avoid when: Formatters/codemods (use workspace.run.v1 or workspace.edit.v1).
- Prerequisite, the machine is running.
- Arguments:
  - `edits` array, required: Structured edits (replace_exact, replace_range, write_file, delete_file); guard with expected_sha256 and optional expected_first_line/expected_last_line.
  - `machine` string, required
  - `best_effort` boolean: Apply multi-file edits per file, returning refused files in failed_edits (default false).
  - `fsync` boolean: Fsync each file before replace.
  - `instance` string
  - `omit_stderr_on_success` boolean: Drop verify stderr on exit 0 (default true).
  - `refresh_digests_after_verify` boolean: Re-read after_digests after passing verify (e.g. formatters; default false).
  - `repositories` array: Extra repositories in scope.
  - `repository` string
  - `revert_on_verify_failure` boolean: Auto-rollback patched files if verify exits non-zero.
  - `root` string
  - `step` string: Step name (default: Intent key).
  - `strip_ansi` boolean: Strip ANSI/CR redraws from verify output (default true).
  - `verify` array: Post-patch commands run concurrently under the writer Lease ({touched} expands to patched paths); per-step strip_ansi/omit_stderr_on_success overrides supported.

```sh
sw mcp call workspace.patch.v1 '{"edits":[{"expected_sha256":"sha256:<from workspace.read.v1>","op":"replace_exact","path":"src/app.ts","replacement":"const a = 2;","target":"const a = 1;"}],"machine":"firecracker/int-9313","repository":"frontends/frontend"}' --key <key>
```
