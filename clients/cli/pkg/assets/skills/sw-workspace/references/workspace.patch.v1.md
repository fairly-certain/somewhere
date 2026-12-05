# workspace.patch.v1

Apply several structured edits to files in a running machine all or not at all, as the workspace's one writer; workspace.revert.v1 undoes the step.

- Effect: non_replayable; holds a workspace Lease.
- Use when: Editing guest source: exact replacements, line ranges, whole-file writes and deletes, guarded by each file's sha256 from workspace.read.v1.
- Avoid when: Running a formatter or codemod, which is workspace.run.v1 or workspace.edit.v1.
- Prerequisite, the machine is running.
- Arguments:
  - `edits` array, required: Each names path and op: replace_exact (target, replacement, expected_matches or replace_all), replace_range (start_line, end_line, replacement, and optional expected_first_line and expected_last_line, the trimmed text of start_line and end_line, refused with anchor_mismatch when they differ), write_file (content or content_base64, create_parents, overwrite) or delete_file; expected_sha256 refuses a file that changed since it was read.
  - `machine` string, required
  - `best_effort` boolean: False by default: when true and the edits touch more than one file, apply each file's edits all or not at all on their own, answer the refused files in failed_edits, and commit one step of the files that changed.
  - `fsync` boolean: Sync each file before it replaces the old one.
  - `instance` string
  - `omit_stderr_on_success` boolean: True by default: drop the stderr of a verify step that exits 0, keeping its stdout, while preserving stderr when verify fails.
  - `refresh_digests_after_verify` boolean: False by default: when true and verify passes, answer after_digests read after verify, so a formatter run as verify leaves usable expected_sha256 values.
  - `repositories` array
  - `repository` string
  - `revert_on_verify_failure` boolean: When true and a verify step exits non-zero, automatically roll back the patched files from their pre-patch snapshots before releasing the Lease.
  - `root` string
  - `step` string: A name for the step; the Intent key when absent.
  - `strip_ansi` boolean: True by default: strip ANSI escape codes and carriage-return progress redraws from verify stdout and stderr.
  - `verify` array: Optional commands run concurrently right after the patch under the same writer Lease (any "{touched}" argv item expands to the patched file paths); each step accepts optional strip_ansi and omit_stderr_on_success overrides.

```sh
sw mcp call workspace.patch.v1 '{"edits":[{"expected_sha256":"sha256:<from workspace.read.v1>","op":"replace_exact","path":"src/app.ts","replacement":"const a = 2;","target":"const a = 1;"}],"machine":"firecracker/int-9313","repository":"frontends/frontend"}' --key <key>
```
