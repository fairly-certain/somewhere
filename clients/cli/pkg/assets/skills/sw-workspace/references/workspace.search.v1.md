# workspace.search.v1

Search code in a running machine's checkout for a pattern, answering each match's path, line and text.

- Effect: repeatable_read; stateless fast-path read outside any Operation when policy allows (no Lease, no op_ ID; `_meta` carries `dev.fairlycertain.somewhere/fast: true`; falls back to an Operation when policy requires a Decision).
- Use when: Finding symbols or strings without shelling out to rg.
- Prerequisite, the machine is running.
- Arguments:
  - `machine` string, required
  - `pattern` string, required: Regex, or literal string with literal: true.
  - `case_sensitive` boolean: Default true.
  - `context_lines` integer: Context lines around each match.
  - `globs` array: File filter globs (e.g. *.ts, !dist/**).
  - `instance` string
  - `literal` boolean: Match pattern literally.
  - `max_bytes` integer: Max match bytes returned.
  - `max_matches` integer: Max matches returned.
  - `path` string: Subdir to search (default: whole scope).
  - `repository` string
  - `root` string

```sh
sw mcp call workspace.search.v1 '{"globs":["*.ts"],"literal":true,"machine":"firecracker/int-9313","pattern":"deriveDeskPhase","repository":"frontends/frontend"}' --key <key>
```
