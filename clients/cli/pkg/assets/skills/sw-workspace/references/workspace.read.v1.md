# workspace.read.v1

Read several files, or line ranges of them, in a running machine in one call, each with its SHA-256 digest.

- Effect: repeatable_read; stateless fast-path read outside any Operation when policy allows (no Lease, no op_ ID; `_meta` carries `dev.fairlycertain.somewhere/fast: true`; falls back to an Operation when policy requires a Decision).
- Use when: Reading source before edits; pass sha256 to workspace.patch.v1 as expected_sha256.
- Prerequisite, the machine is running.
- Arguments:
  - `items` array, required: Files to read: path plus start_line/end_line or byte_offset.
  - `machine` string, required
  - `include_line_numbers` boolean: Prefix lines with number and tab.
  - `instance` string
  - `max_total_bytes` integer: Batch byte budget (default 38912, max 131072).
  - `repository` string
  - `root` string

```sh
sw mcp call workspace.read.v1 '{"include_line_numbers":true,"items":[{"end_line":120,"path":"src/app.ts","start_line":1}],"machine":"firecracker/int-9313","repository":"frontends/frontend"}' --key <key>
```
