# workspace.read.v1

Read several files, or line ranges of them, in a running machine in one call, each with its SHA-256 digest.

- Effect: repeatable_read; stateless fast-path read outside any Operation when policy allows (no Lease, no op_ ID; `_meta` carries `dev.fairlycertain.somewhere/fast: true`; falls back to an Operation when policy requires a Decision).
- Use when: Reading guest source before an edit: pass a file's sha256 to workspace.patch.v1 as expected_sha256.
- Prerequisite, the machine is running.
- Arguments:
  - `items` array, required: Files to read: path, and start_line and end_line, or byte_offset from a truncated item's next_byte_offset.
  - `machine` string, required
  - `include_line_numbers` boolean: Prefix each line with its number and a tab.
  - `instance` string
  - `max_total_bytes` integer: The batch's byte budget: 65536 by default, 131072 at most.
  - `repository` string
  - `root` string

```sh
sw mcp call workspace.read.v1 '{"include_line_numbers":true,"items":[{"end_line":120,"path":"src/app.ts","start_line":1}],"machine":"firecracker/int-9313","repository":"frontends/frontend"}' --key <key>
```
