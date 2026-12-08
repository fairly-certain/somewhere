# workspace.list.v1

List a directory in a running machine, with each entry's kind, size, mode and modification time.

- Effect: repeatable_read; stateless fast-path read outside any Operation when policy allows (no Lease, no op_ ID; `_meta` carries `dev.fairlycertain.somewhere/fast: true`; falls back to an Operation when policy requires a Decision).
- Use when: Inspecting guest directories without ls or find.
- Prerequisite, the machine is running.
- Arguments:
  - `machine` string, required
  - `depth` integer: Walk depth (default 1).
  - `include_hidden` boolean: Default true.
  - `instance` string
  - `max_entries` integer: Max entries returned.
  - `path` string: Subdir to list (default: scope root).
  - `repository` string
  - `root` string
  - `skip` array: Names to skip (default: .git, node_modules).

```sh
sw mcp call workspace.list.v1 '{"depth":2,"machine":"firecracker/int-9313","path":"src","repository":"frontends/frontend"}' --key <key>
```
