# workspace.list.v1

List a directory in a running machine, with each entry's kind, size, mode and modification time.

- Effect: repeatable_read; stateless fast-path read outside any Operation when policy allows (no Lease, no op_ ID; `_meta` carries `dev.fairlycertain.somewhere/fast: true`; falls back to an Operation when policy requires a Decision).
- Use when: Seeing what a guest directory holds instead of running ls or find through a shell.
- Prerequisite, the machine is running.
- Arguments:
  - `machine` string, required
  - `depth` integer: How deep to walk: 1, the directory's own entries, by default.
  - `include_hidden` boolean: True by default.
  - `instance` string
  - `max_entries` integer: The most entries to answer.
  - `path` string: The directory under the scope; the scope itself by default.
  - `repository` string
  - `root` string
  - `skip` array: Names never listed or entered: .git and node_modules by default.

```sh
sw mcp call workspace.list.v1 '{"depth":2,"machine":"firecracker/int-9313","path":"src","repository":"frontends/frontend"}' --key <key>
```
