# workspace.outline.v1

Extract compact structural symbol outlines (exports, types, interfaces, classes, functions, components, line ranges and sha256 digests) across files or a directory in a running machine.

- Effect: repeatable_read; stateless fast-path read outside any Operation when policy allows (no Lease, no op_ ID; `_meta` carries `dev.fairlycertain.somewhere/fast: true`; falls back to an Operation when policy requires a Decision).
- Use when: Surveying a module/dir for symbol skeletons, line ranges, and sha256 before reading full files.
- Avoid when: Reading full bodies (use workspace.read.v1).
- Prerequisite, the machine is running.
- Arguments:
  - `machine` string, required
  - `depth` integer: Traversal depth for path (default 4).
  - `exclude_tests` boolean: Skip test/spec files (default false).
  - `exported_only` boolean: Only exported/public symbols (default false).
  - `include_imports` boolean: Include import/use lines (default false).
  - `instance` string
  - `max_files` integer: Max files (default 30, max 60).
  - `path` string: Subdir to scan when paths is empty.
  - `paths` array: Relative file paths to outline; omit to scan path.
  - `repository` string
  - `root` string

```sh
sw mcp call workspace.outline.v1 '{"machine":"docker/dev-box","path":"src/routes/billing","repository":"packages/web"}' --key <key>
```
