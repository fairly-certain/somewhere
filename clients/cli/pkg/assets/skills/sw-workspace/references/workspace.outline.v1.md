# workspace.outline.v1

Extract compact structural symbol outlines (exports, types, interfaces, classes, functions, components, line ranges and sha256 digests) across files or a directory in a running machine.

- Effect: repeatable_read; stateless fast-path read outside any Operation when policy allows (no Lease, no op_ ID; `_meta` carries `dev.fairlycertain.somewhere/fast: true`; falls back to an Operation when policy requires a Decision).
- Use when: Surveying a module or directory before reading full files: returns symbol skeletons, line ranges and sha256 digests across dozens of files in one fast call.
- Avoid when: Reading full function bodies, which is workspace.read.v1.
- Prerequisite, the machine is running.
- Arguments:
  - `machine` string, required
  - `depth` integer: Directory traversal depth when using path (default 4).
  - `exclude_tests` boolean: Skip test/spec files (*.test.*, *.spec.*, __tests__/*) when outlining a directory (false by default).
  - `exported_only` boolean: Return only exported/public symbols for ultra-compact outlines (false by default).
  - `include_imports` boolean: Also list import/use lines per file (false by default).
  - `instance` string
  - `max_files` integer: Maximum files to outline (default 30, max 60).
  - `path` string: Directory under the scope to outline when paths is empty (e.g. src/routes/billing).
  - `paths` array: Explicit relative file paths to outline; omit to outline source files under path.
  - `repository` string
  - `root` string

```sh
sw mcp call workspace.outline.v1 '{"machine":"docker/dev-box","path":"src/routes/billing","repository":"packages/web"}' --key <key>
```
