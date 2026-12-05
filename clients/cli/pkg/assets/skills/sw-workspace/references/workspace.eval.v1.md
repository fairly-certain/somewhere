# workspace.eval.v1

Run a short JavaScript (Node.js) or Python Code-Mode script inside a running machine with a pre-loaded typed `ws` SDK (list, search, read, readMany, outline, json, run, and transactional write/replace when write: true).

- Effect: non_replayable; holds a workspace Lease.
- Use when: Compressing multi-file exploration, structural analysis, or repetitive mechanical refactors into one fast call instead of 5-15 sequential read/search/patch round-trips.
- Avoid when: Simple single-file reads (workspace.read.v1) or targeted hand-written edits where revertable workspace.patch.v1 steps are preferred.
- Prerequisite, the machine is running.
- Arguments:
  - `code` string, required: Script body: async JS with only `ws` in scope and `return value;` (require what else it needs, such as require('node:fs')), or Python with `ws` and `ws.emit(value)`. Return shapes: ws.list(dir?, {depth?, ext?, hidden?, maxEntries?}) -> {path, kind, size?}[] (files only when ext is set); ws.search(pattern, {path?, literal?, ignoreCase?, globs?, maxMatches?}) -> {path, line, column, text}[]; ws.read(path, {startLine?, endLine?, includeLineNumbers?}) -> string; ws.readMany(paths, {includeLineNumbers?}) -> Record<path, string>; ws.readMeta(path) -> {path, content, sha256, lines, size}; ws.outline(fileOrDirOrPaths) -> {path, lines, sha256, symbols: {kind, name, line, exported, signature}[]} for a file, an array of them for a directory or array; ws.json(path) -> any; ws.run(argv, {cwd?, timeoutMs?, tailLines?, grep?, contextLines?}) -> {exitCode, stdout, stderr}; ws.fs and ws.path are Node's fs and path modules. With write: true: ws.write(path, content) -> {path, bytes} and ws.replace(path, target, replacement, {all?}) -> {path, replacements}, rolled back if the script throws. Keep returned data under 24 KB.
  - `machine` string, required
  - `instance` string
  - `language` string: Runtime language: "js" (default, Node.js) or "python".
  - `max_output_bytes` integer: Maximum stdout/stderr bytes kept before the inline limits of 8 KiB and 4 KiB (default 24576, at most 65536).
  - `omit_stderr_on_success` boolean: False by default, since a script's stderr is its own console.error output: when true, drop stderr of a script that succeeds. A failing script's stderr is always kept.
  - `repositories` array
  - `repository` string
  - `root` string
  - `strip_ansi` boolean: True by default: strip ANSI escape codes and carriage-return progress redraws from stdout and stderr.
  - `timeout_seconds` integer: Script timeout in seconds (default 30, max 120).
  - `write` boolean: False by default (read-only). Set true to enable transactional ws.write/ws.replace under the workspace ExclusiveWrite Lease.

```sh
sw mcp call workspace.eval.v1 '{"code":"const files = ws.list('\''src/routes/billing'\'', { ext: ['\''tsx'\''] }); return files.map(f => ws.outline(f.path));","language":"js","machine":"docker/dev-box","repository":"packages/web"}' --key <key>
```
