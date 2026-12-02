# workspace.search.v1

Search code in a running machine's checkout for a pattern, answering each match's path, line and text.

- Effect: repeatable_read; stateless fast-path read outside any Operation when policy allows (no Lease, no op_ ID; `_meta` carries `dev.fairlycertain.somewhere/fast: true`; falls back to an Operation when policy requires a Decision).
- Use when: Finding a symbol or string in guest code instead of running rg through a shell.
- Prerequisite, the machine is running.
- Arguments:
  - `machine` string, required
  - `pattern` string, required: A regular expression, or a literal string with literal: true.
  - `case_sensitive` boolean: True by default.
  - `context_lines` integer: Lines of context before and after each match.
  - `globs` array: Globs selecting the files searched, such as *.ts or !dist/**.
  - `instance` string
  - `literal` boolean: Match the pattern as written.
  - `max_bytes` integer: The most bytes of matches to answer.
  - `max_matches` integer: The most matches to answer.
  - `path` string: A directory under the scope to search; all of it by default.
  - `repository` string
  - `root` string

```sh
sw mcp call workspace.search.v1 '{"globs":["*.ts"],"literal":true,"machine":"firecracker/int-9313","pattern":"deriveDeskPhase","repository":"frontends/frontend"}' --key <key>
```
