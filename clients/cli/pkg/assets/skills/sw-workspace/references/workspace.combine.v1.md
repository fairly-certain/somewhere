# workspace.combine.v1

Combine another workspace's edits into this one; refused until a merge exists.

- Effect: non_replayable; holds a workspace Lease.
- Use when: Bringing another workspace's finished edits into this checkout; not for a first edit.
- Prerequisite, the machine is running.
- Arguments:
  - `from` array, required: The other workspace's repositories.
  - `machine` string, required
  - `repository` string, required
  - `instance` string
  - `repositories` array

```sh
sw mcp call workspace.combine.v1 '{"from":["frontend"],"machine":"apple/int-9313","repository":"services/api"}' --key <key>
```
