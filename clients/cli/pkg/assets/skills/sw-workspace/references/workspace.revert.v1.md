# workspace.revert.v1

Restore only the files one edit's or patch's step touched.

- Effect: non_replayable; holds a workspace Lease.
- Use when: Undoing an agent's workspace.edit.v1 or workspace.patch.v1 step without touching other changes.
- Prerequisite, the machine is running.
- Arguments:
  - `machine` string, required: As the machines View names it, such as apple/int-9313.
  - `operation` string, required: The edit or patch Operation to revert.
  - `instance` string: The provider instance; the host's own when absent.
  - `repositories` array: Further repositories the workspace spans.
  - `repository` string: Its path under ~/stack, such as services/api.
  - `root` string: Instead of the repository, the directory under the home a patch named, such as ~/work.

```sh
sw mcp call workspace.revert.v1 '{"machine":"apple/int-9313","operation":"op_01M6GZ0NM81S1D9JQ8GS4GHR68","repository":"services/api"}' --key <key>
```
