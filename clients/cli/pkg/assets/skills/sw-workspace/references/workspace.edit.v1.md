# workspace.edit.v1

Run one edit command in a checkout as its one writer; the touched files are snapshotted for a revert.

- Effect: non_replayable; holds a workspace Lease.
- Use when: Changing files another agent may also change: a second writer waits.
- Prerequisite, the machine is running.
- Arguments:
  - `command` array, required: The argument vector to run.
  - `machine` string, required
  - `repository` string, required
  - `instance` string
  - `repositories` array
  - `step` string: A name for the step; the Intent key when absent.

```sh
sw mcp call workspace.edit.v1 '{"command":["sed","-i","s/4.13/5.10/","pom.xml"],"machine":"apple/int-9313","repository":"services/api"}' --key <key>
```
