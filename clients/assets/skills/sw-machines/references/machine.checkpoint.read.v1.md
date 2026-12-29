# machine.checkpoint.read.v1

Read a sealed checkpoint and the capture its machine's instance restores from it.

- Effect: repeatable_read.
- Use when: Before a revert, a fork or a retire, to see which checkpoint a machine would go back to.
- Prerequisite, the machine is in the machines View: Read `sw mcp read machines` and name the machine exactly as its row does.
- Prerequisite, the machine has a sealed checkpoint: Read the ownership View for its last seal, or seal one with machine.checkpoint.v1 while it is stopped.
- Arguments:
  - `checkpoint` string: The sealed machine.checkpoint.v1 Operation; the machine's last seal when absent.
  - `instance` string
  - `machine` string

```sh
sw mcp call machine.checkpoint.read.v1 '{"machine":"docker/int-9313"}' --key <key>
```
