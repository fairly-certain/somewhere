# machine.revert.v1

Put a machine back to a sealed checkpoint in place, keeping its name.

- Effect: idempotent_write.
- Use when: A change to the machine went wrong and the person wants its disk as it was at a checkpoint.
- Avoid when: The work since the checkpoint must be kept: a revert replaces the machine's disk. The capture is of the disk only, so a database recovers as after a crash.
- Prerequisite, the machine is in the machines View: Read `sw mcp read machines` and name the machine exactly as its row does.
- Prerequisite, the machine has a sealed checkpoint: Read the ownership View for its last seal, or seal one with machine.checkpoint.v1 while it is stopped.
- Arguments:
  - `machine` string, required
  - `checkpoint` string: The sealed machine.checkpoint.v1 Operation of this machine; its last seal when absent.
  - `compensates` string: The Operation an undo reverses; set by the kernel.
  - `instance` string
  - `start` boolean: Start the machine after the revert even if it was stopped before.

```sh
sw mcp call machine.revert.v1 '{"machine":"docker/int-9313"}' --key <key>
```
