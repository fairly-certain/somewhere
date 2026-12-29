# machine.checkpoint.retire.v1

Retire a sealed checkpoint: remove its capture so nothing restores from it again.

- Effect: idempotent_write.
- Use when: A checkpoint is no longer wanted and its capture takes space on the host.
- Avoid when: The checkpoint is the machine's last seal, or a revert, a fork or an export names it: the retire is refused SW_CHECKPOINT_PINNED and nothing is removed.
- Prerequisite, a sealed checkpoint nothing pins: Read the ownership View for the machine's seals: a newer seal stands, and no revert, fork or export names this one.
- Arguments:
  - `checkpoint` string, required: The sealed machine.checkpoint.v1 Operation to retire.

```sh
sw mcp call machine.checkpoint.retire.v1 '{"checkpoint":"op_01JBQB3C4D5E6F7G8H9J0K1M2N"}' --key <key>
```
