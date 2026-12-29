# machine.checkpoint.export.v1

Write a sealed checkpoint to a local directory: a store snapshot, the capture's bytes and a sealed manifest.

- Effect: idempotent_write.
- Use when: A checkpoint must leave the host, for a backup tool to carry off or a restore into another home. Read the ownership View for the machine's last sealed checkpoint first.
- Avoid when: Reverting a machine on this host: its capture is already here.
- Prerequisite, sealed checkpoint: Read `sw mcp read ownership`.
- Arguments:
  - `checkpoint` string, required: The sealed machine.checkpoint.v1 Operation, as the ownership View's checkpoint column names it.
  - `directory` string, required: An absolute local directory: the export is written in a directory named for the checkpoint inside it.

```sh
sw mcp call machine.checkpoint.export.v1 '{"checkpoint":"op_01JBQB3C4D5E6F7G8H9J0K1M2N","directory":"/home/me/somewhere-checkpoints"}' --key <key>
```
