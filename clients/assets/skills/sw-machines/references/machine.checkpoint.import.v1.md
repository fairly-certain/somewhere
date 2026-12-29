# machine.checkpoint.import.v1

Verify a checkpoint export and load its capture into an instance, answering the from a create names.

- Effect: idempotent_write.
- Use when: Restoring a machine from an export on another home, once that daemon's ownership is established.
- Avoid when: An export that does not verify: restore an earlier one instead.
- Prerequisite, verified export directory: Created by machine.checkpoint.export.v1.
- Arguments:
  - `export` string, required: The export's own directory, named for its checkpoint.
  - `instance` string: The provider instance to load the capture into; the host's own when absent.

```sh
sw mcp call machine.checkpoint.import.v1 '{"export":"/home/me/somewhere-checkpoints/op_01JBQB3C4D5E6F7G8H9J0K1M2N","instance":"docker"}' --key <key>
```
