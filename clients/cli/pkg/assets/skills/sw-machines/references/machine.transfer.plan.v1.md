# machine.transfer.plan.v1

Negotiate a verified file transfer route and chunking plan for a machine.

- Effect: repeatable_read.
- Use when: Checking which transfer tier, chunk ceiling, and network boundary a machine supports before moving bytes.
- Prerequisite, machine listed: Read `sw mcp read machines` to confirm the target machine and provider instance.
- Arguments:
  - `direction` string, required: Transfer direction: upload or download.
  - `machine` string, required: Target machine identifier (provider/name).
  - `remote_path` string, required
  - `expected_size_bytes` integer: Optional expected file size in bytes.
  - `instance` string: Optional provider instance ID.
  - `network_scope` string: Allowed network boundary: local_only, existing_control_only, or approved_network.
  - `publish_mode` string: Publication guarantee: replace_file or stage_only.

```sh
sw mcp call machine.transfer.plan.v1 '{"direction":"upload","machine":"local/vm-1","remote_path":"dist/app.bin"}' --key <key>
```
