# machine.transfer.plan.v1

Negotiate a verified file transfer route and chunking plan for a machine.

- Effect: repeatable_read.
- Use when: Checking which transfer tier, chunk ceiling, and network boundary a machine supports before moving bytes.
- Arguments:
  - `direction` string, required
  - `machine` string, required
  - `remote_path` string, required
  - `expected_size_bytes` integer
  - `instance` string
  - `network_scope` string
  - `publish_mode` string

```sh
sw mcp call machine.transfer.plan.v1 '{"direction":"upload","machine":"local/vm-1","remote_path":"dist/app.bin"}' --key <key>
```
