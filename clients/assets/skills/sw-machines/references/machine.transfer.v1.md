# machine.transfer.v1

Stream a verified file upload or download against a running machine and record its metadata receipt.

- Effect: idempotent_write.
- Use when: Moving files to or from a running machine through its negotiated FileTransfer channel without storing file bytes in SQLite.
- Prerequisite, running machine: The target machine must be running with a FileTransfer channel.
- Arguments:
  - `direction` string, required: Transfer direction: upload or download.
  - `local_path` string, required: Absolute host file path without parent traversal.
  - `machine` string, required: Target machine identifier (provider/name).
  - `remote_path` string, required
  - `instance` string: Optional provider instance ID.
  - `mode` integer: Optional POSIX permission mode (0o000-0o777).
  - `network_scope` string: Allowed network boundary: local_only, existing_control_only, or approved_network.
  - `publish_mode` string: Publication guarantee: replace_file or stage_only.

```sh
sw mcp call machine.transfer.v1 '{"direction":"upload","local_path":"/tmp/app.bin","machine":"local/vm-1","remote_path":"dist/app.bin"}' --key <key>
```
