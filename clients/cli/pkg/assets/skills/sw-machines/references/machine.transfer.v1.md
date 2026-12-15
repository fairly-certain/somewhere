# machine.transfer.v1

Stream a verified file upload or download against a running machine and record its metadata receipt.

- Effect: idempotent_write.
- Use when: Moving files to or from a running machine through its negotiated FileTransfer channel without storing file bytes in SQLite.
- Arguments:
  - `direction` string, required
  - `local_path` string, required
  - `machine` string, required
  - `remote_path` string, required
  - `instance` string
  - `mode` integer
  - `network_scope` string
  - `publish_mode` string

```sh
sw mcp call machine.transfer.v1 '{"direction":"upload","local_path":"/tmp/app.bin","machine":"local/vm-1","remote_path":"dist/app.bin"}' --key <key>
```
