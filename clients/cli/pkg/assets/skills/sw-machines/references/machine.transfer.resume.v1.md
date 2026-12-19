# machine.transfer.resume.v1

Verify and resume a generation-bound transfer against a running machine.

- Effect: idempotent_write.
- Use when: Checking whether a prior interrupted transfer already committed on the same machine Generation.
- Prerequisite, running machine: The target machine must still be running on expected_generation.
- Arguments:
  - `expected_generation` integer, required: Machine Generation observed when the transfer started.
  - `expected_sha256` string, required: Expected lowercase 64-hex SHA-256 digest.
  - `expected_size_bytes` integer, required: Expected final file size in bytes.
  - `machine` string, required: Target machine identifier (provider/name).
  - `remote_path` string, required
  - `transfer_id` string, required: Identifier of the prior transfer attempt to reconcile.
  - `instance` string: Optional provider instance ID.

```sh
sw mcp call machine.transfer.resume.v1 '{"expected_generation":1,"expected_sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","expected_size_bytes":1024,"machine":"local/vm-1","remote_path":"dist/app.bin","transfer_id":"tx_01TEST"}' --key <key>
```
