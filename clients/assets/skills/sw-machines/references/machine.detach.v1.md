# machine.detach.v1

Detach an enrolled host directory and stop its tracked processes without deleting files.

- Effect: idempotent_write; holds a resource Lease.
- Use when: Invoked by sw machine detach to remove an enrolled hostdir record while preserving all folder contents.
- Arguments:
  - `name` string, required: Name of the enrolled host directory to detach.

```sh
sw mcp call machine.detach.v1 '{"name":"my-app"}' --key <key>
```
