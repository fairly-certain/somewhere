# machine.detach.v1

Detach an enrolled host directory and stop its tracked processes without deleting files.

- Effect: idempotent_write; holds a resource Lease.
- Use when: Invoked by sw machine detach to remove an enrolled hostdir record while preserving all folder contents.
- Prerequisite, enrolled hostdir machine: Check `sw mcp read machines` for the enrolled hostdir name to detach.
- Arguments:
  - `name` string, required: Name of the enrolled host directory to detach.

```sh
sw mcp call machine.detach.v1 '{"name":"my-app"}' --key <key>
```
