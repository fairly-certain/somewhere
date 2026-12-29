# machine.url.v1

Resolve a running machine's preview URL for a guest port.

- Effect: repeatable_read.
- Use when: Get a machine's browser URL or check if machine.forward.v1 is needed.
- Avoid when: Machine is stopped; start it first.
- Prerequisite, machine running: Check `sw mcp read machines`.
- Arguments:
  - `machine` string, required: Machine provider/name.
  - `port` integer, required: Guest TCP port (1..=65535).
  - `instance` string: Provider instance ID (optional).

```sh
sw mcp call machine.url.v1 '{"machine":"apple/int-9313","port":3000}' --key <key>
```
