# inventory.observe.v1

Read one provider instance's machines into the machines View.

- Effect: repeatable_read.
- Use when: The machines View is stale, or a machine changed outside Somewhere.
- Prerequisite, provider instance configured: Read `sw mcp read providers`.
- Arguments:
  - `instance` string: The provider instance to read, by ID; the host's own when absent.

```sh
sw mcp call inventory.observe.v1 '{"instance":"local"}' --key <key>
```
