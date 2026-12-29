# machine.stop.v1

Put a running machine to sleep; its disk and work are kept.

- Effect: reconcilable_write; holds a resource Lease.
- Use when: A machine is idle or the person asks to free the host.
- Prerequisite, the machine is in the machines View: Read `sw mcp read machines` and name the machine exactly as its row does.
- Arguments:
  - `machine` string, required
  - `instance` string
  - `resource_generation` integer

```sh
sw mcp call machine.stop.v1 '{"machine":"apple/int-9313"}' --key <key>
```
