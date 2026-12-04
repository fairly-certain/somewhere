# machine.delete.v1

Delete a machine once nothing on it would be lost, or despite that with force.

- Effect: reconcilable_write; holds a resource Lease.
- Use when: The person asks to delete a named machine.
- Avoid when: A start failed: a failure is never a reason to delete; report it.
- Prerequisite, the machine is in the machines View: Read `sw mcp read machines` and name the machine exactly as its row does.
- Arguments:
  - `machine` string, required
  - `compensates` string: The create Operation this delete reverses, which an undo names.
  - `force` boolean: Delete even when the destruction analysis finds work that would be lost.
  - `instance` string
  - `resource_generation` integer
  - `stop_first` boolean: Stop a running machine cleanly before deleting it without setting force.

```sh
sw mcp call machine.delete.v1 '{"machine":"apple/int-9313"}' --key <key>
```
