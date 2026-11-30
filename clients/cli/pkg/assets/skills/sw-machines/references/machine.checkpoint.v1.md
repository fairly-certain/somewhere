# machine.checkpoint.v1

Capture a stopped machine's disks as a sealed checkpoint.

- Effect: reconcilable_write; holds a resource Lease.
- Use when: Before a risky change to a stopped machine, or to cover its uncommitted work.
- Avoid when: The machine runs: stop it first. Its instance may not take captures yet; the refusal says so and nothing is captured.
- Prerequisite, the machine is in the machines View: Read `sw mcp read machines` and name the machine exactly as its row does.
- Arguments:
  - `machine` string, required
  - `instance` string
  - `resource_generation` integer

```sh
sw mcp call machine.checkpoint.v1 '{"machine":"firecracker/int-9313"}' --key <key>
```
