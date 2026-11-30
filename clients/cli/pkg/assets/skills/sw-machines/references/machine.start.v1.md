# machine.start.v1

Wake a stopped machine and wait until it runs.

- Effect: reconcilable_write; holds a resource Lease.
- Use when: A ticket's machine is stopped and you need it running.
- Avoid when: It will not start: read why from the result; never recreate it to work around a failure.
- Prerequisite, the machine is in the machines View: Read `sw mcp read machines` and name the machine exactly as its row does.
- Arguments:
  - `machine` string, required
  - `instance` string
  - `resource_generation` integer

```sh
sw mcp call machine.start.v1 '{"machine":"apple/int-9313"}' --key <key>
```
