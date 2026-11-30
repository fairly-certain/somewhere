# machine.adopt.v1

Take a machine this daemon never started into its account, as it is.

- Effect: idempotent_write; holds a resource Lease.
- Use when: The ownership View lists the machine unaccounted, and the person says to adopt it.
- Avoid when: The person has not resolved it: unaccounted work is theirs to adopt. Adoption never starts or stops the machine.
- Prerequisite, the machine is in the machines View: Read `sw mcp read machines` and name the machine exactly as its row does.
- Arguments:
  - `machine` string, required
  - `instance` string
  - `resource_generation` integer

```sh
sw mcp call machine.adopt.v1 '{"machine":"apple/int-9313","resource_generation":14}' --key <key>
```
