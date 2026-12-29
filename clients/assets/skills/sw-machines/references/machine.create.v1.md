# machine.create.v1

Create a ticket machine for a branch and provision it, stage by stage.

- Effect: idempotent_write; undone by machine.delete.v1; holds a workflow Lease.
- Use when: A ticket has no machine yet.
- Avoid when: The machine exists, including after a failed create: inspect its Operation and provision that machine to continue the authorised setup. Preserve its data and dirty repositories; never destroy and recreate it to recover a failed step.
- Prerequisite, the name is free: No row of the machines View names it.
- Arguments:
  - `machine` string, required
  - `branch` string
  - `dry_run` boolean: Report the plan without changing anything.
  - `from` string
  - `instance` string
  - `lease_until` string
  - `memory_mib` integer
  - `metadata` object
  - `no_agent_credentials` boolean
  - `no_credentials` boolean
  - `offline` boolean
  - `reap_action` string
  - `refresh_db` boolean
  - `repair` boolean
  - `resource_profile` string
  - `resume` boolean
  - `seed` string
  - `ttl_mode` string: Lease expiry mode when ttl_seconds is set: sliding (default) or fixed.
  - `ttl_seconds` integer: Optional lease lifetime in seconds (60..=2592000), mutually exclusive with lease_until.

```sh
sw mcp call machine.create.v1 '{"branch":"INT-9313","machine":"apple/int-9313"}' --key <key>
```
