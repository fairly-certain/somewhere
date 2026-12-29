# machine.refresh.v1

Move a machine's repositories to a branch or their default branches, or refresh a base.

- Effect: idempotent_write; undone by machine.revert.v1; holds a workflow Lease.
- Use when: The person asked to bring an existing machine's code to a branch: name the machine as its machines View row does; dry_run checks it without changing it. Or the person decided, after their own base audit, to prepare a replacement base.
- Avoid when: To recreate or reprovision a machine. Never audit, read or refresh a provider's base on your own: the base audit is the person's step at the host, and a ticket machine's refresh needs none. refresh_db unless the person decided to prepare fresh shared data.
- Prerequisite, the machine is in the machines View: Read `sw mcp read machines` and name the machine exactly as its row does.
- Prerequisite, base audited, for a base only: A base refresh waits on the person's base audit at the host: every base repository clean on its default branch, or the person decided each one. It is the person's step, not an agent's: do not look for a base machine or read its facts, and a ticket machine's refresh skips it.
- Arguments:
  - `machine` string, required
  - `branch` string
  - `dry_run` boolean: Validate the machine without changing repositories.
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

```sh
sw mcp call machine.refresh.v1 '{"branch":"INT-9313","machine":"apple/int-9313"}' --key <key>
```
