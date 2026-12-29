# machine.provision.v1

Provision an existing machine for a branch: credentials, repositories, build and services.

- Effect: idempotent_write; when busy: steer; holds a workflow Lease.
- Use when: A machine exists and must be brought up to date with a ticket branch, or an authorised setup failed partway through. Read the failed Operation and its evidence, inspect the machine's current state, restore ordinary stopped prerequisites and retry the failed step or provision the existing machine. Verify the required services' HTTP health before reporting readiness. A transport failure does not prove inherited data is missing; replacing data, changing a base or resolving dirty work needs the person's decision.
- Prerequisite, the machine is in the machines View: Read `sw mcp read machines` and name the machine exactly as its row does.
- Arguments:
  - `machine` string, required
  - `branch` string
  - `dry_run` boolean: Validate the machine and branch without changing anything.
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
sw mcp call machine.provision.v1 '{"branch":"INT-9313","machine":"apple/int-9313"}' --key <key>
```
