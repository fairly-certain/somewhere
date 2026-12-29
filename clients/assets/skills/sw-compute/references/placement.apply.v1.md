# placement.apply.v1

Admit a placement plan atomically on its selected instance.

- Effect: idempotent_write; undone by placement.release.v1; holds a workflow and workflow Lease.
- Use when: Send a fresh placement.plan.v1 apply member unchanged.
- Avoid when: Plan expired before sending, or selected nothing.
- Prerequisite, fresh plan: From placement.plan.v1.
- Arguments:
  - `configuration` string, required: Instance configuration Generation.
  - `expires` string, required: Plan expiry.
  - `instance` string, required: Selected instance ID.
  - `memory_mib` integer, required
  - `owner` string, required: Owning daemon ID.
  - `plan_digest` string, required: Plan digest.
  - `requirements` object, required: Plan requirements.
  - `resource_generation` integer, required: Placement Generation.
  - `lease_minutes` integer: Lease minutes.
  - `planned_cost` object: The instance's hourly price as the plan read it; a re-plan after expiry never pays more.
  - `planned_payg` boolean: Whether the plan read the instance as pay-as-you-go; a re-plan after expiry never moves onto it.
  - `shards` integer: Reserved shard count.
  - `spend_scope` string: Atomic spend scope.

```sh
sw mcp call placement.apply.v1 '{"configuration":"sha256:9a0b3f4c1d2e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8","expires":"2026-11-08T12:02:00Z","instance":"local","memory_mib":2048,"owner":"dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9","plan_digest":"sha256:1c2d3e4f5061728394a5b6c7d8e9f00112233445566778899aabbccddeeff00","requirements":{"memory_mib":2048},"resource_generation":0}' --key <key>
```
