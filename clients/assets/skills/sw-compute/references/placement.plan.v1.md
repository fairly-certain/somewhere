# placement.plan.v1

Plan compute placement across instances with cost, quota, and fit reasons; reserves nothing.

- Effect: repeatable_read.
- Use when: Before creating compute, to compare prices, quotas, and fit.
- Avoid when: The machine already exists.
- Prerequisite, providers observed: Read `sw mcp read providers`.
- Arguments:
  - `memory_mib` integer, required: Memory in MiB (required).
  - `allow_payg`: Allow PAYG instances.
  - `architecture` string: amd64 or arm64 (optional).
  - `budget_per_hour` number: Max hourly price.
  - `capabilities` array: Required capability versions.
  - `isolation` string: process, container, vm, or microvm.
  - `jurisdiction` string: Legal jurisdiction.
  - `locality` string: local, fleet, or daemon ID.
  - `persistence` string: persistent or ephemeral.
  - `prefer_remote`: Prefer included_pool remote compute.
  - `providers` array: Allowed instance IDs or kinds.
  - `region` string: Region slug or prefix.
  - `residency` string
  - `tags` array: Required snapshot/workload tags.
  - `workload_shape` string: burst_cpu, interactive, long_build, or fanout.

```sh
sw mcp call placement.plan.v1 '{"architecture":"arm64","memory_mib":2048}' --key <key>
```
