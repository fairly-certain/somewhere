# compute.advise.v1

Advise local, bound-sandbox, included-pool, or PAYG placement.

- Effect: repeatable_read.
- Use when: Before a build or test when choosing local vs remote compute.
- Avoid when: Target is already pinned.
- Prerequisite, workload inputs: Set workload, command, or memory_mib.
- Arguments:
  - `allow_payg`: Allow PAYG spend (default false).
  - `bound_target`: Bound sandbox (<instance>/<machine>).
  - `budget_per_hour` number: Max hourly spend.
  - `command`: Command head (sanitized).
  - `command_class`: Classified command token.
  - `estimated_duration_secs`: Estimated seconds (<15s stays local).
  - `instance`: Explicit provider instance override.
  - `jurisdiction` string: Legal jurisdiction.
  - `memory_mib`
  - `mode` string: auto, local, or remote.
  - `needs_vpn`: Requires corporate VPN.
  - `region`: Region slug or prefix.
  - `residency` string
  - `shards`: Parallel shard count.
  - `tags` array: Required snapshot/toolchain tags.
  - `workload`: Workload label (e.g. rust-check).
  - `workload_shape` string: burst_cpu, interactive, long_build, or fanout.

```sh
sw mcp call compute.advise.v1 '{"memory_mib":8192,"mode":"auto","workload":"rust-check"}' --key <key>
```
