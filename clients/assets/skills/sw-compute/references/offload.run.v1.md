# offload.run.v1

Run a self-contained or declared .somewhere/workloads.yaml workload locally or on a remote sandbox with atomic spend reservation and guaranteed teardown.

- Effect: idempotent_write; undone by placement.release.v1.
- Use when: Run a self-contained command, sharded workload, or declared .somewhere/workloads.yaml task with zero leaked sandboxes.
- Avoid when: You only want routing advice (call compute.advise.v1), or you need to sync a local git checkout to a remote sandbox (use `sw dev up --provider <instance> && sw dev run -- <cmd> && sw dev down`).
- Prerequisite, providers observed: Check `sw mcp read compute-brief` or compute.advise.v1.
- Arguments:
  - `allow_payg`: Allow PAYG spend (default false).
  - `artifacts` array: Declared relative output artifact paths to hash before teardown.
  - `budget_per_hour` number: Max hourly spend.
  - `checkout_dir` string: Optional workspace checkout root directory for relative cwd and artifact resolution.
  - `command` array: Command argv to run.
  - `cwd` string: Working directory for command execution.
  - `env` object: Environment variables merged into command execution.
  - `instance` string: Provider instance override.
  - `keep` boolean: Keep sandbox/reservation after run.
  - `lease_minutes` integer: Lease minutes (default 15).
  - `machine` string: Bound target (<instance>/<machine>).
  - `memory_mib` integer
  - `mode` string: auto, local, or remote.
  - `residency` string
  - `shards` integer: Parallel shard count (default 1).
  - `spend_scope` string: Deprecated; derived server-side.
  - `tags` array: Required snapshot/toolchain tags.
  - `timeout_seconds` integer: Command timeout in seconds.
  - `workload` string: Workload label.

```sh
sw mcp call offload.run.v1 '{"allow_payg":false,"command":["cargo","test","--locked"],"keep":false,"lease_minutes":15,"mode":"auto","shards":1,"workload":"rust-check"}' --key <key>
```
