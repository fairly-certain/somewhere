# workspace.capsule.v1

Orient in a running machine's checkout in one compact call: its ecosystems, package name, scripts and Makefile targets, the build, test, lint and format commands its manifests suggest, the project's .somewhere/agent-hints, and its top-level entries.

- Effect: repeatable_read; stateless fast-path read outside any Operation when policy allows (no Lease, no op_ ID; `_meta` carries `dev.fairlycertain.somewhere/fast: true`; falls back to an Operation when policy requires a Decision).
- Use when: Starting work in an unfamiliar checkout, before reading source or choosing the commands to give workspace.run.v1 or a patch's verify.
- Avoid when: Reading or searching source, which is workspace.read.v1, workspace.search.v1 or workspace.outline.v1.
- Prerequisite, the machine is running.
- Arguments:
  - `machine` string, required
  - `instance` string
  - `max_depth` integer: How deep to look for manifests and hints: 2 by default, 3 at most.
  - `repository` string
  - `root` string

```sh
sw mcp call workspace.capsule.v1 '{"machine":"firecracker/int-9313","repository":"frontends/frontend"}' --key <key>
```
