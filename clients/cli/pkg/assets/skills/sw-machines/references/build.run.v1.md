# build.run.v1

Build a component in a running machine and bind what was built and whether its inputs held.

- Effect: idempotent_write; holds a resource Lease.
- Use when: A component must be built in a machine and the result reported.
- Avoid when: To learn why an earlier build failed: read build.records.observe.v1.
- Prerequisite, the machine is running: A stopped machine is reported stopped and left stopped; start it first if the person allows.
- Arguments:
  - `component` string, required: The component the guest's stack builds, such as api, web, a service or a library.
  - `machine` string, required
  - `instance` string
  - `offline` boolean: Fail instead of downloading anything.
  - `only` boolean: Build only the named component, not its missing prerequisites.
  - `repository` string: The repository whose inputs to capture before and after, its path under ~/stack.

```sh
sw mcp call build.run.v1 '{"component":"api","machine":"apple/int-9313","repository":"services/api"}' --key <key>
```
