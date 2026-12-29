# build.plan.v1

Read the plan a build of one component would run in a machine, running nothing.

- Effect: repeatable_read.
- Use when: Before building a component, or to explain a build; then read `sw mcp read build-plan`.
- Prerequisite, the machine is running: A stopped machine is reported stopped and left stopped; start it first if the person allows.
- Arguments:
  - `component` string, required: The component the guest's stack builds, such as api, web, a service or a library.
  - `machine` string, required
  - `instance` string
  - `offline` boolean: Fail instead of downloading anything.
  - `only` boolean: Build only the named component, not its missing prerequisites.

```sh
sw mcp call build.plan.v1 '{"component":"notification","machine":"apple/int-9313"}' --key <key>
```
