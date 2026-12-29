# build.records.observe.v1

Read the newest record of each build a machine ran, with its failure kind and log tail.

- Effect: repeatable_read.
- Use when: A build in a machine failed or seems slow; then read `sw mcp read build-record`.
- Avoid when: Rebuilding to find out why a build failed: the record says.
- Prerequisite, the machine is running: A stopped machine is reported stopped and left stopped; start it first if the person allows.
- Arguments:
  - `machine` string, required
  - `instance` string

```sh
sw mcp call build.records.observe.v1 '{"machine":"apple/int-9313"}' --key <key>
```
