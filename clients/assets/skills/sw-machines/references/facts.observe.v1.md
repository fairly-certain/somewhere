# facts.observe.v1

Read a running machine's checkout, toolchain, listeners, readiness, database and configuration.

- Effect: repeatable_read.
- Use when: To check a repository's branch, head and changes, which the result names; or before diagnosing a machine, then read `sw mcp read facts --arg machine=<provider>/<name>`.
- Avoid when: Asking every group when one answers the question; it never starts a stopped machine.
- Prerequisite, the machine is running: A stopped machine is reported stopped and left stopped; start it first if the person allows.
- Arguments:
  - `machine` string, required
  - `fields` array: The groups to read: checkout, toolchain, listeners, readiness, database, configuration; every one when absent.
  - `instance` string
  - `repo` string: The repository whose checkout to read, its path under ~/stack such as services/api.

```sh
sw mcp call facts.observe.v1 '{"fields":["checkout","toolchain"],"machine":"apple/int-9313","repo":"services/api"}' --key <key>
```
