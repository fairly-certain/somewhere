# machine.enroll.v1

Enroll an existing local host directory as a hostdir machine without copying or isolating files.

- Effect: idempotent_write; holds a resource Lease.
- Use when: Invoked by sw machine enroll to register a local folder with optional realm and routes.
- Prerequisite, existing local directory path: Confirm the target folder exists on the local host before enrolling.
- Arguments:
  - `name` string, required: Enrolled machine name ([a-z0-9][a-z0-9-]{0,62}).
  - `path` string, required: Path to an existing local host directory.
  - `realm` string: Optional realm label for the enrolled directory.
  - `routes` array: Optional route declarations for the enrolled directory.

```sh
sw mcp call machine.enroll.v1 '{"name":"my-app","path":"/path/to/my-app"}' --key <key>
```
