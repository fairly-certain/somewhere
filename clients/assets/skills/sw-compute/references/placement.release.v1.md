# placement.release.v1

Release an admitted placement on its instance.

- Effect: idempotent_write; holds a workflow and workflow Lease.
- Use when: Work finished or cancelled; release the placement from `sw mcp read placements`.
- Avoid when: Compute still runs; stop it first.
- Prerequisite, admitted placement: From `sw mcp read placements`.
- Arguments:
  - `instance` string, required: Instance ID.
  - `placement` string, required: Placement apply Operation ID.
  - `owner` string: Owning daemon ID (default this daemon).
  - `spend_scope` string: Matching spend scope.

```sh
sw mcp call placement.release.v1 '{"instance":"local","placement":"op_01JBQ8M7A4C6E8G0J274N6Q8S0"}' --key <key>
```
