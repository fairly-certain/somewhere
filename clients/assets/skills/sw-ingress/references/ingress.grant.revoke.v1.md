# ingress.grant.revoke.v1

Revoke an active scoped agent browser grant immediately so its cookie and token stop working.

- Effect: idempotent_write; holds a workflow Lease.
- Use when: End an agent run's local browser access before its TTL expires.
- Prerequisite, an active grant in sw://views/grants: Read `sw mcp read grants` to get the grant_id.
- Arguments:
  - `grant_id` string, required: Grant ID to revoke.

```sh
sw mcp call ingress.grant.revoke.v1 '{"grant_id":"grt_1"}' --key <key>
```
