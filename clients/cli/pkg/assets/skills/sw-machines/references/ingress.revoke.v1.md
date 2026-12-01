# ingress.revoke.v1

Revoke an active ingress share immediately and tear down its external route and guarded loopback listener.

- Effect: idempotent_write; holds a workflow Lease.
- Use when: End an active mobile or colleague preview before its TTL expires.
- Arguments:
  - `share_id` string, required: Share ID to revoke.

```sh
sw mcp call ingress.revoke.v1 '{"share_id":"shr_01"}' --key <key>
```
