# ingress.shares.sweep.v1

Recurring background sweep that revokes expired or stale-Generation ingress shares and refreshes the shares View.

- Effect: repeatable_read.
- Use when: Started automatically by swd on boot; clients should read `sw mcp read shares` instead of submitting this recurring capability directly.
- Avoid when: Invoking interactively from CLI or MCP: submitting a recurring capability never settles; read `sw mcp read shares` or run sw ingress shares.

```sh
sw mcp call ingress.shares.sweep.v1 '{}' --key <key>
```
