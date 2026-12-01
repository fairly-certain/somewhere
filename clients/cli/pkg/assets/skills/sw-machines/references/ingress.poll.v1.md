# ingress.poll.v1

Recurring background poll that refreshes local ingress endpoints, bound ports, conflicts, and pins into the endpoints View.

- Effect: repeatable_read.
- Use when: Started automatically by swd on boot; clients should read `sw mcp read endpoints` or run one-shot ingress.observe.v1 instead of submitting this recurring capability directly.
- Avoid when: Invoking interactively from CLI or MCP: submitting a recurring capability never settles; use ingress.observe.v1 or read the endpoints View.
- Arguments:
  - `reread` boolean: Read every running machine's routes file again immediately rather than waiting for the 10-minute TTL.

```sh
sw mcp call ingress.poll.v1 '{}' --key <key>
```
