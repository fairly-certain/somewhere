# machine.proxy.poll.v1

Recurring background poll that refreshes the loopback web proxy's bound ports and guest routes every 30 seconds.

- Effect: repeatable_read.
- Use when: Daemon-internal recurring schedule; clients should invoke one-shot machine.proxy.status.v1 or ingress.observe.v1 instead.
- Avoid when: Submitting interactively from CLI or MCP: recurring capabilities never settle; use machine.proxy.status.v1 or ingress.observe.v1.
- Arguments:
  - `reread` boolean: Read every running machine's routes file again now, not only the ones due.

```sh
sw mcp call machine.proxy.poll.v1 '{}' --key <key>
```
