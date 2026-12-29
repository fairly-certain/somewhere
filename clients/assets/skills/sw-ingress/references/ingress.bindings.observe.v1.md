# ingress.bindings.observe.v1

List active directed service bindings and their incarnation/fan-in status.

- Effect: repeatable_read.
- Use when: Inspect active bindings in `sw mcp read bindings`.

```sh
sw mcp call ingress.bindings.observe.v1 '{}' --key <key>
```
