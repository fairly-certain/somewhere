# ingress.listeners.observe.v1

Scan local loopback and wildcard listening TCP ports (>= 1024) on demand without reading process argv or environment variables.

- Effect: repeatable_read.
- Use when: Discover running local services to inspect or attach via ingress.attach.v1.

```sh
sw mcp call ingress.listeners.observe.v1 '{}' --key <key>
```
