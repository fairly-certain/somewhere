# ingress.detach.v1

Detach an observed host listener route without killing or signaling its process.

- Effect: idempotent_write; holds a workflow Lease.
- Use when: Stop routing http://<service>--<machine>[.<realm>].sw.localhost:<mux_port>/ while leaving the underlying listener running.
- Prerequisite, attached observed listener route: Check `sw mcp read endpoints` for observed routes attached via ingress.attach.v1.
- Arguments:
  - `machine` string, required: Observed host label matching [a-z0-9][a-z0-9-]{0,62}.
  - `service` string, required

```sh
sw mcp call ingress.detach.v1 '{"machine":"tmux-app","service":"web"}' --key <key>
```
