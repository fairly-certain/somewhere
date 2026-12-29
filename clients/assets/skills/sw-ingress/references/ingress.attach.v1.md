# ingress.attach.v1

Attach an already-running loopback host listener to the local ingress mux proxy as an observed endpoint with zero kill authority.

- Effect: idempotent_write; holds a workflow Lease.
- Use when: Expose a dev server managed outside Somewhere (for example in tmux) at http://<service>--<machine>[.<realm>].sw.localhost:<mux_port>/ without adopting its process lifecycle.
- Avoid when: Routing a Somewhere-managed machine: declare its route in ~/.config/somewhere/routes instead.
- Prerequisite, listening loopback TCP port: Verify the port (>= 1024) via ingress.listeners.observe.v1.
- Arguments:
  - `machine` string, required: Target host label matching [a-z0-9][a-z0-9-]{0,62}.
  - `port` integer, required: Already-listening loopback TCP port (1024..=65535).
  - `service` string, required
  - `host_rewrite`: Upstream Host header mode: preserve (default) or localhost.
  - `incarnation`: Optional listener incarnation identity.
  - `realm`: Optional realm label for <service>--<machine>.<realm>.sw.localhost.

```sh
sw mcp call ingress.attach.v1 '{"host_rewrite":"preserve","incarnation":"inc-1","machine":"tmux-app","port":3000,"service":"web"}' --key <key>
```
