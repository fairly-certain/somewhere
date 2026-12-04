# ingress.unpin.v1

Release a bare http://localhost:<port>/ pin.

- Effect: idempotent_write; holds a workflow Lease.
- Use when: Stop routing bare localhost:<port> to a pinned machine so another machine or local host process can use it.
- Prerequisite, an active localhost pin in sw://views/endpoints: Read `sw mcp read endpoints` to confirm the pinned port.
- Arguments:
  - `port` integer, required: Pinned loopback port (1024..=65535) to release.

```sh
sw mcp call ingress.unpin.v1 '{"port":3000}' --key <key>
```
