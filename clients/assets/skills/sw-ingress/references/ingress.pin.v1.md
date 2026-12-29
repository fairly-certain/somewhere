# ingress.pin.v1

Pin bare http://localhost:<port>/ to one running local machine's current resource Generation under an exclusive port Lease.

- Effect: idempotent_write; holds a workflow Lease.
- Use when: An OAuth callback or legacy credential requires exact http://localhost:<port>/ rather than http://<machine>.sw.localhost:<port>/.
- Avoid when: Normal multi-machine browsing: prefer http://<machine>.sw.localhost:<port>/ so every machine stays reachable simultaneously.
- Prerequisite, a running local machine in sw://views/endpoints: Read `sw mcp read endpoints` to confirm the machine name and declared port.
- Arguments:
  - `machine` string, required: Running local machine name to route bare localhost:<port> to.
  - `port` integer, required: Declared guest web port (1024..=65535).
  - `force` boolean: When true, replace an existing localhost:<port> pin held by another machine.

```sh
sw mcp call ingress.pin.v1 '{"force":false,"machine":"int-9313","port":3000}' --key <key>
```
