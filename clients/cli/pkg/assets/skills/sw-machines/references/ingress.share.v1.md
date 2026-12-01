# ingress.share.v1

Expose a running local machine's web service over a time-bounded, Generation-fenced HTTPS share (e.g. Tailscale Serve for mobile/tablet devices).

- Effect: idempotent_write; holds a workflow Lease.
- Use when: Access a local VM from a phone, tablet, or colleague over trusted HTTPS without installing a custom CA or exposing dev-introspection endpoints.
- Avoid when: Local desktop browsing on the same host: prefer http://<machine>.sw.localhost:<port>/ with zero exposure.
- Arguments:
  - `machine` string, required: Running local machine name to share.
  - `block_dev_paths` boolean: Block dev-introspection paths such as /.env, /.git, /@vite, and /actuator (default true).
  - `port`: Optional guest web port (1024..=65535); overrides or selects the route by port.
  - `provider` string: Ingress provider kind (default tailscale-serve).
  - `scope`: Audience scope: tailnet (default) or public.
  - `service`: Optional declared service name from ~/.config/somewhere/routes.
  - `ttl_seconds` integer: Share lifetime in seconds between 60 and 86400 (default 3600).

```sh
sw mcp call ingress.share.v1 '{"block_dev_paths":true,"machine":"int-9709","provider":"tailscale-serve","scope":"tailnet","service":"frontend","ttl_seconds":3600}' --key <key>
```
