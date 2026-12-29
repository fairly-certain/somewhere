# ingress.rebind.v1

Atomically rebind an existing directed service binding in place, preserving its binding_id and listen_port.

- Effect: idempotent_write; holds a workflow Lease.
- Use when: Refresh a binding's pinned incarnation after an expected restart, or switch mode/tap/TTL without tearing down its local listener.
- Prerequisite, active service binding: Check `sw mcp read bindings` for the binding_id created by ingress.bind.v1.
- Arguments:
  - `binding_id` string, required: Active binding ID to rebind in place.
  - `expected_incarnation`: Optional incarnation required to match the live target before rebinding.
  - `mode`: Optional incarnation handling mode update: follow or pin.
  - `tap`: Optional toggle for bounded in-memory redacted L7 summaries.
  - `ttl_seconds`: Optional new lifetime in seconds between 60 and 86400 from now.

```sh
sw mcp call ingress.rebind.v1 '{"binding_id":"bnd_1","expected_incarnation":"boot:pid:1234:5678","ttl_seconds":14400}' --key <key>
```
