# ingress.unbind.v1

Release a directed service binding and close its local loopback listener.

- Effect: idempotent_write; holds a workflow Lease.
- Use when: Tear down an active binding created by ingress.bind.v1.
- Prerequisite, active service binding: Check `sw mcp read bindings` for the binding_id to release.
- Arguments:
  - `binding_id` string, required: Active binding ID to release.

```sh
sw mcp call ingress.unbind.v1 '{"binding_id":"bnd_1"}' --key <key>
```
