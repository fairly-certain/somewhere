# ingress.observe.v1

Observe local machines' abstract service endpoints, bound loopback ports, conflicts, and active bare-localhost pins.

- Effect: repeatable_read.
- Use when: Inspect which web services are declared across local machines and feed the endpoints View without hardcoding owner-local URLs.
- Prerequisite, swd local ingress proxy running: Inspects local routes and pins into `sw mcp read endpoints`.
- Arguments:
  - `reread` boolean: Read every running machine's routes file again immediately rather than waiting for the 10-minute TTL.

```sh
sw mcp call ingress.observe.v1 '{"reread":true}' --key <key>
```
