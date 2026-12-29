# ingress.bind.v1

Create a directed, both-end-fenced local loopback binding to a running machine or observed service with optional incarnation pinning and redacted L7 tap summaries.

- Effect: idempotent_write; holds a workflow Lease.
- Use when: Bind a frontend, test runner, or agent to a specific backend incarnation (mode=pin) or follow clean restarts with transition tracking (mode=follow).
- Prerequisite, running machine or observed service endpoint: Check `sw mcp read endpoints` or `sw mcp read machines` for the target service.
- Arguments:
  - `machine` string, required: Target machine name (managed or observed).
  - `service` string, required
  - `consumer_generation`: Optional consumer generation checked on every request.
  - `consumer_scope`: Consumer label stamped on non-authoritative forwarding headers.
  - `fixture_ref`: Optional fixture reference identifier.
  - `listen_port`: Optional loopback listen port (0 or omitted for ephemeral).
  - `mode`: Incarnation handling mode: follow (default) or pin.
  - `port`: Optional explicit target port (1024..=65535).
  - `tap` boolean: Capture bounded in-memory redacted L7 summaries.
  - `ttl_seconds` integer: Binding lifetime in seconds between 60 and 86400 (default 14400).
  - `wiretap_session_id`: Optional external wiretap session identifier.

```sh
sw mcp call ingress.bind.v1 '{"consumer_scope":"fe-master","machine":"int-9709","mode":"pin","service":"api","tap":true}' --key <key>
```
