# ingress.grant.v1

Issue a short-lived, machine-Generation-bound, method/path-scoped local browser grant for an agent run (Playwright, preview_*, or Tier 2 evals).

- Effect: idempotent_write; holds a workflow Lease.
- Use when: Let a delegated agent inspect or test a local machine's web UI through swd without exposing personal 1Password vaults, host cookies, or raw cloud tokens.
- Avoid when: External device or colleague sharing over Tailscale/public HTTPS: use ingress.share.v1 instead.
- Prerequisite, a running local machine in sw://views/endpoints: Read `sw mcp read endpoints` for machine and service/port; if setting persona, check `sw mcp read personas` for agent_allowed.
- Arguments:
  - `agent_principal` string, required: Agent principal receiving the grant (e.g. agent:claude/session-1).
  - `machine` string, required: Running local machine name to grant scoped browser access to.
  - `methods` array: Allowed HTTP methods (default ["GET", "HEAD"]).
  - `path_prefixes` array: Allowed URL path prefixes starting with '/' (default ["/"]).
  - `persona`: Optional dev SSO persona name from personas.yaml (must have agent_allowed: true).
  - `port`: Optional explicit guest web port (1024..=65535).
  - `service`: Optional declared service name from ~/.config/somewhere/routes.
  - `ttl_seconds` integer: Grant lifetime in seconds between 60 and 3600 (default 900).

```sh
sw mcp call ingress.grant.v1 '{"agent_principal":"agent:claude/session-1","machine":"int-9709","methods":["GET","HEAD"],"path_prefixes":["/"],"service":"frontend","ttl_seconds":900}' --key <key>
```
