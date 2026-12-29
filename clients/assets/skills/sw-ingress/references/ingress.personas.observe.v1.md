# ingress.personas.observe.v1

List configured dev SSO personas, active machine persona bindings, and the daemon's local OIDC discovery/JWKS paths.

- Effect: repeatable_read.
- Use when: Inspect which dev personas are configured in personas.yaml and which machines currently have an active dev SSO persona binding.
- Prerequisite, swd running on the local host: Reads configured personas from personas.yaml and active bindings into `sw mcp read personas`.

```sh
sw mcp call ingress.personas.observe.v1 '{}' --key <key>
```
