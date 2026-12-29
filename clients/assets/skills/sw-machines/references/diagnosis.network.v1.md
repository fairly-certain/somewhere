# diagnosis.network.v1

Diagnose why private services are unreachable: accounts, VPN tunnel, routes and DNS.

- Effect: repeatable_read.
- Use when: A private service is unreachable from this host or a machine; then read `sw mcp read diagnosis --arg subject=network`.
- Avoid when: Changing routes, DNS or the VPN while diagnosing; its recoveries are the person's to run.
- Prerequisite, daemon views available.
- Arguments:
  - `instance` string
  - `machine` string: The machine the symptom shows in, as the machines View names it; the host when absent.

```sh
sw mcp call diagnosis.network.v1 '{}' --key <key>
```
