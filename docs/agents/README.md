# Coding agents

Read the guide matching your task. Return to the [documentation index](../README.md) for other areas.

## Current setup and workflows

- [Agent logins in VMs (`sw auth setup`, `sw auth login`)](agent-auth.md)
- [Broker-backed in-guest worker attachment (`sw-guestd --expose-local`)](in-guest-worker.md)
- [Somewhere agent tools, MCP servers, facts and diagnosis (`sw host sync-agent-tools`, `somewhere mcp`, `sw machine facts|diagnose`)](agent-tools.md)

## Active designs and evaluations

- [Fast agent workspace plan (sub-5ms VM reads/edits over multiplexed `vsock` + MCP)](../cli/exec.md) and baseline evaluation
- Agent proposals
