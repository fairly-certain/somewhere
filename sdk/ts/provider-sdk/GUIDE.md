# Writing a Somewhere provider kind in TypeScript

A TypeScript provider kind is a small Bun/TypeScript package that depends on `@somewhere/provider-sdk` and compiles to a single pinned binary (`bun build --compile`) speaking Somewhere host protocol 2 over stdin/stdout.

## Quick start

1. Edit `src/index.ts` and declare:
   - `kind`: your provider kind name (for example `gcp`, `boat`, `acme-cloud`).
   - `verbs`: `inventory` is always served; pair `allocate` with `delete`, `start` with `stop`, `capture` with `restore`, plus `run` when the provider executes commands.
   - `configSchema`: an inline JSON Schema (draft 2019-09, no `$ref`).
   - `describe`: platform constraints, optional narrowing pointers, readiness steps, `sealed` capture ID rule, and every outbound `destinations` entry (`https` or `unix`).
2. Never make direct TCP/HTTP calls or read secrets from environment variables. Your process runs inside a Bubblewrap box with `--unshare-net` and `--clearenv`. Use `setup.net.http(destination, ...)` or `setup.net.createBrokerFetch(destination)` so `sw-broker` injects credentials.
3. Pass `cx.key` as your provider's idempotency key on every write, and implement `lookup(cx, attempted)` by querying the remote provider (never in-memory state — the process is restarted during conformance tests).
4. Check it with:

```bash
sw provider conform .
```

5. Install it beside `config.toml` and register an instance:

```bash
sw provider install . --instance my-cloud
```
