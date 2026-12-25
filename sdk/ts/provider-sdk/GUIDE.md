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

## Exec hardening

A cloud provider that serves `run` should build on the shared primitives in `src/exec-hardening.ts` rather than writing its own. Each one takes a `GuestExec` callback, which runs one `/bin/sh` command in the guest over the provider's own upstream call, so adopting them does not change the wire contract.

| Primitive | Use it to |
| --- | --- |
| `ExecConcurrencyGuard` (built on `AsyncSemaphore`) | Bound in-flight guest execs per sandbox and per instance. A saturated exec is refused with `SW_PROVIDER_RATE_LIMITED` after a bounded wait; it never queues without limit. |
| `waitForExecReady` | Probe the guest exec channel with `/bin/true` before `allocate`, `start` or `restore` reports `state=running`. |
| `stageStdinVerified`, `verifyStagedFile`, `buildStagedStdinRunCommand` | Stage large stdin as chunks, check its size (`wc -c`) and SHA-256 (`sha256sum`, else `shasum -a 256`), and remove it on a mismatch. A chunk travels inside its command, which Linux caps at 128 KiB; if the provider's exec call takes standard input, pass `chunksOnStdin: true` and chunks can be megabytes. |
| `buildStagedScriptRunCommand` | Run a command too large to send in one request: stage its text with `stageStdinVerified`, then send this short launcher, which checks the digest, removes the file and `eval`s the text in a subshell. |
| `runDetachedWithDrain`, `detachedLaunchCommandBytes` | Run a command that outlives one upstream request, drain its output after it exits, and kill its process group on a timeout. The launch carries the command once; `detachedLaunchCommandBytes` gives its size, for a provider with a ceiling on one command. |
| `EventualConsistencyCache` | Read a just-written sandbox directly by its cached id when the list endpoint has not caught up, and re-apply its cached labels. |

Rules that keep them safe:

- Wrap only the leaf upstream exec call in the guard. Never hold a permit while acquiring another for the same sandbox: staging and readiness probes take their own permits.
- Derive each step's idempotency key from `GuestExecOptions.tag` (for example `${cx.key}-${tag}`). Cleanup and kill steps arrive without a signal so that they still run after the caller aborts.
- Cap staging concurrency at `guard.maxParallelPerSandbox` (the smaller of the per-sandbox and global bounds). Surplus workers only queue on the guard and can refuse themselves.
- An `allocate` or `restore` that answers `state=running` ends the machine's creation: `machine.create.v1` calls `start` only for a machine you left in another state.
- Probe on every path that is about to report `state=running` from a live upstream answer: a fresh create, a start (also when the machine was already running), a restore, and a retry that finds its machine by attempt key. Only a receipt re-read from the upstream operations ledger is reported as stored, without a probe. Never probe for `stop`.
- Run the probe outside any `catch` that tolerates a failed pre-create read. A failed probe is an unknown outcome and must never fall through to a second create.
- The cache is an in-process optimisation. `lookup` must still query the upstream, because the process is restarted between calls in conformance tests.

## File transfers

Every compute provider that declares `"run"` must expose a `FileTransfer` adapter so `sw machine cp`, `sw fs sync`, `sw transfer`, and `sw artifacts` work reliably and within bounded memory:

1. Set `fileTransfer: true` in `describe` and assign `readonly fileTransfer: FileTransfer` on your `ComputeInstance`.
2. Choose the right adapter from `@somewhere/provider-sdk`:
   - **`createBrokerStreamFileTransfer`** (preferred when the upstream API supports binary file upload/download): streams file bytes directly through `setup.net` (`requestStream`, `downloadInto`, `uploadFrom`) via `sw-broker`, advertises `binary_stream: true`, and falls back cleanly when needed.
   - **`createExecFallbackFileTransfer`** (when the upstream only exposes guest exec): runs generation-bound chunked transfers with SHA-256 verification and honestly advertises `binary_stream: false`.
3. Never call raw `fetch(...)` (enforced by `no-raw-fetch-in-providers`) and never advertise `binary_stream: true` on an exec-fallback or buffered `broker.request` path (enforced by `TestComputeProviderFileTransferContract` and `Line::FileTransfer` in `sw provider conform`). Buffered requests stay bounded by `SW_BROKER_BODY_LIMIT`.
4. Never store file payload bytes in receipts, logs, or in-process caches. Verify your adapter with `sw provider conform .` (`file_transfer` checks capability truthfulness, unsafe-path refusal, stopped-machine `NotRunning`, and staged round-trip SHA-256 integrity).
