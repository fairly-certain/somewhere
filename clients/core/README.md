# Somewhere client core

`sw-client-core` is the Rust client runtime for native applications, including
[Somewhere Desktop](https://github.com/fairly-certain/somewhere-desktop). It talks
to `swd` over its Unix socket and exposes a blocking Rust API and native bindings
through [UniFFI](https://mozilla.github.io/uniffi-rs/). The core owns its SQLite
client store. If this build cannot read an older store, it renames the old file
aside and creates a fresh one. A second core cannot open the same store for writing.

## What it does

- Persists each root Intent before sending it, including its authority, epoch,
  schema digest and canonical argument digest. Reconciliation looks up the key
  at the recorded authority. It sends nothing and never submits a draft.
- Negotiates the daemon contract version, caches View pages, and can report
  cached data with its age when the daemon is unreachable.
- Resumes Views and Operation journals by cursor and handles resnapshot frames.
- Owns the reconnect backoff. A failed liveness probe interrupts streams so
  they can reconnect. The backoff resets after a stable connection.
- Shares the [wire types](../../core/contract) and [canonical JSON and digest routines](../../core/digest)
  with the daemon. A reply that fails typed decoding is a protocol error.

## Interface

`Core::new(config)` opens a core. `default_config` sets a seven-day receipt
lifetime, a 45-second liveness check, and jittered backoff from 500 ms to five
minutes with a 30-second stable period. `Core::with_clock` lets fixtures supply
an explicit clock.

| Calls | Purpose |
| --- | --- |
| `view`, `view_of`, `view_with`, `subscribe` | Read bounded View pages and follow live updates. |
| `submit`, `lookup`, `reconcile` | Persist and submit a root Intent or reconcile its outcome. |
| `operation`, `events`, `answer`, `cancel`, `trigger` | Read and follow Operations, answer a waiting interaction, or request a change. |
| `probe`, `daemon`, `wait_for_daemon`, `give_way` | Inspect the daemon connection and coordinate a change of build. |
| `save_draft`, `discard_draft`, `intents` | Work with client-local drafts and persisted Intent records. |
| `output`, `preview_url` | Follow raw machine output and resolve preview URLs. |

Each subscription runs on a separate thread and calls the host's listener. The
host runs blocking calls using its own concurrency. See the [exported API](src/lib.rs)
for signatures and the [wire contract](../../contract/README.md) for endpoints.

## Build and test

Run `make client-core` from the repository root for formatting, Clippy and tests.
The crate uses the workspace's lockfile and [Rust toolchain](../../rust-toolchain.toml).
The `fake-daemon` feature exposes the scripted daemon and fixture loader; the
integration test replays the [client fixture](../../docs/proposals/forge/core-platform/fixtures/client-s1.yaml)
over a Unix socket.

## Bindings

Build the library and generate Swift bindings from it:

```sh
cargo build -p sw-client-core --locked --lib
cargo run -p sw-client-core --locked --features bindgen --bin uniffi-bindgen -- \
  generate --library target/debug/libsw_client_core.so --language swift --out-dir bindings/swift
```

Use `target/debug/libsw_client_core.dylib` on macOS. Add `--features fake-daemon`
to the library build to expose the fake daemon and fixture loader in bindings.
