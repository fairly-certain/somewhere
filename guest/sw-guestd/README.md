# Rust guest agent

`sw-guestd` here is the Rust guest control agent (the retired Go wrapper in
`cli/cmd/sw-guestd` has been removed). It speaks guest control protocol version 1
matching the host client and protocol reference in
[`runtime/crates/guest`](../../runtime/crates/guest/src/lib.rs), and protocol
version 2, the multiplexed workspace calls of the
[fast agent workspace plan](../../docs/cli/exec.md). The
core plan
moves the guest agent to Rust because it lives inside 4 GiB machines beside the application.
Release builds ship static musl `sw-guestd` binaries for `linux-amd64` and `linux-arm64`,
and embed a read-only `.sw.guestd` ELF identity section checked offline by
`forge internal verify-release-guest-agent`.

`guest/` holds crates that run inside Forge machines, as `clients/` holds the client runtime
that runs beside the apps. The binary is a separate process. Rust never links into a Go
binary.

## Behaviour

The agent follows the [guest control crate](../../runtime/crates/guest/src/lib.rs):

- It runs as a root service under the guest's init. It refuses PID 1 and the host vsock
  context, disables process dumps for itself and its commands, listens on vsock port 1024 and
  admits only the host CID. It has no TCP listener.
- Frames are a one-byte tag, a four-byte big-endian length and at most 64 KiB of payload.
  The length is checked before the payload is allocated.
- The first frame is a JSON request. The agent decodes it with the rules of Go's
  `encoding/json`: unknown members are refused, member names match exactly or by Go's case
  folding, a later duplicate wins, `null` leaves a scalar unchanged, invalid UTF-8 and lone
  surrogates become U+FFFD, integers parse as `strconv` parses them, and nothing may follow
  the one object. Readiness is written with Go's field order and string escapes.
- The connection setup and handshake have a five-second deadline. `ping` reports readiness
  only. `exec` resolves the program through the selected PATH, gives the child the login
  defaults plus the selected environment in Go's sorted order, applies the login identity
  with the groups from `/etc/group`, and enters the directory after the identity change.
  Accounts are read from `/etc/passwd` and `/etc/group` as Go's pure `os/user` reads them.
- Commands run in their own process group, or in a new session with a terminal. Signal
  frames reach that group; resize frames change the terminal. Losing the connection kills the
  group. A command that detaches into another session survives. Output still held by a
  descendant is drained for two seconds after the command exits; a successful exit whose
  piped output did not close in time is reported as 127, as Go's `ErrWaitDelay` is.
- SIGINT or SIGTERM cancels every operation and ends the agent after its commands are reaped.
- It has no logger. It does not keep requests, environment values or input.

The agent is a single process built from std threads and `libc`, with no other dependency.
An idle agent has two threads: the accept loop and the signal watcher. Each operation adds a
thread for its connection, its input and each output stream.

## Protocol version 2

Version 2 is defined in [`guest/guest-protocol`](../guest-protocol/src/v2.rs), with typed
bodies in its `wire` module and the host client in its `mux` module. Version 1 clients are
not affected: their requests, readiness and replies are unchanged.

- A connection opens as in version 1. A `REQUEST` with `"protocol": 2`,
  `"method": "session"` and a `user` (and optionally `expected_boot_id`) gets a `READY` with
  `"protocol": 2` and `capabilities` listing `exec`, `ping`, `fs.read`, `fs.patch`,
  `fs.search`, `fs.stat`, `fs.list`, `exec.warm`, `transfer.stat`, `transfer.read`,
  `transfer.stage_write`, `transfer.commit`, `transfer.abort`, `cas.manifest`, `cas.missing`,
  `cas.put`, and `cas.apply`. The session is bound to that user: an
  empty user, root or an unknown account is refused before `READY`, and a call that names
  another user fails with `user_mismatch`. An agent that only speaks version 1 answers
  `FAILURE`, and the host falls back to version 1 `exec`.
- After `READY`, frames carry a four-byte stream ID, a kind and a four-byte length (at most
  64 KiB). A longer message continues over frames whose kind has the `0x80` bit set; an empty
  continuation frame, more than 256 streams with partial messages, or a call on a stream that
  already has one in flight is a protocol error that closes the session. Each call is one
  `CALL` message (`method`, optional `user`, `params`) on a new stream, answered by one
  `RESULT` or `FAILURE` message on the same stream. `CANCEL` abandons a call. Calls run
  concurrently over the one connection, at most 256 per session.
- The root agent answers `ping` itself. For every other method it starts, on the first call for
  a guest user, one `sw-guestd --worker` process for that user and relays the call to it.
  The worker is the agent's own binary, run with the user's groups, group and user ID applied
  before exec and with process dumps disabled. It refuses to run as root, and the root account
  is refused, so the agent never opens a guest file for a call. Later calls reuse the worker;
  one that exits fails its calls in flight and is started again by the next call. The worker
  holds at most 64 calls (16 running) and 64 MiB of call messages; past that a call fails
  `busy` at once.
- Each session's replies go through its own queue (at most 32 MiB) and writer thread, which
  gives each frame 30 seconds to reach the client. A client that stops reading is closed when
  either runs out, without holding up the worker relay other sessions share. When a session
  ends, its calls are detached from the worker and cancelled there; a call cancelled before it
  runs is not run. A reply too large for one message fails `reply_too_large`.
- A request's `root` is the user's home, a directory under it (home-relative, or absolute
  below the home), or in local test mode one under a `--allow-root` directory. Paths are
  relative to it. The worker refuses absolute paths, `..` and a trailing `/` on a file, walks
  every component with `openat(O_NOFOLLOW)`, resolves a symbolic link only while it stays
  inside the root, and holds an entry with `O_PATH` to check its type before it opens it, so
  FIFOs, sockets and devices are never opened.
- `fs.read` reads batches of line or byte ranges under a 64 KiB budget (48 KiB per item,
  128 KiB at most), with each file's SHA-256 and per-item errors. `fs.patch` resolves every
  target to its canonical file, refuses two paths to one file (a link, a hard link or a path
  inside another) as `conflicting_paths`, and validates every edit in memory first, holding at
  most 64 MiB, and writes nothing if any fails (stale digest, missing or ambiguous target, line
  range, existence, size). It also refuses a batch whose reply would not fit one message, and
  one cancelled before its commit. Then it writes each file to a sibling temporary file with the
  old group and mode where it may and renames it into place, checking that the file has not
  changed since it was read; a new file never replaces one that appeared meanwhile. A failure
  part-way puts back only the files still as the batch left them, removes the directories it
  made, and names anything it could not undo in `rollback_errors`. It returns the pre-edit
  bytes (up to 4 MiB) and the new digests. `fs.search` runs `rg --json` from the worker's
  `PATH` by argument vector, or a built-in literal search when `rg` is absent; both take at
  most 64 globs of 1 KiB, and the built-in search reads at most 256 MiB. `fs.stat` describes
  paths without following links. `fs.list` walks a directory to a bounded depth and skips
  `.git` and `node_modules` unless asked; it does not read `.gitignore`. `exec.warm` runs one
  command or ordered steps with the worker's toolchain `PATH`, which the worker builds once,
  with per-step timeouts, bounded output that all steps share within one reply, and exit
  codes; a timeout, a cancel or the end of the worker kills the step's process group.

In local test mode the worker runs as the current user, and calls must name that user.

### Differences from the Go agent

These do not change the protocol:

- `--version` prints the same JSON without `go_version`.
- `--vsock-port PORT` listens on another vsock port, so the agent can run beside the Go
  agent for measurement.
- `--listen-unix PATH` is a local test mode. It serves a new private Unix socket as the
  current user and admits only peers with the same user ID. It skips the guest checks and
  dump protection, as the Go tests call `serveConnection` directly. `--allow-root DIR`, only
  with it, also accepts workspace roots under `DIR`.
- `--expose-local VSOCK_PORT:LOCAL_PORT` runs a dedicated reverse loopback forwarder: it
  disables process dumps, listens on `AF_VSOCK` port `VSOCK_PORT` admitting only
  `VMADDR_CID_HOST`, bounds concurrency to 64 active streams, and splices each stream strictly
  to `127.0.0.1:LOCAL_PORT`. `--expose-local-unix PATH:LOCAL_PORT` is its local test mode over
  a new private Unix socket (`0600`, same-UID peers only). See
  [broker-backed in-guest worker attachment](../../docs/agents/in-guest-worker.md).
- After the command has been reaped, a signal frame is dropped. The Go agent still signals
  that process group ID, which the kernel may have reused.
- Start-up failure messages that quote an operating-system error differ in wording. They go
  to stderr only.

## Build

The crate is a member of the Rust workspace at the repository root
([design](../../docs/proposals/forge/core-platform/rust-workspace.md)). It needs the floor,
Rust 1.100, with `rustfmt`, `clippy` and the musl target, which the root `rust-toolchain.toml`
selects and rustup installs on first use. From the repository root:

```sh
rustup target add x86_64-unknown-linux-musl
cargo build -p sw-guestd --profile dist --target x86_64-unknown-linux-musl
```

The `dist` profile is the workspace's profile for shipped binaries: `release` with LTO and
one codegen unit, stripped. The result is a static-pie binary at
`target/x86_64-unknown-linux-musl/dist/sw-guestd` (or `aarch64-unknown-linux-musl` for
arm64). `make guestd-dist` builds for this Linux host's architecture and installs it
under `cli/dist/linux-<arch>/sw-guestd`. Rust's bundled musl links it, so `cargo-zigbuild`
is not needed. `SOMEWHERE_VERSION`, `SOMEWHERE_COMMIT` and `SOMEWHERE_BUILD_DATE` set the identity at
build time, as the Go linker flags do; the defaults are `dev`, `none` and `unknown`.

## Checks

`make guestd-rust` runs `cargo fmt --check`, `cargo clippy --all-targets -- -D
warnings` and `cargo test` for this crate, and the musl build. The workspace lints apply with
one override: unsafe code is denied rather than forbidden, each module that calls `libc`
allows it in `main.rs`, and every `unsafe` block carries its `// SAFETY:` comment. It then runs the Go package's guest control
checks against that build through `SOMEWHERE_GUESTD_BINARY`, in
[`external_agent.rs`](../../runtime/crates/guest/tests/external_agent.rs):

- the scenarios of the Go agent's own tests: binary streams, selected PATH and environment,
  exit status, input failure, cancellation, detached work, signals, terminal resizing,
  malformed requests, Firecracker vsock negotiation and boot-bound execution;
- a byte comparison: the same raw frames go to the Go agent's `serveConnection` and to this
  binary, and the replies must be identical. Output frame boundaries and the interleaving of
  stdout with stderr follow write timing, so only those may differ.

The CI job `guestd-rust` runs the same target.

`tests/v2_session.rs` runs the binary in local test mode: version 1 readiness and `exec`
unchanged, concurrent version 2 calls through the re-executed worker, path escapes, stale
digests, cancellation, user binding, a stalled client beside a working one, calls cancelled
when their session closes, and stream reuse. The tests skip when run as root, where the worker refuses to start.

These checks run on a Linux host over Unix sockets. They do not prove vsock behaviour inside
a guest kernel, image integration or VM lifecycle recovery.
