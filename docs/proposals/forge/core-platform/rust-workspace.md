# The Rust workspace: design for track R1

Status: the R1 design pass of 7 November 2026, kept as the record of that design. R1 was cut on
7 November 2026 and R2 on 8 November 2026, so the workspace exists. For the crates and their
allowed edges as they are now, read `boundary.toml` and the root `Cargo.toml`, not this page.
Crate versions and minimum Rust versions were read from crates.io on 7 November 2026.

Track R rebuilds the daemon in Rust. The
core plan sets the rules: the design starts from
the kernel, the contract, the fixtures and the scenario files, never from the Go packages. This
document turns those rules into a Cargo workspace, a crate list, the types that carry the
[kernel](kernel.md)'s rules, the store, the errors, the scenario runner with its sweep, the gates
and the commits that deliver R1.

R1 is done when the kernel crate passes S1 and S2 under the Rust runner and the crash sweep,
with the ten invariants and the property tests. The digest, contract and store crates are then
shared with the client core, and the client core's own copies are deleted.

## Decisions in brief

1. One virtual Cargo workspace at the repository root. Its members are the client core, the
   guest agent and every daemon crate under `core/`, `daemon/`, `families/`, `providers/` and `testing/`.
2. The kernel crate has no async runtime. It is a synchronous state machine that owns the one
   log writer. Time and randomness are arguments. The daemon's driver and the scenario runner
   each feed it inputs and run the effects it asks for.
3. `tokio` is the runtime of `forged`, pinned to its newest long-term support line. It never
   enters `forge-digest`, `forge-contract`, `forge-store`, `forge-kernel` or the client core.
4. The invocation pipeline is a typestate. Each stage consumes the previous stage's token, and
   only the pipeline module can make a token.
5. A capability's effect class and its handler are one enum value. A reconcilable write without
   a reconcile hook cannot be written, so it never needs a registration check.
6. The store is one SQLite file per daemon with typed transactions: an acceptance needs a
   `Txn<Full>`, so the compiler refuses an acceptance at `synchronous=NORMAL`.
7. Every library crate returns typed errors that carry the contract's error code and a Forge
   reason. `anyhow` is allowed only in binaries and tests.
8. The scenario runner, its fake provider with the truth ledger, the property tests and the
   sweep are Rust from R1. The Go sweep's 45 distinct boundaries over S1 and S2 are the floor.

## The workspace

### Layout

```text
Cargo.toml              virtual manifest: members, [workspace.dependencies], lints, profiles
Cargo.lock              one lock for every member
deny.toml               cargo-deny: licences, advisories, bans and sources
boundary.toml           the dependency rules, the core size limit and its recorded exceptions
core/
  digest/               forge-digest          R1  RFC 8785 canonical JSON and SHA-256
  contract/             forge-contract        R1  generated wire types from contract/openapi.yaml
  contract-gen/         forge-contract-gen    R1  the generator binary; linked into nothing
  store/                forge-store           R1  the SQLite access layer
  kernel/               forge-kernel          R1  the six nouns and the eight mechanisms
  compute/              forge-compute         R2  resource identities, provider traits, placement inputs
  core/                 forge-core            R2  entry points, target resolution, the compose seam
daemon/
  transport/            forge-transport       R2  HTTP handlers, local credentials, stream framing
  federation/           forge-federation      R2  enrollment, peer sessions, replication
  extensions/           forge-extensions      R2  the external extension host
  bundle/               forge-bundle          K2  both sides of the provider protocol
  broker/               forge-broker          D2  brokered access for a guest
  forged/               forged                R2  the composition root binary
families/
  family-<family>/      forge-family-<family> R2  one per capability family
providers/
  provider-<kind>/      forge-provider-<kind> R1  fake; R2 apple, firecracker; K2 docker
  sdk/                  forge-sdk             K3  the kind SDK
  conform/              forge-conform         K3  the runner behind forge provider conform
testing/
  scenario/             forge-scenario        R1  scenario loader, runner, invariants, properties, sweep
  power-loss/           forge-power-loss      M6  the power-loss VFS, test only
  boundary/             forge-boundary        R1  the dependency check, as a test
clients/core/           forge-client-core     exists; joins the workspace in R1
guest/forge-guestd/     forge-guestd          exists; joins the workspace in R1
```

Directory names keep the Go package names, as the core plan asks. The crates were grouped
into these folders on 16 November 2026 ([development loop plan](../../../contributing/gates.md)); before that they shared one `crates/` folder. Package names carry a
`forge-` prefix, so `forge-digest` never collides with RustCrypto's `digest`, which `sha2` uses.
A crate listed under R2 is not created in R1: no crate exists before the code that exercises it.
The families are named in R2 as each one moves. The first are machines, workspace, QA, VPN and
accounts.

The workspace sits at the repository root because the client core and the guest agent already
live in `clients/` and `guest/`. A `rust/` folder would need `package.workspace` paths that point
up out of it. The root manifest is virtual, so `cargo` at the root builds nothing by accident:
the make targets name what they build.

The two existing crates change in three ways when they join. Their `Cargo.lock` files merge into
the root one. Their profiles move to the root, because Cargo ignores a member's profile. Their
dependency versions move to `[workspace.dependencies]`.

### Profiles

| Profile | Settings | Used by |
| --- | --- | --- |
| `dev` | `debug = "line-tables-only"` for the workspace's crates, `debug = false` for dependencies, and `opt-level = 3` with no debug information for `sha2`, `digest`, `block-buffer` and `hybrid-array` | Tests and local builds: a panic and a backtrace name the file and line (development loop plan, phase 3, 17 November 2026) |
| `debugger` | inherits `dev`, `debug = true` for every crate, dependencies included | A debugger that needs variables and types: `cargo build --profile debugger`, into `target/debugger` |
| `release` | `lto = true`, `codegen-units = 1`, `debug = "line-tables-only"` | `perf`, `heaptrack` and `dhat` runs, which need symbols |
| `dist` | inherits `release`, `strip = true` | Every shipped binary: `forge-guestd` today, `forged` from R2 |

`forge-guestd`'s current release settings become `dist`, and `make guestd-rust` builds
`--profile dist`. The Mac's `build-core.sh` keeps building `release` with
`CARGO_PROFILE_RELEASE_STRIP=false`, as the implementation log records for Xcode 27.

### Crates and their dependencies

| Crate | Responsibility | Workspace dependencies |
| --- | --- | --- |
| `forge-digest` | The one digest: RFC 8785 canonical JSON, `sha256:` digests, the typed `Digest<K>`, and the shared vectors | none |
| `forge-contract` | Wire types generated from `contract/openapi.yaml`, the contract version and the strict fixture decode | none |
| `forge-store` | Opening a store, the advisory lock, typed transactions, the record catalogue with schema digests, and renaming an unreadable store aside | `forge-digest` |
| `forge-kernel` | Intents, Operations, the log, Generations, Leases, Decisions, Views, the pipeline, recovery by effect class, the eight mechanisms and the read-only inspection the invariants use | `forge-digest`, `forge-store` |
| `forge-provider-fake` | The deterministic fake provider: instant and remote profiles, fault points and its own truth ledger | `forge-kernel`; `forge-compute` from R2 |
| `forge-scenario` | The strict scenario loader, the world, the model clients, the ten invariants, the property strategies and the crash sweep | `forge-kernel`, `forge-store`, `forge-digest`, `forge-provider-fake` |
| `forge-boundary` | The workspace dependency check over `cargo metadata`, as a test | none |
| `forge-compute` | Resource identities, requirements, the provider traits, the verbs a kind declares, the provider factory with its class and chain, placement inputs. Organisation-specific workflows stay in external packs (rule 11) | `forge-kernel` |
| `forge-core` | Typed application entry points, target resolution and the compose seam that families register through. No capability family | `forge-kernel`, `forge-compute` |
| `forge-family-*` | One capability family each: its capabilities, folds and readiness steps. The machines family owns generic lifecycle requests and the workspace family owns checkout capabilities | `forge-core`, `forge-kernel`, `forge-compute` |
| `forge-provider-*` | One provider kind each | `forge-kernel`, `forge-compute` |
| `forge-transport` | The HTTP handlers over the generated types, peer credentials, the event stream framing and the raw output channel | `forge-kernel`, `forge-core`, `forge-contract`, `forge-digest` |
| `forge-federation` | Enrollment, peer identity through the host's `tailscaled`, replication and catalogue folds | `forge-kernel`, `forge-transport`, `forge-contract` |
| `forge-extensions` | The external extension host and the dynamic envelope | `forge-kernel`, `forge-core`, `forge-contract` |
| `forged` | The composition root: the driver thread, the runtime, listeners, socket activation, telemetry, registration of every provider and family | all of the above |
| `forge-client-core` | The client runtime, as the client core plan says | `forge-digest`, `forge-contract`, `forge-store` |
| `forge-guestd` | The guest agent | none |

The kernel does not depend on `forge-contract`. The kernel owns its records, and the wire types
belong at adapters, as the core plan says. `forge-transport` maps one onto the other, and a test
there fails when a kernel enum and its contract enum disagree.

### The rules the boundary check enforces

`forge-boundary` reads `cargo metadata --format-version 1` and `boundary.toml`. Its test fails
on any of these:

1. **Allowed edges only.** Each workspace crate's workspace dependencies must be a subset of its
   row in the table above. A new edge is a reviewed change to `boundary.toml`.
2. **No runtime in the shared and kernel crates.** `forge-digest`, `forge-contract`,
   `forge-store`, `forge-kernel` and `forge-client-core` have no path to `tokio`, `hyper`,
   `axum` or any other async runtime in their normal dependencies. The client core links no
   async runtime today, and the kernel stays deterministic.
3. **Core stays small and plain.** `forge-core` has no path to `forge-contract`,
   `forge-transport`, `axum`, `hyper`, `clap`, `uniffi` or any terminal or GUI crate, and no
   edge to a provider or a family.
4. **Providers never see the application.** A `forge-provider-*` crate has no edge to
   `forge-core`, a family, `forge-transport` or another provider.
5. **Families never see each other.** A `forge-family-*` crate has no edge to another family,
   a provider or `forge-transport`.
6. **Only composition roots register.** A provider or family crate may be a normal dependency
   of `forged` only. `forge-scenario` and the provider conformance tests may take one as a
   development dependency. Every crate exposes one `register` function, so the rule also
   means no other crate can call it.
7. **Fault injection never ships.** Nothing in `forged`'s normal dependency graph enables the
   `faults` feature of `forge-kernel` or `forge-provider-fake`.
8. **`anyhow` stays out of libraries.** No library crate lists `anyhow` as a normal dependency.
9. **One version list.** Every external dependency of a member is `workspace = true`, and every
   line in `[workspace.dependencies]` has a comment that gives its reason.
10. **A size limit for core.** `forge-core` holds at most 4,000 lines of Rust that are not blank,
    comments or tests, and no file over 600 such lines. An exception names the file, its limit
    and its reason in `boundary.toml`. The Go core reached 15,742 lines because nothing
    stopped it. A test module, under `#[cfg(test)]` or `#[cfg(all(test, ...))]`, is not
    counted, and the code after it is. A `#[cfg(test)]` on any other item, such as a lock only
    the tests take, counts.
11. **Keep the shared compute contract organisation-neutral.** Put organisation-specific
    lifecycle steps and work recipes in external packs. Provider implementations exercise the
    shared contract through the conformance suite.
12. **A size limit for every file, as a ratchet.** No Rust file under a member's `src/` holds
    more than 600 lines, counted as rule 10 counts them. Each file over 600 on
    17 November 2026 is listed in `boundary.toml` with its count then as its own limit: 47
    files, led by `core/kernel/src/kernel.rs` at 4,294 and `core/compute/src/conformance.rs`
    at 2,965. A listed file fails when it grows past its limit. It also fails when it falls
    more than 25 lines below its limit and the limit stays, so a limit only falls. 25 lines
    lets a small fix through without an edit to `boundary.toml`, which many changes touch,
    and a split or an extraction must lower the limit. A listed file that no longer exists
    fails. `core/contract/src/generated.rs` is generated, so it is exempt, with its reason.
    The integration tests under a member's `tests/` are not counted. Built in phase 2 of the
    [development loop plan](../../../contributing/gates.md).
13. **The surface crates' public API is committed.** Each crate that `boundary.toml` names under
    `[api_listing]` has a listing of its public API in `testing/boundary/api/<crate>.txt`:
    `forge-contract`, `forge-core`, `forge-kernel` and `forge-sdk`. The test fails when the
    sources list differently. See [the public API listings](#the-public-api-listings).

Rule 1 also gives the property the Go check enforced by allowlist: only the kernel appends to the
log. In Rust this is a visibility rule as well. The writer type is `pub(crate)` in
`forge-kernel`, so no other crate can name it.

Built in R1 commit 1: `boundary.toml` at the root and the test in `testing/boundary/tests/`
check rules 1, 2, 8 and 9 and the lint rule below, and that every member has a row and every
row is a member. Rules 3 to 7 and 10 constrain `forge-core`, the providers, the families and
`forged`, which R2 creates; each rule arrives with the first crate it constrains. Rule 1 counts
edges of every kind, development dependencies included, so `forge-scenario`'s development
edge to a provider in rule 6 is a row entry too. The check reads `boundary.toml` with the
`toml` crate, which the crate table below gains. `forge-boundary` has no library code: the check
is a test, and its dependencies are development dependencies, so rule 8 holds for it as well.

### The public API listings

The outer lanes, the interfaces and the providers, build on four crates: `forge-kernel`,
`forge-core`, `forge-sdk` and `forge-contract`. A kernel change that leaves their public API as
it was needs no action from an outer lane. A change to that API is the one signal an outer lane
must read. Rule 13 makes that signal a file in the diff (phase 4, item 6 of the
[development loop plan](../../../contributing/gates.md)).

`testing/boundary/tests/api.rs` parses each crate's sources with `syn`, from the library root
through every `mod` declaration, and writes one sorted line for each item another crate can
name: functions with their full signatures, structs and their `pub` fields, enums and their
variants, traits and their items, type aliases, constants, statics, the `pub` items of inherent
impls, the headers and associated types of trait impls, re-exports and `pub` modules. An item is
public only when it is `pub` and every module on its path is `pub`, or when a `pub use` names it.
`pub(crate)`, `pub(super)`, `pub(in …)` and `#[cfg(test)]` items are left out. A line carries the
item's `cfg` gates and its derive, `cfg_attr`, `non_exhaustive`, `repr` and `doc(hidden)`
attributes. `forge-contract`'s generated wire types are included, because they are the wire
surface.

The listing reads the source, not the compiler's output, because cargo-public-api needs a
nightly toolchain. So it does not expand macros. An invocation of the crate's own
`macro_rules!` lists the `pub` items the macro's transcriber makes, each marked as made by the
macro: a fixed name, or one item for each identifier the invocation binds to a `$name:ident`.
`forge-kernel`'s `reasons!` makes 94 `Reason` constants, `ALL` and `HINTS` this way; `prefixes!`
makes items in a private module, which nothing exports. Another invocation is one line that names
the macro. An exported `macro_rules!` is listed by its name. A derive is listed by its name, not by
the impls it writes. Types print as written, so a change to a private `use` that makes a name
mean another type changes a signature's meaning and not its line. The header of each file says
this.

The test runs in `make -C cli rust-boundary`, which the pre-push hook runs, and in `targeted` for
a change to one of the four crates. When it fails, it prints the lines added and removed. If the
change is intended, `FORGE_API_BLESS=1 cargo test -p forge-boundary --test api` writes the files
again, and the core lane reviews the change to them. A change to a private item, a function body
or formatting leaves the files as they are.

### Lints

The root manifest sets `[workspace.lints]`, and every member has `lints.workspace = true`.

- `unsafe_code = "forbid"`. `forge-guestd` and `forged` override it to `deny` and allow it per
  module: `forge-guestd` for its `libc` calls, `forged` for socket activation. Each `unsafe`
  block carries a `// SAFETY:` comment, which `clippy::undocumented_unsafe_blocks` checks.
- `clippy::unwrap_used`, `clippy::dbg_macro`, `clippy::todo` and `clippy::print_stdout` are
  denied in library crates. `clippy.toml` allows `unwrap` in tests.
- `missing_debug_implementations` and `unreachable_pub` warn, so `-D warnings` denies them.

A lint is never allowed away to make code compile. A confirmed false positive gets an
`#[expect(..., reason = "...")]` at the site, which fails once the lint stops firing.

Added in phase 2 of the [development loop plan](../../../contributing/gates.md):

- `forge-kernel`, `forge-store` and `forge-core` also deny
  `clippy::wildcard_enum_match_arm`, `clippy::expect_used` and `clippy::indexing_slicing` in
  code that is not a test. Each crate root carries
  `#![cfg_attr(not(test), deny(...))]`, because Cargo cannot combine
  `lints.workspace = true` with a member's own lint. The feature-gated support code, such as
  `faults.rs` and the kernel's `fuzz.rs`, is not a test, so it is held to the lints. The
  `[extra_lints]` table in `boundary.toml` names each crate, its lints and the reason. The
  boundary test fails when a listed crate root lacks exactly that attribute, or when a root
  carries one and is not listed.
- Each site that broke one of these lints when they arrived carries
  `#[expect(<lint>, reason = "debt(<class>): <why>")]`, with the class `wildcard`, `expect`
  or `index`. The scorecard counts the marks of each class, and its ratchet lets each count
  only fall. On 17 November 2026: 34 `wildcard` marks, 44 `index` marks over 58 sites, and
  no `expect`. Nine wildcard arms over plain variants now name the variants, with the same
  bodies. A wildcard arm over a foreign `#[non_exhaustive]` enum, such as `rusqlite::Error`,
  cannot name every variant. It carries `reason = "ok(wildcard): foreign non-exhaustive
  enum"`, which is not counted.
- A mark is never on a function, since it would also cover a new site in that function and
  the count would not move. `clippy::wildcard_enum_match_arm` takes its level at the
  `match`, not at the arm, so a wildcard mark is on the `match` itself, in statement or tail
  position, or on the `let` that holds it. A `match` that is a closure's whole body goes in
  a block to take its mark. `clippy::indexing_slicing` takes its level at the index, so its
  mark can be on an arm. An attribute on an assignment does not compile, so an index that
  is assigned to has its mark on the enclosing `if`, `for` or arm.
- A `clippy.toml` in a member's folder, or in a folder between it and the root, replaces the
  root's file and does not merge with it. The boundary test fails when any of these folders
  holds one.
- Every lib and bin crate root carries
  `#![cfg_attr(test, allow(clippy::disallowed_methods, reason = "..."))]`. Clippy holds
  non-test code to the bans in the root `clippy.toml`, and an ast-grep rule holds test code.
  The boundary test skips this rule, with a note, while no root carries the line, and
  enforces it as soon as one does.
- `next::hint` asserts that a next action is at most 240 bytes. Every hint list is a `const`,
  so a longer hint fails to compile (E0080). forged's next-action test still measures every
  hint the composition registers.

Found in R1 commit 1:

- Cargo cannot combine `lints.workspace = true` with a member's own lint, and a module cannot
  allow a lint the crate forbids. So `forge-guestd` carries its own `[lints]` table: the
  workspace's with `unsafe_code = "deny"`. `boundary.toml` records the override with its
  reason, and the boundary test fails when the table differs from the workspace's by anything
  else. `forged` will do the same. The guest agent's `main.rs` puts
  `#[expect(unsafe_code, reason = "...")]` on each module that calls `libc`, and each of its 48
  `unsafe` blocks and two `unsafe impl`s gained its `// SAFETY:` comment.
- `allow-unwrap-in-tests` covers `#[test]` functions and `#[cfg(test)]` modules, not the helper
  functions and trait implementations of an integration test file. The client fixture test's
  seven helpers use `expect` with a message instead.
- Joining the workspace turned on `missing_debug_implementations` and `unreachable_pub` for the
  two crates: 14 client core types gained `Debug` (by derive, or by hand where a field is a
  host trait object), and the guest agent's items, which a binary never exports, became
  `pub(crate)`.

### Edition and the Rust floor

New crates use edition 2024. The client core and the guest agent move to 2024 in their own
commit, through `cargo fix --edition`, so one set of lints applies everywhere.

The floor is **Rust 1.100**, the client core's MSRV and the toolchain on the Mac and in CI.
The root `rust-toolchain.toml` selects it for every checkout, and the workspace sets
`rust-version = "1.100"` once and `resolver = "3"`, so Cargo picks dependency versions whose
`rust-version` the floor meets. The floor was 1.89 until 17 November 2026, when the owner
raised it to 1.100 (development-loop-plan.md, phase 3 item 8). `rusqlite` 0.41 needs 1.89, and
Rust 1.89 stabilised `File::try_lock`, so the store needs no locking crate. The floor rises
only in one commit for the whole workspace and CI together: the toolchain file,
`rust-version` and the workflows' pins.

## The async runtime and the crates

### The runtime: tokio, outside the kernel

The daemon has three kinds of concurrent work. It serves many slow clients: the socket API,
event streams and the raw output channel. It calls providers that can hang. And it waits on
timers from the wake index. These need cheap tasks, deadlines and cancellation. An async
runtime gives them, and threads per stream do not: they cost memory, and a blocked thread
cannot be cancelled.

The kernel is the exception. It owns the log, so its steps must be ordered and repeatable. It
is a synchronous state machine on one thread, the driver thread in `forged`. It never awaits,
never calls a provider and never reads a clock. This turns review finding 5 of the
architecture review of 6 November 2026 (in Git at `44b432f37`) from
discipline into type: a stage function receives the kernel's own state and returns, so a
provider call during Pin, Acquire or a cancel step does not compile.

| Candidate | Verdict |
| --- | --- |
| `tokio` | **Chosen** for `forged`, `forge-transport`, `forge-federation`, `forge-extensions` and the provider crates. `axum`, `hyper` and `tokio-rustls` need it, `tokio::process` runs the Apple tools, and `UnixStream::peer_cred` gives the socket peer's identity. Pinned to the 1.53 long-term support line, which has fixes until September 2027 and an MSRV of 1.71 |
| `smol` | Rejected. The last release was 2.0.2 in September 2024, and `axum` and `hyper`'s server and client do not run on it without adapters |
| `async-std` | Rejected. Discontinued in 2025 in favour of `smol` |
| `compio`, `monoio` | Rejected. Completion-based, thread-per-core runtimes built around `io_uring`. `monoio`'s last release was August 2024, the HTTP ecosystem does not target them, and macOS is a first-class host here |
| Blocking threads only | Kept for the client core, which serves one app. Rejected for the daemon for the reasons above |

The runtime starts multi-threaded with two worker threads and a bounded blocking pool. P7
measures RSS and step-loop p99 for that against a current-thread runtime in R2, and the
cheaper one that meets the targets wins. Built in R2 commit 26: two workers, because a
compiled handler that blocks stops every route of a one-thread runtime. The blocking pool is
tokio's default and is not bounded
(plan, phase 0 item 5).

### Crates chosen for R1

Each line becomes one entry in `[workspace.dependencies]` with an exact `=` pin and its reason
beside it, as the client core pins today. A pin is the newest release at least two weeks old,
or the client core's existing pin.

| Crate | Pin | MSRV | Where | Reason |
| --- | --- | --- | --- | --- |
| `serde` | 1.0.229 | 1.56 | everywhere | The one serialisation framework. Already pinned by the client core |
| `serde_json` | 1.0.154 | 1.71 | everywhere | Wire and store encodings. The `raw_value` feature keeps an entry's canonical payload as `Box<RawValue>`, so it is encoded once and shared, as the Go performance fixes learned |
| `sha2` | 0.11.1 | 1.88 | `forge-digest` | SHA-256 for the one digest. Already pinned by the client core |
| `rusqlite` | 0.41.1 | 1.89 | `forge-store` | SQLite with the `bundled` feature, so every host has the same SQLite. Already pinned by the client core |
| `thiserror` | 2.0.21 | 1.77 | every library | Typed library errors without hand-written `Display` and `source` |
| `tracing` | 0.1.44 | 1.65 | kernel and up | The logging and span facade. Libraries emit; only `forged` installs a subscriber |
| `serde-saphyr` | 2.0.0 | 1.89 | `forge-scenario`, `forge-kernel`, client core tests | Strict YAML for scenario, policy and client fixture files. Pure Rust with `unsafe` forbidden, and it refuses duplicate keys by default. Replaces the client core's `serde_norway` |
| `jiff` | 0.2.38 | 1.70 | kernel and up | `Timestamp` with RFC 3339 parsing and printing in UTC, and durations. Released monthly by its maintainer |
| `ulid` | 3.0.0 | not declared; edition 2018, and its `rand` 0.10 needs 1.85 | `forge-kernel` | Prefixed Crockford ULIDs (fixtures decision 1). The kernel supplies the time and the random bytes, so IDs are deterministic in scenarios |
| `rand` | 0.10.1 | 1.85 | kernel, scenario | The seeded `StdRng` for scenario runs and the system source in `forged`. Already pinned by the client core |
| `proptest` | 1.12.0 | 1.88 | dev only | Property tests with shrinking, over the same steps the scenario files use |
| `insta` | 1.49.0 | 1.66 | dev only | Snapshots: the journal of a real start against `journal-start-machine.jsonl`, the Decision trace against `decision-trace.json`, and View pages |
| `serde_ignored` | 0.1.14 | 1.61 | dev only, `forge-contract` | The strict fixture decode: any member the generated type ignored fails the test |
| `tempfile` | 3.27.0 | 1.63 | dev only | Real store files for the sweep, so a kill is a real close and reopen |
| `anyhow` | 1.0.104 | 1.68 | binaries and tests only | Context on errors where nothing matches on them |
| `typify` | 0.8.0 | not declared | `forge-contract-gen` only | Rust types from the contract's JSON Schema. Oxide's generator, with breaking version bumps when its output changes. It builds on 1.89 or the generator moves to another crate; it is never linked into the daemon |
| `cargo-deny` | 0.20.2 | 1.88 | tool | Licences, advisories, duplicate versions and sources, installed with `cargo install --locked` |
| `toml` | 1.1.8 | 1.85 | dev only, `forge-boundary` | Added in R1 commit 1: the boundary check reads `boundary.toml` and the member manifests. The newest release at least two weeks old on 7 November 2026; 1.2.0 and 1.2.1 were days old |

`uniffi` 0.32.2 and `libc` 0.2.191 stay pinned as the client core and the guest agent pin them.
`serde_norway` 0.9.42 stays pinned for the client fixture loader until `serde-saphyr` replaces
it.

### Crates chosen for R2, recorded now

These are decided so that R2 does not reopen the choice. Each enters the manifest with the
first code that uses it. `tokio` 1.53.3 entered in R2 commit 2, `axum` 0.8.9 in commit 3 and
`tracing-subscriber` 0.3.23 in commit 4, and `hyper` 1.12.0 and `hyper-util` 0.1.21 in commit 5,
at the pins below; `lexopt` 0.3.2 entered in commit 4 and `http-body-util` 0.1.5 in commit 5,
as rust-r2.md records them.

| Crate | Pin today | MSRV | Reason |
| --- | --- | --- | --- |
| `tokio` | 1.53.3 | 1.71 | The runtime, long-term support line |
| `axum` | 0.8.9 | 1.80 | The HTTP server for the socket and the tailnet. Its `serve` accepts a `UnixListener`, and it has server-sent events built in. The 0.8 branch is maintained while `main` works toward 0.9; the last release was April 2026 |
| `hyper` | 1.12.0 | 1.63 | The HTTP layer under `axum` |
| `hyper-util` | 0.1.21 | 1.85 | The HTTP client over Unix sockets: the Tailscale LocalAPI, the Firecracker runtime's API |
| `tokio-rustls` with `rustls` | 0.26.6, 0.23.46 | 1.71 | HTTPS between daemons on the tailnet, with certificates from the host's `tailscaled` |
| `tracing-subscriber` | 0.3.23 | 1.65 | The `forged.log` writer, levelled and timestamped |
| `opentelemetry`, `opentelemetry_sdk`, `opentelemetry-otlp` | 0.33.1 | 1.75 | Not adopted: no build has them. They were chosen for OTLP export at the API, Operation and driver boundaries, pinned as one set. The observability plan proposes that export as an optional layer |
| `tracing-opentelemetry` | 0.34.0 | 1.75 | Not adopted, as the row above. The bridge from `tracing` spans to OpenTelemetry. 0.34 is built against `opentelemetry` 0.33 |

The journal's export as spans and trajectories is a kernel View with an adapter pinned to a
dated revision, as the kernel says. It does not go through `tracing`. Runtime telemetry and the
exported journal are separate on purpose.

### Candidates rejected

| Crate | Why not |
| --- | --- |
| `serde_yaml` | Deprecated by its author in March 2024 |
| `serde_yml` | Unsound and unmaintained (RUSTSEC-2025-0068) |
| `serde_norway` | Maintained but last released in December 2024, and it wraps a C-derived parser. One pure-Rust YAML crate for the workspace is simpler |
| `sqlx` | Async and macro-checked queries the store does not need, and its MSRV is 1.94 |
| `progenitor` | Generates a client the daemon does not need. `typify`, which it uses inside, gives the types alone |
| `openapi-generator` for Rust, `utoipa` | The first needs a Java toolchain and writes weak Rust. The second derives OpenAPI from code, the wrong direction: the contract is the source |
| `async-trait` | Not needed. Handler traits return a boxed future through one type alias in the kernel, which keeps dynamic dispatch without a macro |
| `fs4` | `std::fs::File::try_lock` is stable from Rust 1.89 |
| `chrono`, `time` | Both work. `jiff` has the clearer split between an instant and a zoned time, which is all the kernel needs |
| `cargo-nextest` | Faster test runs, but its MSRV is 1.91, above the floor. `cargo test` is enough at this size |
| `criterion`, `divan` | P7 measures through the daemon's own rigs and the scorecard. A micro-benchmark crate is added only when a measurement needs one |

## How the types carry the kernel's rules

Signatures here are sketches. Field lists are cut short where the [kernel](kernel.md) already
lists them.

### Identities and newtypes

```rust
/// A prefixed Crockford ULID: `op_`, `dmn_`, `ls_`, `dec_`, `ev_` (fixtures decision 1).
pub struct Id<P: Prefix>(Ulid, PhantomData<P>);
pub type OperationId = Id<Op>;
pub type DaemonId = Id<Dmn>;
pub type LeaseId = Id<Ls>;
pub type DecisionId = Id<Dec>;

pub struct IntentKey(String);          // at most 128 characters, checked in `IntentKey::new`
pub struct Seq(u64);                   // one authority's log position
pub struct Epoch(u64);
pub struct Fence(u64);                 // monotonic per resource; only `LeaseTable` makes one
pub struct RestartCount(u32);
pub struct RestartLimit(NonZeroU8);    // five by default; a capability may lower it
pub struct AttemptNo(NonZeroU32);      // an interaction's attempt under its waiting Operation

/// The one cursor: (authority, epoch, seq). Its wire form is an opaque string.
pub struct Cursor { pub authority: DaemonId, pub epoch: Epoch, pub seq: Seq }

/// The attempt identity an effect presents (durability design section 1).
pub struct Attempt { pub operation: OperationId, pub restart: RestartCount, pub fence: Fence }
```

`Fence` has no public constructor and no arithmetic. A fence is compared, presented and
stored, never computed outside the Lease table. `Attempt` matches the
[ownership design](durability/ownership-and-reconciliation.md#decision-2-a-typed-disposition-replaces-the-found-flag)'s
sketch with newtypes in place of the bare string and integers.

The one digest is typed by what it covers, so a payload digest cannot be compared with a schema
digest:

```rust
pub struct Digest<K: DigestKind>([u8; 32], PhantomData<K>);  // displays as `sha256:<hex>`
pub enum Payload {}  pub enum Schema {}  pub enum Fold {}  pub enum Policy {}
pub enum Bundle {}   pub enum Prompt {}  pub enum Registry {}

pub fn canonicalize(text: &str) -> Result<String, CanonicalError>;
pub fn digest<K: DigestKind>(text: &str) -> Result<Digest<K>, CanonicalError>;
```

The client core keeps exposing `sha256:` strings to Swift. The kind exists only on
the Rust side.

As built in R1 commit 3, `DigestKind` is sealed, so the seven kinds are the only ones, and a
`Digest<K>` parses from and displays as the contract's form. Two functions join the sketch:
`canonical_len`, the canonical form's length without building it, which the fuzz target and
later the View budget use, and `format_number`, which returns an error for a NaN or an
infinity rather than a string. `CanonicalError` is an enum: syntax with its byte offset, a
duplicate member, nesting too deep, a number with no finite value, trailing data. A reason
code is the kernel's to attach where it refuses a payload.

### Enums the compiler matches exhaustively

```rust
pub enum OperationState { Live(Live), Settled(Terminal) }
pub enum Live { Accepted, Running, Waiting, Completing }
pub enum Terminal { Succeeded, Failed(Reason), Cancelled, Faulted(Reason), OutcomeUnknown }

pub enum WaitSubject {
    OperationSettled(OperationId),     // operation:<id>:settled
    OperationRead(OperationId),        // operation:<id>:read
    LeaseReleased(LeaseId),            // lease:<id>:released
    Attempt(AttemptNo),                // attempt:<n>
    Time(Timestamp),                   // time:<instant>
    DaemonReachable(DaemonId),         // daemon:<id>:reachable
    External(ExternalSubject),         // any other prefix
}
pub enum WaitPolicy { Any, FailFast, AllSettled }

pub enum EntryKind { Accepted, Intent, Admitted, EffectBegun, Receipt, Result, Published,
                     Settled, Note, Resnapshot }
```

`Terminal` is its own type, so the settle step takes a `Terminal` and cannot settle an
Operation into `Running`. `WaitSubject` prints and parses the prefix forms the kernel lists.
O4 adds `ResourceReleased(ResourceId)` for owners, and every `match` that must handle it fails
to compile until it does.

The effect class and the handler are one value. The class cannot disagree with the handler,
and a reconcilable write cannot exist without its reconcile hook:

```rust
pub type EffectFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub enum Effect {
    RepeatableRead(Arc<dyn Execute>),
    IdempotentWrite(Arc<dyn Execute>),
    ReconcilableWrite(Arc<dyn Reconcilable>),
    NonReplayable(Arc<dyn Execute>),
}

pub trait Execute: Send + Sync + 'static {
    fn execute<'a>(&'a self, call: EffectCall<'a>) -> EffectFuture<'a, Result<Receipt, EffectError>>;
}

pub trait Reconcilable: Execute {
    fn reconcile<'a>(&'a self, call: ReconcileCall<'a>) -> EffectFuture<'a, Result<Disposition, EffectError>>;
}
```

The kernel defines these futures but never polls them. `forged`'s driver polls them on the
runtime; the scenario runner polls them on its manual clock.

### Disposition, with room for O1 to O5

R1 rebuilds today's semantics. Today's three answers already map onto the ownership design's
enum:

```rust
pub enum Disposition {
    Completed { outcome: Outcome, observation: Observation },
    Absent { observation: Observation },
    Unknown { observation: Observation },
}
```

Today's "found" is `Completed`, "not found" is `Absent` and an error is `Unknown`. O1 then adds
`Pending { observation, retry: SignedDuration }` and gives `Absent` a required
`proof: ProviderRevision`. Because the proof is a field of the variant and not an
`Option` beside a kind, an absence without proof cannot be built. A provider that cannot prove
absence answers through `ProviderAnswer::Absent { revision: Option<ProviderRevision> }`, and one
kernel function turns that into `Absent` or `Unknown` by the provider's class. Each new variant
fails every exhaustive match until its recovery rule is written. This is how the design leaves
room for O1 to O5 without a redesign:

| Package | What it adds | Where it lands |
| --- | --- | --- |
| O1 | `Pending`, the proof on `Absent`, the receipt's `disposition` and `observation` fields, the truth-ledger invariant | `kernel::capability`, `kernel::entry`, `forge-scenario` invariants |
| O2 | `Attempt` on the transition request | `forge-compute`'s request type; `Attempt` exists from R1 |
| O3 | `class: ProviderClass` and `chain: Vec<ChainLink>` on `Factory` | `forge-compute` |
| O4 | `owned: bool` on `LeaseDecl`, `under: Option<LeaseId>` on `Lease`, `owner` on the Operation record, the owner capability with its frozen input schema | `kernel::lease`, `kernel::operation`, `kernel::lifetime` |
| O5 | The machine capabilities declare owned Leases | the machines family |

A struct literal of `LeaseDecl` or `Lease` fails to compile when O4 adds its field. That is
wanted: every declaration site is reviewed once.

### Built in R1 commit 6: identities, entries, the log and the fold

`forge-kernel` holds the sketches above with these facts and choices:

- **IDs.** `Id<P>` takes the instant and 80 random bits from an `IdSource` (`RngIds`, seeded
  or from the system); `ulid` 3.0.0 builds without its `std` feature, so it brings no random
  source of its own. Only the upper-case Crockford form parses, so an ID has one spelling.
- **`Reason` holds a `Cow<'static, str>`, not a `&'static str`.** The kernel's own reasons
  are constants in `kernel::reason`, listed by a test. A reason read back from a result
  entry, such as a provider's, keeps its text, which a `&'static str` cannot hold.
- **`Fence` serialises but does not deserialise.** Deserialisation would be a public
  constructor. The Lease table reads stored fences through its own `pub(crate)` path.
- **`WaitSubject` gains `LeaseFenced`.** Fixtures decision 36 has a fenced holder's journal
  record `lease:<id>:fenced` as an event. It is a prefix the kernel owns, so it is not an
  external subject.
- **Entries.** `Body` is one enum with a payload type per kind; the members sit beside the
  header on the wire, and every kind but `result` refuses a member it does not define. A
  result's other members are the capability's output, such as `machine`. An admitted entry
  is an enum tagged by `intent`, so `migrate`, removed on 7 November, is unreadable rather
  than ignored. `at` is written to the millisecond with three digits, as the fixture
  writes it; `jiff` otherwise prints the shortest fraction.
- **Size.** Clippy's large-variant and large-error lints box `Accepted` in `Body`, the
  Generations of an answer, and a refusal's `GenerationMismatch`.
- **The store.** `entries` has an `epoch` column, so a row is a whole cursor, and an
  `AUTOINCREMENT` sequence, so a compacted range is never reused; `outbox` has its own
  `AUTOINCREMENT` position. One record type's body schema lists every kind's payload
  members, so its digest is the entries Generation; a test checks every member a payload
  writes is listed, and `testdata/record-catalogue.json` holds the digests.
- **The writer has no caller until commit 9.** `LogWriter` is `pub(crate)`, and the
  kernel's driver interface is its only caller. `log.rs` carries
  `#[expect(dead_code, reason = ...)]` outside tests until then; the expectation fails once
  the caller exists.
- **The fold.** `fold(&[Entry])` refuses entries out of the journal's order as
  `FORGE_JOURNAL_ORDER`. It leaves the record's authority to the kernel, which knows its own
  daemon ID and reads the epoch from the cursor. A recurring read's next run keeps its
  restart count: only a resume after process loss counts one up.
- **The fixture journal.** The snapshot test writes the 4,181 entries that came before it,
  then the start's seven entries in the four transactions the pipeline uses, reads them back
  and compares each line with the fixture. The `insta` snapshot beside it shows a change as
  a reviewed diff.

### Built in R1 commit 7: the Decision lattice

`kernel::policy` is the evaluator. The trace of the fixture's question equals
`decision-trace.json` member for member, `_note` aside. These facts and choices differ from
the sketch in the mechanisms table:

- **The signature.** `evaluate(question, modules, policy, id, now) -> Decision`. `Policy`
  bundles the rule-file layers, the named ceilings, the saved approvals and the evaluator's
  own fold digest, which the trace names. The `Decision` carries the outcome, the ask with the
  pattern an "always" reply saves, the saved approvals that applied, the policy Generation and
  the trace. It is still one pure function: the same inputs give the same Decision.
- **Generations recorded elsewhere.** A layer's Generation is the digest of its file's
  content, and a reformatted file keeps it. The fixture's Generations are placeholders, and a
  managed server publishes its own digest, so `Layer::with_generation` and
  `Saved::with_generation` take a Generation recorded elsewhere.
- **The shipped layer** is `core/kernel/policy/default.yaml`, a copy of the Go daemon's.
  A test fails while the two differ, until R3 deletes the Go copy.
- **Strict files.** `serde-saphyr` refuses duplicate keys and a second document. Its
  `reject_unsupported_tags` option refuses a tag such as `!include`, which it would otherwise
  read as plain text. A statement cannot refer to a file.
- **The properties.** Removing the saved approvals never lowers the outcome. Reordering layers
  never changes it. A question outside its ceiling is a deny with no layer read, whatever the
  statements say. Adding a statement never lowers the join. It can lower the final outcome in
  one case: a final `none` reads as deny, so an allow where nothing matched turns that deny
  into an allow. That is a grant, and the property is stated over the join.
- **Not built.** `login:` principal globs (fixtures decision 39) need proxy delegations, which
  R1 does not have, so such a glob matches no principal. A delegation's expiry is checked at
  admission in commit 9, not by the evaluator.

### Built in R1 commit 8: the wake index, the fold, the bucket and Leases

- **Answers inside failures.** The Lease table and the buckets write their rows inside the
  caller's `Txn<Full>`. A write returns `Result<Result<T, LeaseError>, StoreError>` (or
  `Exhausted` for a bucket), so a refusal never rolls back the transaction it is part of
  and a store failure is never mistaken for a refusal.
- **Sub-Leases.** A `Lease` has `under: Option<Under>`: the owner Lease and the owner's
  fence when the sub-Lease was taken. `check` refuses the sub-Lease's effect once the owner
  is fenced or holds another fence. The Lease row stores fences as numbers, because `Fence`
  has no deserialiser outside the table.
- **Expiry.** `sweep` fences an expired Lease only when another Operation waits for it, and
  never an owner Lease or a busy claim. Releasing someone else's Lease needs it fenced
  first.
- **The notification predicate** is `Fn(&V, &V)` over (previous, current), not
  `Fn(Option<&V>, &V)`. `Latest::alerts` calls it only when a previous value exists, so a
  first fold cannot alert: the predicate is never asked.
- **`KeyedLatest<K, V>` is generic.** A data fold is a `FoldSpec` (the View name, an RFC
  6901 pointer to the key, `replace` and the stale and unavailable thresholds) whose digest is
  the View's Generation. A data fold's row is the whole row object, so it never has a null
  value; the cut's pinning predicate is for compiled folds such as evidence packets.
- **The View cut and its fuzz target.** `cut` keeps pinned rows first and never cuts them,
  keeps a page at least one row and resumes at `cursor+offset`. The target
  `view_cut_reads_every_row_once` checks that following continuations returns every row once,
  in order, with no page past its budget except a lone row. Its seeds replay in the crate's
  tests; `fuzz/` gains it as `kernel-view_cut_reads_every_row_once`, which ran 30 s on
  nightly with 469,732 runs and no failure.
- **Compaction keeps the newest run whole.** It deletes the entries of older runs except the
  result holding the previous distinct read and the notes, and appends a resnapshot with the
  runs, changes, previous and restart count. The fold takes the resnapshot's restart count as
  its base from the start of what was kept, so the newest run's `effect_begun` folds in
  order. The record gains `changes`, `result_seq` and `previous`. The compaction is the
  daemon's own `kernel.log.compact.v1` Operation, journaled in the deletions' transaction;
  the Decision that allows it is the caller's, so the pipeline supplies it in commit 9. Its
  writer is `#[expect(dead_code)]` outside tests until then, as the log writer is. The
  artifacts of deleted reads are kept.

### Built in R1 commit 9: the pipeline, recovery and the driver interface

The commit-6 and commit-8 dead-code expectations are gone: the driver interface calls the
writer and compaction. These facts and choices differ from the sketches below:

- **`open` takes a path, the policy and a config.** `Kernel::open(path, registry, policy,
  config, ids, now)` opens the store itself, because the `Opening` decides whether a new
  daemon identity is written to `forged.id` beside it. `KernelConfig` carries the build and
  protocol revisions the lifetime pins, the busy-claim TTL, the per-principal admission budget,
  the keyed-latest Views and the `FactSource`s. `submit` and `deliver` return
  `Result<Submitted, KernelError>`, because a store failure is not a refusal; `view` takes
  `now` for freshness.
- **The tokens.** `Admitted`, `Decided`, `Asked`, `Pinned`, `Acquired`, `Recorded`, `Running`
  and `Published`, and `Resumed` for a reply, have private fields and `#[must_use]`, and only
  `pipeline` makes them; `pipeline::recovery` rebuilds `Recorded` and `Published` from a
  record. The Operation ID is chosen at Pin, so Acquire's Leases name their holder. Stages 1
  to 5 run in one `Txn<Full>`. A refusal at any stage is an `Abort` that rolls the whole
  transaction back, the charge included. The kernel's memory takes entries only after commit,
  and reads the Lease table and the buckets again after a rollback.
- **Composites.** A composite's children are dispatched in the parent's acceptance
  transaction, keyed `step-<n>` unless named, recorded on the parent before and after
  dispatch. A child the Decision refuses refuses the composite. The parent waits on their
  settlement by its policy, and its own effect runs once they have settled. A failed child
  aborts its live siblings bottom-up and fails the parent, which is `completing` until they
  settle. A background child is detached, not aborted.
- **Recovery by effect class.** The Operations interrupted at open are those with an effect
  begun and no receipt or result. The restart limit is checked first: at the limit the
  Operation ends `faulted` with code `restart-limit` and `last_entry: effect_begun`. A read or
  an idempotent write runs again with its restart counted. A non-replayable effect is never
  run again: it fails with `FORGE_EFFECT_INTERRUPTED`, and its children are abandoned. A
  reconcilable write asks its provider first. Its attempt identity is `(operation, 0, busy
  fence)` for its whole life, so "the same attempt" holds across reruns. Each answer is a
  receipt with a `disposition`. `completed` settles. `pending` waits on a `time:` subject
  within the capability's recovery budget, counted from the interrupted run, and asks again.
  `absent` runs again with `effect_begun` counting the process loss, presenting the same
  attempt. `unknown`, or an error, ends `outcome_unknown` and keeps the resource's Leases;
  only the busy claim is released. Recovery waits, visibly, when the effect class or the
  pinned input schema no longer matches the declaration.
- **O1's answers, now.** The recovery table needs `Disposition::Pending` and the proof on
  `Disposition::Absent`, which the design gave to O1. They are built here, with the receipt's
  `disposition` member. An absence without proof cannot be built. The provider class that
  reads an unproven absence as unknown is O3's and is not built.
- **The busy claim** is a `busy` Lease on the Operation, taken at its first Execute, kept
  across a crash so recovery presents the same fence, and released at Settle or by give-way.
  It is not listed in `leases_released`, which names the Leases the intent entry recorded.
- **Operation Intents.** A cancel during an effect is recorded and the effect finishes: its
  result stands. A steer or queue is applied at the next Execute, before `effect_begun`, with
  the members merged. `when_busy: steer` takes both, `queue` takes a queue, and `reject`
  refuses both. An answer must name the open attempt, which is `attempt-1` in R1. `always`
  adds the offered pattern to the policy in memory; writing the saved approvals file is the
  daemon's job in R2. An undo keys its compensation `undo-<operation>` under the same parent,
  so a second undo answers the same compensation. Delivered Intents record no Decision of their
  own, and the kernel does not check who delivers them; the transport authenticates in R2.
- **Epochs.** Each epoch's lifetime, `kernel.daemon.lifetime.v1`, waits on
  `give-way:<daemon>`. Give-way stops admission, waits for effects in flight, releases every
  busy claim, settles the lifetime `succeeded` and sets `Step::exit`. A crash leaves it live,
  and the next epoch ends it `failed` with `FORGE_PROCESS_LOSS`. The kernel's own live
  Operations re-pin through a new admitted kind, `repin`, and the lifetime's and compaction's
  input schemas are frozen by a digest test.
- **The pinned tuple** holds the registry, the schemas, the resource, the daemon epoch and the
  policy. The bundle, configuration and contract Generations come from the composition root
  in R2, so the pipeline's start journal matches the fixture member for member except inside
  `pinned`.
- **Larger data.** A provider's native answer or a result's output over 2 KiB is retained as
  an artifact and referenced, so the 4 KiB limit never fails a settlement.
- **Not built in R1.** Recurring schedules and source budgets (compaction runs through
  `Kernel::compact`, not a schedule), Lease waits (`waits` declarations: a held resource is
  refused), escalation of an ask's expiry (it fails like `deny`), later attempts of an ask,
  and the `export` and `resume` Views. Admission checks a schema's top level only: its type,
  required members, member types and `additionalProperties: false`.

### The invocation pipeline as a typestate

```rust
mod pipeline {
    pub struct Admitted { /* intent, capability, payload digest, charge */ }
    pub struct Decided  { /* admitted, decision */ }
    pub struct Pinned   { /* decided, Generations */ }
    pub struct Acquired { /* pinned, held Leases with fences */ }
    pub struct Recorded { /* OperationId, cursor */ }

    pub enum Admission { Existing(OperationId), New(Admitted) }
    pub enum Decide { Allow(Decided), Ask(Asked), Deny(Refusal) }
    pub enum Acquire { Held(Acquired), Wait(Waiting) }

    impl Kernel {
        pub(crate) fn admit(&mut self, intent: Intent, now: Timestamp) -> Result<Admission, Refusal>;
    }
    impl Admitted { pub(crate) fn decide(self, policy: &Policy, facts: &[Fact]) -> Decide; }
    impl Decided  { pub(crate) fn pin(self, current: &Generations) -> Result<Pinned, Refusal>; }
    impl Asked    { pub(crate) fn record_waiting(self, tx: &mut Txn<'_, Full>) -> Result<Recorded, StoreError>; }
    impl Pinned   { pub(crate) fn acquire(self, leases: &mut LeaseTable) -> Acquire; }
    impl Acquired { pub(crate) fn record(self, tx: &mut Txn<'_, Full>) -> Result<Recorded, StoreError>; }
}
```

Every token has private fields and `#[must_use]`. Only the `pipeline` module makes one, and each
method consumes the token before it. So a module cannot reorder a guard, skip a stage, or record
an Operation that was never decided. An ask records the Operation waiting on input, and the
reply resumes at `pin` through `Resumed::pin`, the only other way to reach `Pinned`.

Stages 1 to 5 run in one `Txn<Full>`: the charge, the Decision, the Leases and the acceptance
commit together, as the kernel requires and as the Go performance fixes batched them.

Stages 6 to 8 cross the driver. Execute emits an `EffectRequest`. It carries the attempt and
every fence the effect must present, and the kernel emits it only after `effect_begun` is
committed with current fences. The driver runs it and returns an `EffectDone`. The kernel
matches that to the running Operation by attempt, refuses it if a fence moved, and then
publishes and settles through `Executed` and `Published` tokens. Recovery rebuilds `Recorded`
tokens from the journal in `pipeline::recovery`, the only other constructor.

Modules act at two points only, and their traits cannot see a token:

```rust
pub trait FactSource { fn facts(&self, question: &Question) -> Vec<Fact>; }      // at Decide
pub trait Around {                                                              // at Execute
    fn around<'a>(&'a self, call: EffectCall<'a>, next: Next<'a>) -> EffectFuture<'a, Outcome>;
}
pub trait Observe { fn observe(&self, call: &EffectCall<'_>, outcome: &Outcome); }
```

An observer receives shared references, so it passes the call through unchanged by type.

### The kernel's interface to its driver

```rust
pub struct Kernel { /* the log writer, folds, wake index, Leases, buckets, registry */ }

impl Kernel {
    pub fn open(store: Store, registry: Registry, ids: Box<dyn IdSource>,
                now: Timestamp) -> Result<(Kernel, Recovery), KernelError>;  // begins an epoch
    pub fn submit(&mut self, intent: Intent, now: Timestamp) -> Result<Submitted, Refusal>;
    pub fn deliver(&mut self, to: OperationId, intent: OperationIntent,
                   now: Timestamp) -> Result<Submitted, Refusal>;
    pub fn effect_done(&mut self, done: EffectDone, now: Timestamp) -> Result<(), KernelError>;
    pub fn step(&mut self, now: Timestamp) -> Result<Step, KernelError>;  // due wakes, ready work
    pub fn next_wake(&self) -> Option<Timestamp>;
    pub fn view(&self, request: ViewRequest) -> Result<ViewPage, Refusal>;
}

pub struct Step { pub effects: Vec<EffectRequest>, pub published: Vec<Published> }
```

`Kernel` is `Send` but not `Sync`. One thread owns it. Time is an argument, so the scenario
runner's manual clock and `forged`'s system clock drive the same code. IDs come from an
`IdSource`: seeded in scenarios, the system's in `forged`.

`forged`'s driver is a loop on its own thread. It takes inputs from one bounded channel, or
sleeps until `next_wake`. It passes effect requests to the runtime. Each runs under a
semaphore per effect class and provider instance, with a deadline, so one stuck provider fills
its own bulkhead and nothing else. A panicking effect ends as a `JoinError`, which the driver
returns as `FORGE_EFFECT_PANICKED`.

### The mechanisms as modules

| Mechanism | Module | Shape |
| --- | --- | --- |
| One-writer log | `kernel::log` | `LogWriter` is `pub(crate)`, not `Clone` and not `Sync`, and it owns the store's writer connection. `append(&mut self, tx: &mut Txn<'_, Full>, entries: &[NewEntry]) -> Result<Seq, StoreError>`. Readers get `LogReader`, a bounded in-memory tail and read-only connections. The publication outbox is written in the same transaction |
| Operation fold | `kernel::operation` | `fn fold(entries: &[Entry]) -> Result<Operation, Unreadable>`. The record is a pure function of its journal |
| Keyed-latest fold | `kernel::fold` | `struct KeyedLatest<K: Ord, V> { rows: BTreeMap<K, Latest<V>> }` with `Latest { current, previous, changes, coverage }`. A View is a `FoldSpec` in data, with its `Digest<Fold>` as its Generation. Only the resume View and evidence packets are compiled folds. A notification is `fn alerts(previous: Option<&V>, current: &V) -> bool`, so a first fold never alerts by type |
| Wake index | `kernel::wake` | `struct WakeIndex { by_subject: HashMap<WaitSubject, Vec<Waiter>>, by_time: BTreeMap<Timestamp, Vec<OperationId>> }`. `fn due(&self, now: Timestamp) -> impl Iterator<Item = Wake>`. It is a fold of the log, rebuilt on open, and a test checks that rebuild equals the incremental index |
| Decision lattice | `kernel::policy` | `#[derive(PartialOrd, Ord)] enum Effect { None, Allow, Ask, Deny }`. The outcome is `matches.max()`, so the join is the type's order. `fn evaluate(q: &Question, layers: &Layers, saved: &SavedApprovals) -> (Outcome, Trace)` is pure. `policy-rules.yaml` and `decision-trace.json` are its fixtures |
| Fencing number | `kernel::lease` | `LeaseTable::acquire` returns `Held { lease, fence }`. `fn check(&self, presented: &[Presented]) -> Result<(), StaleFence>` runs before `effect_begun`. The busy claim is a Lease on the Operation |
| One bucket | `kernel::bucket` | `struct Bucket { capacity: u32, refill: Rate, tokens: f64, at: Timestamp }` keyed by `BucketKey(String)`, stored as a row and refilled on read. `fn take(&mut self, now: Timestamp, n: u32) -> Result<(), Exhausted>` |
| One digest | `forge-digest` | The functions above, shared with the client core |
| One cursor | `kernel::cursor` | `Cursor` above. `fn resume(&self, from: &Cursor) -> Resume` answers entries or a bounded `Resnapshot` |
| Scenarios as data | `forge-scenario` | The loader, world, invariants, properties and sweep below |

Generations are one struct with a named field per subject, as fixtures decision 4 fixes, and a
precondition is `Precondition::Equals(Subject, GenerationValue)`. The kernel's own long-lived
Operations re-pin at each epoch in `kernel::lifetime`, and a test pins the digest of their
frozen input schemas.

A capability is declared once, in data and handler together:

```rust
pub struct CapabilityDecl {
    pub name: CapabilityName,             // "machine.start.v1"
    pub input: SchemaDoc, pub output: SchemaDoc,
    pub effect: Effect,                   // class and handler as one value
    pub leases: Vec<LeaseDecl>,
    pub restart_limit: RestartLimit,
    pub when_busy: WhenBusy,              // Steer, Queue or Reject
    pub compensates: Option<CapabilityName>,
    pub retention: Retention,             // LatestOnly or Full
}
```

`RegistryBuilder::register(decl)` checks what types cannot: unique names, schemas that parse,
and that a `compensates` target exists. The frozen `Registry`'s digest is the registry
Generation.

## The store

`forge-store` is the SQLite layer shared by the daemon and the client core. It knows nothing
about kernel tables. Each user hands it a catalogue of record types.

- **One database per daemon.** `forged.db` under `the daemon state directory`, with the log,
  the outbox, Leases, fences, buckets, Decisions, artifacts and replicas. The runtime daemon's
  database stays separate, under its runtime.
- **The advisory lock.** `Store::open` takes an exclusive `File::try_lock` on `forged.db.lock`
  beside the database and holds it for the process's life. This is the same `flock` on a
  separate lock file that the Go daemon takes, so it never interacts with SQLite's own locks. A
  second daemon fails with `StoreError::Locked`, reason `FORGE_STORE_LOCKED`.
- **Typed durability.** One writer connection in WAL mode. Transactions are typed by
  durability:

  ```rust
  pub struct Txn<'c, D: Durability> { /* rusqlite transaction */ }
  pub enum Full {}    // PRAGMA synchronous=FULL for this transaction
  pub enum Normal {}  // synchronous=NORMAL: replicas and View caches
  impl Store {
      pub fn full<T>(&mut self, f: impl FnOnce(&mut Txn<'_, Full>) -> Result<T, StoreError>) -> Result<T, StoreError>;
      pub fn normal<T>(&mut self, f: impl FnOnce(&mut Txn<'_, Normal>) -> Result<T, StoreError>) -> Result<T, StoreError>;
      pub fn reader(&self) -> Result<Reader, StoreError>;  // query_only connection
  }
  ```

  The kernel's acceptance, `LogWriter::append` and Lease writes take `Txn<'_, Full>`, so the
  acceptance transaction is `synchronous=FULL` by type. The client core's persist-before-send
  takes `Txn<Full>` too.
- **Schema digests per record type.** Each table is a `RecordType { name, ddl, body_schema }`,
  and its digest is `Digest<Schema>` over both. Each entry kind's payload schema is a record
  type too, and the entries Generation is the digest over all of them. The catalogue is
  generated into `core/kernel/testdata/record-catalogue.json`, and a test fails when it is
  stale. The `meta` table stores each digest and the store's `application_id` is a Forge
  constant, so a foreign SQLite file is refused before anything is read.
- **Reading another build's store.** On open, every table digest must equal this build's. If
  any differs, the store is unreadable as a whole. An entry kind this build does not know is
  different: that entry's Operation is refused with `stale-generation`, reason
  `FORGE_ENTRY_UNKNOWN`, the log continues past it, and every keyed-latest View says in its
  coverage that it skipped it.
- **No migrations.** There is no `migrations` table, no `user_version` stepping and no
  `ALTER`. Tables are created only on an empty store. A store this build cannot read is renamed
  aside as `forged.db.unreadable-<UTC time>`, with its WAL and lock files, and never written
  again.
- **The empty-store first start.** On a new or renamed-aside store, `Kernel::open` creates
  every table in one `Txn<Full>`, writes a new daemon identity to `forged.id`, starts epoch 1
  and the lifetime Operation, and returns `Recovery::EmptyStore`. In R2 the driver then
  inventories every provider and lists each live resource as unaccounted work, as the
  durability design says. R1 builds
  and tests the kernel's half of it.

Until R3 installs the Rust daemon nothing holds a Rust store, so R1 and R2 change tables
freely. From R3 every change follows the rules above.

The client core's three tables become its own catalogue. Its `Store::open` keeps its SQL but
opens through `forge-store`, which deletes its own pragma and open code. What the client does
with an unreadable store is the client core plan's decision; the default is the same rename
aside.

As built in R1 commit 5:

- `Store::open(path, &Catalogue)` returns the store and an `Opening`: `Existing`, `Created`,
  or `Replaced { aside }`. A missing or empty file, or a database with no tables and no
  application ID, is created. A file that is not a database, a Forge store whose tables or
  digests differ, and a database with tables but no application ID, which is what every
  store written before this commit is, are renamed aside. A database with another
  application's ID is refused with `StoreError::Foreign` and left untouched. The ID is
  `0x46524745`, "FRGE", for every Forge store; a client store opened as a daemon store fails
  its digests and is renamed aside.
- The lock is `<name>.lock` beside the database. It stays where it is when a store is
  renamed aside, because the new store at the same path holds it. The aside name carries the
  UTC time to the second, and a second rename in the same second adds `.2`, so nothing is
  overwritten. `jiff` gives the time; nothing else in the store reads a clock.
- `RecordType::body_schema` is an `Option`: a table without a JSON column has none, and its
  digest covers `null`. The digest is over the canonical JSON of the name, the DDL and the
  schema, so reformatting the schema changes nothing and any change to the DDL does.
- `Txn` derefs to the `rusqlite` transaction. A failing statement inside the closure is
  `StoreError::Statement` and rolls the transaction back. Every error names its Forge reason:
  `FORGE_STORE_LOCKED`, `FORGE_STORE_FOREIGN`, `FORGE_STORE_CATALOGUE` or `FORGE_STORE_FAILED`.
- The artifacts table is `forge_store::ARTIFACTS`, a record type a daemon catalogue lists,
  because no kernel crate exists before commit 6. It has review finding 10's lineage: a
  nullable `derived_from` JSON column, `{instance, object, access}` with `access` the digest
  of the access context the read was decided under, with a partial index, so revoking that
  access can find every derived artifact. The kernel's catalogue takes it over in commit 6.
- The client core's Intent persist, state changes and draft deletion commit in `Txn<Full>`;
  its View cache and negotiated daemon in `Txn<Normal>`. It reads through one `Reader`. Two
  consequences for hosts: a client store from an earlier core is renamed aside once on the
  first open, so its persisted Intents are kept aside, not read; and a second `Core` on the
  same store file fails with `FORGE_STORE_LOCKED` while the first lives. The Swift fixture
  replay's restart step now releases the old client before it opens the new one.

## Errors

Every library crate returns typed errors made with `thiserror`. The kernel separates an answer
from a failure:

```rust
pub enum KernelError {
    Refused(Refusal),                  // an answer: nothing ran
    Store(StoreError),                 // the daemon's own failure
    #[cfg(feature = "faults")]
    Killed(Boundary),                  // the sweep's kill; never in a shipped build
}

pub struct Refusal {
    pub code: Code,                    // the contract's ErrorCode, one variant per value
    pub reason: Reason,                // FORGE_STORE_LOCKED, FORGE_ENTRY_UNKNOWN, ...
    pub message: String,
    pub hint: Option<String>,
    pub retryable: bool,
    pub actions: Vec<Action>,
    pub generation: Option<GenerationMismatch>,
}

pub struct EffectError { pub code: Code, pub reason: Reason, pub message: String,
                         pub chain: Vec<String>, pub retryable: bool }
```

- `Code` is a closed enum with one variant per contract `ErrorCode` value, such as
  `IntentConflict` for `intent-conflict`. A test in `forge-transport` checks the two lists are
  equal, so a new contract code fails to compile its mapping until the kernel has it.
- `Reason` is a newtype over `&'static str`, and every reason is a constant in one
  `kernel::reason` module, so each Forge reason is written once and listed by a test.
- `EffectError::chain` keeps the whole `source()` chain of a provider error, as the Go daemon
  learned to.
- Provider crates and families define their own error enums and convert into `EffectError` or
  `Refusal` at the kernel boundary with `From`.
- `anyhow` is allowed in `forged`'s `main`, in `forge-contract-gen`, in `forge-boundary` and in
  tests. The boundary check refuses it anywhere else.

`forged` exits with a failure status when the driver thread panics. It writes nothing more, and
the init system restarts it. Release builds keep `panic = "unwind"` so an effect's panic is
caught as a `JoinError`.

## The scenario runner and the crash sweep

### Strict loading

`forge-scenario` loads every `scenario-*.yaml` in `fixtures/` with `serde-saphyr`. Every struct
has `#[serde(deny_unknown_fields)]`, and the parser refuses duplicate keys. Closed sets are
enums, so a typo is a load error and not a silently ignored step:

```rust
#[serde(deny_unknown_fields)]
pub struct Scenario { pub scenario: String, pub noun: OneOrMany<Noun>, pub gate: Vec<Gate>,
                      pub setup: Setup, pub steps: Vec<Step>,
                      pub invariants: Vec<InvariantSpec>, pub pass: Vec<PassCheck> }

pub enum Fault { DropResponseAfter(EntryKind), KillClient, Partition([Node; 2]),
                 RestartDaemon { id: Alias, new_epoch: u64 }, Suspend(Alias),
                 KillDaemon { id: Alias, at: KillPoint }, DelayRead { operation_key: IntentKey, r#for: Span },
                 KillWorkerBeforeNextEntry }

pub enum Invariant {
    OneOperationPer(Vec<IdentityPart>), IntentEntryBeforeEffectBegun, ResultEntryBeforePublished,
    NoEffectBegunAfter(LimitName), ExclusiveLeaseSingleHolder, EveryWaitSubjectIndexed,
    ViewCoverageNeverFolds(Vec<CoverageFact>), ProviderEffectsEqualReceipts,
    CompactionPreservesRecords, EffectsInFlightHoldBusyClaims,
}
```

A `pass` line such as `provider.effects.start.count == 1` parses into a small typed expression,
`Query Comparison Literal`. A line the parser does not understand is a load error. The runner
checks all ten invariants after every step, whatever a file lists, and a file may not name one
outside the enum. M6 adds `AcceptedWorkHasOneOwner`, `NoSecondEffectWithoutAbsence` and
`UnknownRetainsOwnership`.

The loader reads the files where they are, in `docs/proposals/forge/core-platform/fixtures/`,
as the Go runner does. They move to `testing/scenario/testdata/` with the fixture cut-over the
[fixtures README](fixtures/README.md) describes, not before.

### The world

The world holds one `Kernel` per daemon alias, each on a real store file in a temporary
directory, one `ManualClock` and one `StdRng` seeded from the scenario's name. Clients are model
clients that persist root Intents and reconcile by key, as the Go runner's are. The Rust client
core keeps its own replay, `client-s1.yaml` against its fake daemon. The runner keeps the Go
runner's documented readings of what the files leave open, such as the start time
2026-11-03T15:00:00Z, and lists them in the crate's module comment.

The runner drives the daemons until nothing is ready at the current time, after every
submission and at each stored wake instant as the clock advances. It polls each effect future
with `std::task::Waker::noop()`, stable since Rust 1.85, and polls it again after the clock
moves. The fake's futures complete when the manual clock reaches their ready time. No runtime
and no real timer are involved, so a run is the same every time.

### The fake provider and its truth ledger

`forge-provider-fake` has the instant profile and the remote profile, whose effects take time
on the manual clock. It has fault points: kill the worker before the next entry, delay a read,
hang a listing for F5's rig in R2. It keeps a truth ledger:

```rust
pub struct TruthLedger { effects: Vec<TrueEffect> }
pub struct TrueEffect { pub attempt: Attempt, pub capability: CapabilityName,
                        pub resource: ResourceId, pub at: Timestamp }
impl TruthLedger { pub fn count(&self, filter: &EffectFilter) -> usize; }
```

The ledger belongs to the provider's world, not the daemon's. It lives outside the kernel and
outside the store, so a daemon kill does not touch it and a restarted daemon cannot read it.
`provider_effects_equal_receipts`, every `provider.effects` pass line and, from O1,
`no_second_effect_without_absence` read the ledger. They compare it with receipts read through
`kernel::inspect`, a read-only view of one daemon's store. The kernel's receipts alone never
satisfy an effect invariant.

### Built in R1 commit 10: the runner, the world and the fake provider

`forge-scenario` loads every `scenario-*.yaml` strictly, runs S1 and S2, and checks the ten
invariants on every daemon after every step. These facts and choices differ from the
sections above:

- **The fake provider lives in `forge-scenario`.** `forge-provider-fake` is not created in
  R1. In R1 the kernel has no provider trait, only the `Execute` and `Reconcilable`
  handlers, and rule 6 lets `forge-scenario` take a provider crate only as a development
  dependency, which would push the world into test code. The fake is the module
  `forge_scenario::fake`, with the instant and remote profiles, the worker and delay fault
  points and the truth ledger. It moves to its own crate with `forge-compute`'s provider
  traits in R2. `boundary.toml`'s row is `forge-scenario = ["forge-digest",
  "forge-kernel"]`: the world reaches the store only through the kernel.
- **The loader names the whole vocabulary.** Every member of the [fixtures
  README](fixtures/README.md#scenario-file-vocabulary) is named, so a misspelt member in any
  file fails to load. S1 and S2's members are typed throughout. A member the runner does not
  execute keeps its body as a value, and `Scenario::lacks` names it; each gains its type
  with the code that runs it. All fifteen files load. The thirteen besides S1 and S2 are
  reported as not runnable, by their first lacking member, and never as passed.
- **The fault hook is always on for the runner.** The files' own faults, `kill_daemon` at a
  child's entry and `delay_read` from an Operation's next boundary, fire at journal
  boundaries, so `forge-scenario` depends on `forge-kernel` with its `faults` feature.
  Rule 7 still holds: nothing in `forged`'s graph enables it. The hook is called once for
  every entry a committed transaction appended, in log order. A kill makes the kernel call
  that committed it answer `KernelError::Killed`, and the world drops the kernel. The
  feature also carries `Planted`, the bugs planted to prove the sweep, which commit 12
  uses.
- **Kernel pieces the scenarios needed.** None of the "Not built in R1" list: S1 and S2
  use no recurring schedule, source budget, Lease wait, ask, export or resume View or
  proxy, and deliver no Intent to an Operation. They needed these, built in `forge-kernel`:
  - `Kernel::effect_lost(attempt)`: the driver lost a worker without an answer, as S2's
    `kill_worker_before_next_entry` does while the daemon lives. The kernel fences and
    releases the busy claim the worker presents and recovers the Operation by its class on
    the next step, counting the loss against the restart limit. Nothing is journaled, so a
    crash loop's journal is its `effect_begun` entries and the result. The resume takes a
    new busy claim, so after a lost worker a reconcilable write presents a newer fence:
    commit 9's "the same attempt for its whole life" holds across a process loss, where no
    worker survives, and not across a lost worker, which may still act. The fake finds an
    attempt by its Operation, which every attempt shares.
  - **Wakes are told by the next step.** Commit 9 woke a settlement's waiters inside the
    settling transaction. The wake index now folds what happened, every settlement with
    whether it failed and every released Lease, and each step appends an event for every
    waiter whose subject happened and that has not been told. S2's third step kills the
    owner "between a child finishing and recording it", which needs a boundary between the
    two. A process that stops there delivers the wakes after its restart, and a wait stored
    after its subject happened still wakes, which the atomic version missed.
  - **Composite plans in stages.** A plan is asked again each time its composite wakes,
    with the children it has recorded and how they ended, and the kernel dispatches by key
    the children it names that are new. `ChildSpec::after` names earlier siblings the child
    waits on: S2's workflow allocates first, then builds and starts, and the start waits
    on the build. A child woken by the failed settlement of an Operation it waited on ends
    cancelled without running. A parent now waits only on its children that are not
    background, as its step already decided.
  - **Reattachment at each epoch.** `Kernel::open` records each live composite's children
    again, found by key under the parent, and lists them in `Recovery::reattached`. S2
    checks it with `child_reattached_by_key`.
  - **One stale read closed.** A step skips an Operation that already has an entry in its
    own transaction, since memory takes entries only after the commit. Before, a composite
    aborting a child and the same step running that child could both act on it.
  - `EffectRequest::start(self)`, the effect future that owns its request. A driver that
    keeps the future across polls cannot hold one that borrows the request; `forged`'s
    runtime will need it to spawn.
  - `Kernel::views_differing_from_the_log`, which rebuilds every keyed-latest View from the
    store for `compaction_preserves_records`.
- **The invariants' readings.** The ten are those of `cli/internal/kernel/invariants.go`,
  by name, with three Rust readings. In Rust a repeatable read records a receipt, which
  records what was read, so `provider_effects_equal_receipts` compares the ledger with the
  receipts of writes only, and a reconciliation's pending, absent or unknown receipt is
  an observation, not an effect. `exclusive_lease_single_holder` lets an `outcome_unknown`
  Operation keep its resource Leases, as fixtures decision 31 has it. The Rust kernel has
  no leased worker pool, so `effects_in_flight_hold_busy_claims` checks instead that no
  worker the kernel lost or abandoned still presents a current busy claim. The world also
  checks this when the kernel hands it a resumed run, since a crash loop can begin and end
  within one step.
- **S2 in Rust.** The kill of step 3 lands after the transaction holding the build's
  result, which also settles the build, and before the owner's wake, which the next step
  appends; the runner checks that the owner appended no admitted entry between the two.
  The `delay_read` of step 4 is armed for the build's next boundary, which never comes,
  because the build's journal is complete; Go's build still had its settlement to write.
  The `submit_child` of step 5 is admitted under the owner and is not one of its composite
  children, so the crash loop's fault does not fail the workflow.
- **Each daemon's store is a real file** under a directory the caller passes, so the
  library needs no temporary-file crate; the tests pass `tempfile`'s.

### The sweep

The sweep is the [Q2](../../../contributing/gates.md) harness, rebuilt:

1. The `faults` feature gives the kernel a hook that fires after each committed journal batch:

   ```rust
   pub trait FaultHook: Send { fn at(&mut self, boundary: &Boundary) -> FaultAction; }
   pub struct Boundary { pub daemon: DaemonId, pub capability: CapabilityName,
                         pub key: IntentKey, pub after: EntryKind }
   ```

2. A counting run records each boundary's signature: daemon alias, capability, Intent key and
   entry kind. A recurring Operation passes one signature many times.
3. For each distinct signature, the scenario runs again and is killed at the first boundary
   with that signature. A kill returns `KernelError::Killed`, and the world drops that daemon's
   `Kernel`. Nothing is written on drop and uncommitted work rolls back, exactly as a crash
   leaves it.
4. The world reopens the same store file at the next epoch, as the init system restarts a
   failed `forged`, and retries the interrupted client action once by key.
5. All ten invariants are checked after every step and at rest. Step expectations are not
   checked, and a planned fault the kill made inapplicable is counted as diverged, not failed.

The sweep fails on any invariant failure. Its first Rust run must reach at least the Go
sweep's 45 distinct boundaries over S1 and S2. Its boundary count joins the scorecard, where it
may only grow, and its failure count stays at zero. A planted bug that leaves a lost worker
unfenced, available only under `faults`, must fail the sweep.

Built in R1 commit 12: `Scenario::sweep` in `forge-scenario` behind its `faults` feature, run
by `make -C cli rust-sweep`, which `rust` now includes; `rust-clippy` also lints the crate
with the feature.

- **The count.** The hook counts every boundary from each daemon's first start, so a kill can
  land while a daemon starts; that daemon is started again at its next epoch. S1 passes 16
  boundaries with 16 distinct signatures, and S2 56 with 38: 54 in all, above the Go sweep's
  45. No kill breaks an invariant. Two of S2's planned steps diverge after a kill, as
  expected: a planned kill or restart written for the path without it.
- **A design claim that holds by its letter.** The floor counts distinct signatures, and the
  Rust kernel commits several entries in one transaction: an acceptance with its intent, a
  composite with its children, a receipt with its result, publication and settlement. A kill
  after any entry of one transaction leaves the same store, so the 54 signatures fall in 18
  distinct kill points (S1 5, S2 13). The sweep runs once per kill point and reports both
  counts. Go appended entry by entry, so its 45 were closer to 45 kill points. The Rust
  sweep therefore meets the floor while exercising fewer distinct crash states; the
  scorecard records the signature count the floor names, and the report gives the kill
  points beside it.
- **The planted bug.** `Planted::lost_worker_unfenced` leaves a lost worker's busy claim held
  at its fence, so S2's crash-looping step resumes beside a worker that may still act. The
  world sees the resume present the lost worker's fence and reports
  `effects_in_flight_hold_busy_claims`; the run with no kill fails, and so do all 13 kill
  points.
- **The scorecard.** With `FORGE_SCORECARD` set, the sweep appends
  `quality.sweep.boundaries` and `quality.sweep.failures` under the run kind `rust`, which
  `forge-scorecard check` reads. `cli/testdata/scorecard/thresholds.json` gains both keys:
  the boundary count at 54, which may only grow, and the failures at zero. The Go sweep's
  `@quick` lines, over S1 to S15, are unchanged.
- **The `transaction` of a boundary.** `Boundary` gains the first position its transaction
  appended, which is how the sweep groups signatures into kill points.
- **Since R1, on 25 November 2026.** The Go sweep is deleted with the Go daemon. The sweep
  runs over 23 scenario files and holds a floor of 1,186 distinct boundaries. It checks
  thirteen invariants and eleven step properties. `Boundary` also names the Operation, an
  admitted entry's intent and the entry's position, and `FaultHook` has `full`, which makes
  the store's volume read full (F159).

### Property tests from the same steps

The property tests draw from the same step and fault enums the loader produces. A `proptest`
strategy generates a setup and a sequence of submissions, clock moves, kills, restarts and
faults. The world runs it and checks the ten invariants after each step. On a failure,
`proptest` shrinks the case and the test writes the shrunk case as YAML to
`testing/scenario/testdata/property/`. A test replays every file there on every run, so a
regression seed is a scenario file. `proptest`'s own persistence is off, so there is one seed
format.

The Go regression files in `cli/internal/kernel/scenario/testdata/property/` move over in the
commit whose kernel code first runs their steps. Answer and cancel steps arrive in R2. A test
lists the files not yet moved, so none is forgotten.

Built in R1 commit 11:

- **The steps are the Go property format's moves.** `forge_scenario::property` reads a seed
  and a list of moves (submit, retry, a different payload under a used key, a child,
  cancel, answer, clock, client and partition faults, restarts, kills at a boundary, worker
  kills and delayed reads), so the five Go regression files moved unchanged to
  `testing/scenario/testdata/property/`. A test compares the two folders and fails on a Go
  file that neither moved nor is listed with what it needs; none is listed. `compact` and
  `lose_receipt` load but do not run: R1 has no compaction schedule, and a lost receipt is
  O1's fault. A move with `stale: true` does not run either, because the Rust kernel has no
  resource Generation fold to be stale against.
- **What is checked after each move.** The ten invariants on every daemon, and across the
  world: one Operation per parent, key and payload digest; a key only at its persisted
  authority; a retry answered with the same Operation or, past its receipt, refused as
  expired, never a new Operation; a different payload under a used key refused as
  `intent-conflict` or expired; an answer for any attempt but the open one not taken; one
  holder per resource; fences that never fall; at most one `machine.start` effect per key.
  The Rust kernel refuses a stray answer with `FORGE_OPERATION_STATE` when nothing is
  asked, where Go answered `attempt-superseded`, so the property is "not taken".
- **Shrinking and the one seed format.** `proptest` runs with its persistence off. A
  failure is shrunk and written as a regression file with the problems as its comment, and
  every file in the folder replays on every run. `FORGE_PROPERTY_CASES` sets the number of
  sequences; the default is 48, and 3,000 and 5,000 ran clean on 7 November 2026.
- **Kernel bugs it found, fixed in this commit.** A cancel of an interrupted reconcilable
  write, delivered before or after the restart, ended it cancelled without its lookup, and
  the remote provider performed the allocation afterwards: an effect with no receipt, the
  bug Go's `cancel-while-the-receipt-lookup-waits.yaml` records. A cancel now leaves a
  reconcilable write whose effect may still land (its effect open, or its lookup pending)
  to the next step's lookup, and its outcome stands; any other interrupted effect ends
  cancelled with its result naming the last `effect_begun`, whose outcome is unknown.
  The second: a refusal while a composite dispatched its next stage aborted the whole
  step's transaction, so the daemon could never step again. Each stage now dispatches in
  its own transaction after the step, and a refused child fails only its composite. And a
  child no longer inherits a receipt expiry that has passed, which had refused every later
  stage of a composite older than seven days.
- **One harness rule.** A reconciliation writes no `effect_begun`, so a worker fault never
  kills its worker. Every lookup being lost would otherwise loop without end, because a
  lost lookup counts no restart; that is a kernel gap the report records, not built here.
- **Since R1, on 25 November 2026.** The Go folder is deleted with the Go daemon, and the
  test that compared the two folders with it. `compact`, `lose_receipt` and a `stale` move
  all run. There are 17 move kinds and 12 regression files, and each move is checked
  against the thirteen invariants. The
  observability, fuzz and performance plan proposes
  coverage-guided sequences, swarm runs and more fault kinds.

### Fuzz seeds

A fuzz target is a plain function `fn(&[u8])` in the crate it tests. A test in each crate
replays every seed under its `testdata/fuzz/<target>/` on stable Rust, so the seeds are a gate.
Exploration runs with `cargo fuzz` on nightly in a `fuzz/` crate excluded from the workspace,
through `make rust-fuzz`. It is never a gate. R1 ports the Go digest targets: canonical length,
number formatting and canonicalisation. Their Go seeds convert to raw bytes once. The View cut
target arrives with the keyed-latest fold, and the event stream framer target with
`forge-transport` in R2.

On 25 November 2026 there are five targets. The View cut's function is in
`forge-kernel-types`, which `forge-kernel` exports again, and its seeds are under
`core/kernel-types/testdata/fuzz`. `make rust-fuzz` looks for them under `core/kernel` and so
starts that target with none (plan,
phase 0 item 1).

Built in R1 commit 3:

- The targets live in `forge-digest`'s `fuzz` module, compiled for its tests and under its
  `fuzz` feature. The Go targets compare against a decoder-built reference; the Rust ones
  check properties instead: `canonical_len` equals the canonical form's length and refuses
  what `canonicalize` refuses; a double's form reads back, is its own canonical form and has
  no more digits than the shortest round trip; a canonical form is a fixed point with the same
  digest. Byte-for-byte equality with Go was checked once beyond the vectors: Go's own edge
  inputs, the seeds and 40,000 generated numbers, 40,029 texts in all, gave identical
  canonical bytes, digests and refusals.
- `fuzz/` sits at the repository root, excluded from the workspace with its own lock, and
  names each target `<crate>-<function>` so `rust-fuzz` finds its seeds. It pins
  `libfuzzer-sys` 0.4.13. `cargo-fuzz` 0.13.2 needs Rust 1.91, above the floor, so it installs
  with `cargo +nightly install --locked cargo-fuzz`; that is the nightly toolchain the
  exploration needs anyway.

## The gates

Learned on the Mac on 7 November 2026: `forge-guestd` calls Linux-only libc (`accept4`,
`pipe2`, `prctl`, `ucred`), so the workspace clippy and test targets exclude it on Darwin.
Its own `guestd-rust` target and CI's Linux job check it.

The targets sit in `cli/mk/rust.mk`, which `cli/Makefile` includes, beside `client-core` and
`guestd-rust`, and run from the repository root.

| Target | Runs |
| --- | --- |
| `rust-fmt` | `cargo fmt --all --check` |
| `rust-clippy` | `cargo clippy --workspace --all-targets --locked -- -D warnings` |
| `rust-test` | `cargo test --workspace --locked`, which includes the fuzz seed replay, the digest vectors, the fixture decode, S1 and S2, the property tests and their regression files |
| `rust-sweep` | `cargo test -p forge-scenario --locked --features faults --test sweep -- sweep`, with the boundary and failure counts written to the scorecard file under the run kind `rust` (built in commit 12) |
| `rust-deny` | `cargo deny --locked check` against `deny.toml` |
| `rust-boundary` | `cargo test -p forge-boundary --locked` |
| `rust-contract-check` | Runs `forge-contract-gen` and fails when the generated types differ from the committed ones |
| `rust` | All of the above |
| `client-core` | Kept. `cargo fmt`, `clippy` and `test` with `-p forge-client-core` |
| `guestd-rust` | Kept. The same for `-p forge-guestd`, then the static musl build with `--profile dist` and the Go guest control scenarios against it |
| `rust-fuzz` | Exploration on nightly. Not a gate |

`deny.toml` allows MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC, Zlib and Unicode-3.0,
denies every advisory, allows only crates.io as a source, and warns on duplicate versions. The
workspace's own crates are `publish = false`, so cargo-deny skips their `UNLICENSED` licence.

Found in R1 commit 1, and recorded in `deny.toml` beside each exception:

- UniFFI is MPL-2.0, which the list leaves out. Its eight crates, which the client core has
  linked since slice 1, each get a per-crate licence exception rather than a workspace-wide
  MPL-2.0 allowance.
- `basic-toml` is unmaintained (RUSTSEC-2026-0374, no safe upgrade). It reaches the workspace
  only through `askama` in `uniffi_bindgen`, under the client core's `bindgen` feature, which
  builds the `uniffi-bindgen` tool and is never linked into the core. The advisory is ignored
  with that reason until a UniFFI release drops it.
- `syn` 2 and 3 both appear, through UniFFI's tools; a duplicate version only warns.

`rust-deny` installs the pinned `cargo-deny` with `cargo install --locked` when the one on
`PATH` is another version, so the self-hosted runner and a fresh host need no separate step.
`rust-sweep`, `rust-contract-check` and `rust-fuzz` arrive with the crates they run; `rust`
grows with them.

The fixture decode lives in `forge-contract`'s tests. It strips `_`-prefixed note members,
decodes each JSON fixture and each `contract/samples/*.json` into its generated type through
`serde_ignored`, and fails on any ignored member. It uses the same instance mapping as Go's
`contracttest`. The YAML fixtures are decoded by their own loaders: the scenario files by
`forge-scenario`, `policy-rules.yaml` by `kernel::policy` and `client-s1.yaml` by the client
core.

Built in R1 commit 4. `typify` 0.8.0 builds on Rust 1.89 and expresses all 120 component
schemas after the OpenAPI 3.0 conversion, so the generator stays on it. It reads the contract
with `serde-saphyr`, and adds `schemars` 0.8.22, the model `typify` 0.8 reads, and
`prettyplease` 0.3.0 with `syn` 3.0.9 to print the output, which then passes through the
toolchain's `rustfmt` so `rust-fmt` accepts the committed module. Each override lives in
`core/contract-gen/src/main.rs`:

- **YAML 1.2 booleans.** The contract writes `enum: [off, on, ...]` unquoted for the VPN
  switch. `serde-saphyr` reads `on` and `off` as YAML 1.1 booleans by default, which typify
  refuses; the generator sets `strict_booleans`, as Go's loader reads the contract.
- **Instants.** A `date-time` string becomes a reference to a synthetic `Timestamp`
  definition that the type space replaces with `jiff::Timestamp`. Without it typify writes
  `chrono` types, which this design rejects. `jiff` therefore enters `forge-contract` now.
- **Open objects.** typify drops the undeclared members of an object whose
  `additionalProperties` is `true`, but keeps them in a flattened `extra` map when it is the
  equally permissive `{}`. The generator writes `{}` wherever an object also declares
  properties, so an `Entry`'s payload and a `View`'s extra members survive a decode.
- **Patterns.** typify checks a `pattern` with the `regress` crate and compiles each pattern
  with `Regex::new(..).unwrap()`. `forge-contract` depends on `regress`, the generator refuses
  a contract whose pattern does not compile, and the generated module carries one
  `#[expect(clippy::unwrap_used, reason = "...")]` on its `mod` line: the unwrap cannot fire.
- **The contract version.** The generator writes `CONTRACT_VERSION` from `ContractVersion`'s
  one value, and the client core takes its version from there.

The decode covers 214 instances in 32 JSON fixtures, the 7 lines of the journal fixture, and
the 60 samples.
Go has no single table for the samples, because each is checked in the test that writes it,
so the Rust test holds one, and a test fails on a sample or fixture file that no table maps.
An undeclared member fails the decode, at the top level and nested, as a test shows. Members
of an open object land in its `extra` map, which `serde_ignored` cannot report; Go's check
leaves the same objects open.

The client core now decodes the Operation, the `ErrorResponse`, the View, the schema document
and the registry rows (`CapabilityDescriptor`) through `forge-contract`. Three reads stay
untyped on purpose: the `daemon` View's rows, which the contract leaves open, are read
through a private struct naming the four members the core uses; a raw-output frame stays
JSON, because the stream promises that a kind a later contract adds is skipped, which a
closed generated enum cannot express; and the contract version is read before the typed
decode, so another version is `ContractUnsupported` rather than a decode failure. The typed
decode found one defect: the fake daemon answered a give-way with an Operation whose ID was
the daemon's ID, which the contract's pattern refuses. The fake now answers with its
lifetime Operation's own ID. The client fixture loader moved from `serde_norway` to
`serde-saphyr`, as open question 5 decided, and `serde_norway` left the workspace.

CI gains one `rust` job on the Rust 1.89 toolchain, beside the existing `client-core` and
`guestd-rust` jobs. `pre-push` gains `rust`, since the Rust gates run on every commit.

## R1, commit by commit

Each commit passes `make rust` and every existing gate its change touches. Each records a row in
the [implementation log](implementation-log.md).

1. **`build: create the Rust workspace`.** The root manifest with the client core and the guest
   agent as members, one `Cargo.lock`, the profiles, the workspace lints, `deny.toml`,
   `forge-boundary` with rows for the two existing crates, the `rust-*` targets and the CI job.
   Both crates' tests pass unchanged.
2. **`refactor: move the client core and the guest agent to edition 2024`.** `cargo fix
   --edition` and nothing else.
3. **`feat(digest): one digest crate for the daemon and the client core`.** `forge-digest`
   with `Digest<K>`, the vectors moved to `core/digest/testdata/digest-vectors.json`, the Go
   digest test reading them from there, the fuzz targets with their seeds. The client core uses
   it and its `digest.rs` is deleted. This meets R1's gate line "the client core's own digest
   copy is deleted".
4. **`feat(contract): generate the Rust wire types and decode every fixture`.**
   `forge-contract-gen`, the committed generated module, `rust-contract-check`, and the strict
   decode of every JSON fixture and sample. The client core decodes the records it types today
   through `forge-contract`, and its hand-indexed `serde_json::Value` reads of them go.
5. **`feat(store): the shared SQLite layer`.** `forge-store` with the lock, typed transactions,
   the record catalogue, the rename aside and the empty-store creation. The client core's store
   opens through it.
6. **`feat(kernel): identities, Generations, entries, the log and the Operation fold`.** The
   newtypes, the enums, the one-writer log with its outbox, the cursor, and the Operation fold.
   A real start's journal is snapshot-tested against `journal-start-machine.jsonl`.
7. **`feat(kernel): the Decision lattice`.** The evaluator with the rule loader, the default
   layer, ceilings and saved approvals, exact against `policy-rules.yaml` and
   `decision-trace.json`.
8. **`feat(kernel): the wake index, the keyed-latest fold, the bucket and Leases with fences`.**
   With compaction as an Operation, the View budget cut and its fuzz target.
9. **`feat(kernel): the invocation pipeline as a typestate and recovery by effect class`.**
   Admission with dedupe and expiry, the effect requests, the busy claim, the restart limit,
   composite children with derived keys and reattachment, the lifetime Operation and epochs.
10. **`feat(scenario): run S1 and S2 in Rust with the fake provider's truth ledger`.** The
    loader, the world, the model clients and the ten invariants. S1 and S2 pass.
11. **`test(scenario): property tests over the scenario steps`.** The strategies, the YAML
    regression format and the Go regression files whose steps R1 runs.
12. **`test(scenario): sweep S1 and S2 at every distinct boundary`.** At least 45 distinct
    boundaries, no failures, the planted bug failing it, and the count in the scorecard.
13. **`docs(core-platform): record R1`.** The delivery table, the implementation log and the
    evidence: boundary counts, test counts and timings on the Linux host.

After commit 12, S1 and S2 pass under the Rust runner and the Rust sweep with the ten
invariants. The Go runner and sweep stay until R3 deletes them with the rest of the Go daemon.

## Open questions for the owner

Decided on 7 November 2026 by the orchestrator on the owner's standing go-ahead: every
recommendation below is taken as written. The owner may still reverse any of them; the one with
a cost if reversed later is the lineage column, which exists from the first store.


1. **Where the workspace lives.** Recommendation: the repository root, as above. The
   alternative, a `rust/` folder, needs `package.workspace` paths in the two existing crates
   and a second `target/` convention.
2. **Edition 2024 for the existing crates.** Recommendation: yes, in commit 2. It costs one
   mechanical commit and gives one lint set.
3. **The Rust floor.** Recommendation: keep 1.89 for R1. It matches the Mac and `rusqlite`
   0.41. Raise it in one commit when a needed crate requires more. Rust 1.99 is current, so the
   floor is fourteen months old and will move during R2.
4. **tokio's long-term support line or its newest release.** Recommendation: the 1.53 LTS line.
   Fixes come to it until September 2027, and upgrades become deliberate commits.
5. **One YAML crate.** Recommendation: `serde-saphyr` for the workspace, and the client core's
   fixture loader moves to it from `serde_norway` in commit 4. Its major versions moved quickly
   in 2026 (1.0 in July, 2.0 in October), so it is pinned exactly.
6. **Generated or hand-written wire types.** Recommendation: generated by `typify` through
   `forge-contract-gen`, committed and checked for drift, as Go's are. The contract has 120
   schemas, 30 one-member `allOf` references for nullable members and no `oneOf`, which
   `typify` handles after a small OpenAPI 3.0 to JSON Schema conversion. A schema it cannot
   express gets an override in the generator, never a hand edit in the output.
7. **The fixture decode's instance mapping.** Recommendation: copy Go's mapping into the Rust
   test for R1, and lift it into one data file read by Rust and Swift when R3 deletes
   the Go test.
8. **Artifact lineage in the first schema.** Recommendation: create the artifacts table with
   review finding 10's `derived_from` column in R1. Without migrations, a later column costs a
   store rename and an adoption pass after R3.
9. **The runtime's shape.** Recommendation: start multi-threaded with two workers, then let
   P7 in R2 choose between that and a current-thread runtime on RSS and step-loop p99.
10. **The pre-commit hook.** Recommendation: when Rust files are staged, the index-based hook
    runs `rust-fmt` and `rust-clippy` for the crates they belong to. Tests stay in `pre-push`.
    Built in R1 commit 1: a workspace file such as `Cargo.lock` checks every member, and the
    hook test covers an unformatted Rust file.
11. **The TLS provider for the tailnet.** Recommendation: decide in R2 with the federation
    code. Prefer `rustls`'s default `aws-lc-rs` provider, and fall back to `ring` only if the
    static builds for both hosts fail with it.

## What's next

1. R1's commits in the order above, each passing `make rust`.
3. R2: the crates marked R2, starting with `forge-compute`, `forge-core` and `forge-transport`,
   so the cut gates' suites run over the socket. The [R2 design](rust-workspace.md) gives the crates,
   the kernel pieces this document left unbuilt, the gate-to-suite mapping and the commit
   order.
