# Contributing to Somewhere

Commit completed, verified work in small, focused commits throughout the task. Always commit your
own finished changes before handing the task back. Stage only your changes and preserve unrelated
work. This applies to work in this repository and in ticket VMs. Do not push unless requested.

## Maintenance guides

- [Documentation](documentation.md) covers guide ownership and guest delivery.
- [Host sweep](host-sweep.md) covers installed tools and caches. Use the [environment drift audit](env-drift-audit.md) for inconsistencies in the repository and the [toolchain audit](toolchain-drift-audit.md) for version and support checks.
- [GitHub Actions runners](github-actions-runner.md) covers self-hosted CI maintenance.

## Verification

[Gates](gates.md) lists every gate and check, what each costs, how to configure it and how to
make it cheaper. [Where each behaviour is proven](test-ownership.md) names the one owner of each
kind of behaviour; read it before you write or delete a test. [Releases](releases.md) covers canary,
channel promotion, signing, and fleet rollout workflows.

The checks have three tiers ([the check tiers](gates.md)):

- `make smoke` after every change: it compiles everything, then formats, lints and tests only
  what the change touches, Go, Rust and shell alike.
- `make targeted` once at the end of a feature: smoke, then the crash-sweep files, tests,
  gates and scorecard lines the change reaches. It prints the live gate commands for the owner to
  approve and runs none.
- The full gates only at a milestone cut, with the owner's permission. `make pre-push` runs the
  formatter, lint, race tests, installer tests, actionlint, zizmor, hadolint, typos, doc link checks,
  deadcode, gitleaks, govulncheck, the cross-compile and the CLI's black-box check (`cli-smoke`), and
  every other deterministic check of CI's Linux jobs. It leaves out `p7-quick`, which a busy host
  fails, and the Mac gate, so it is a superset of CI's deterministic Linux checks, not the same
  gate. The live gates, such as the kill gate, the Mac gate and the live Firecracker gates, come
  with it. A failed full gate is resumed, not restarted.

Somewhere CI runs only on a release tag or by hand, so the hooks and the tiers above are the only
check on a push to `main`.

`make hooks` installs a pre-commit hook (`tools/scripts/git-hooks/pre-commit.sh`). It first
checks, in a lane's worktree, that the lane owns every staged path ([Lanes](#lanes)). Then it gofmts
fully staged Go files and re-stages them, then runs gofmt, vet, golangci-lint, `go mod tidy -diff`,
shellcheck, actionlint, zizmor, typos and gitleaks against a snapshot of the index, so it judges exactly what is being
committed. When Rust files are staged it runs `cargo fmt --check` and `cargo clippy -D warnings`
for the workspace crates they belong to, or for every member when a workspace file such as `Cargo.lock` changes:
in the checkout on its warm target when the index equals the working tree for every file Cargo
reads, else on the snapshot ([the pre-commit hook](gates.md#the-pre-commit-hook)).
When a worktree is bound to a remote dev sandbox (`<git-dir>/sw-remote-dev.env`) and the index
equals the working tree for the language being checked, heavy compiler checks (`rust`, `vet`,
`lint`, `tidy`) delta-sync once and run inside the remote sandbox (unless `LOCAL=1` or
`SOMEWHERE_IN_REMOTE_SANDBOX=1`), falling back locally only if remote sync or exec transport is
unavailable while fast host checks stay local on the snapshot.
The Rust tests stay in `make rust` and `pre-push`. It never rewrites a partially staged file; it rejects it instead so unstaged hunks stay out.
Do not bypass it with `--no-verify` to get past a finding.

The same command installs a pre-push hook (`tools/scripts/git-hooks/pre-push.sh`). It refuses a push
to `main` while the last finished Somewhere CI run on `main` failed; `SOMEWHERE_PUSH_ONTO_RED=1` lets
through the commit that fixes it. Then it runs smoke over the pushed commits and the whole-tree
checks smoke never selects. It judges the pushed commit: with uncommitted changes it checks a
worktree of that commit instead of the checkout. [Gates](gates.md#the-pre-push-hook) has the
details. Do not bypass it with `--no-verify` either.

`make fuzz` runs every Go fuzz target (`FUZZTIME=10s` each by default, `FUZZ=<regex>` to narrow).
Commit inputs Go writes under `testdata/fuzz/` after a failure; they become regression seeds.

The tree is clean under every enabled linter and carries no baseline, so a finding on your branch is
one you introduced: fix the code. Widening `.golangci.yml` is a last resort — it is allowed only
for a report you have confirmed is wrong, added to the reviewed-false-positives block with a comment
saying why, and never to silence a finding that is merely inconvenient. Adding or removing a linter is
a deliberate change to the policy, not a way past a failure.

Phase 2 of the [development loop plan](gates.md)
added lints for four defect classes. Each finding names its class first:

| Class | Rule | Use instead |
| --- | --- | --- |
| `time` | `forbidigo`: `time.Sleep` in a `_test.go` file | Wait on a channel or a condition |
| `files` | `forbidigo`: `os.WriteFile`, `os.Rename` or `os.Create` in non-test code outside `internal/atomicfile` | `atomicfile.Write` |
| `process` | `forbidigo`: `exec.Command` or `exec.CommandContext`, and the ruleguard rule `lint/rules/process.go`: an `exec.Cmd` composite literal, in non-test code outside `internal/runner` | `runner.Runner` |
| `cause` | The ruleguard rule `lint/rules/cause.go`, run by `gocritic`: an `if err != nil` branch that returns `errors.New` of a constant, or `fmt.Errorf` without `err` | Wrap the cause with `%w` |

`forbidigo` resolves the package of each call, so an import alias does not hide one. `musttag`
requires a tag on each field of a struct that is encoded or decoded; give the tag the name the
field has on the wire. `nolintlint` refuses a `//nolint` that does not name its linter and give a
reason.

The sites that existed when a lint landed are marked, not listed in a baseline file. A mark is one
comment at the end of the line of the finding:

```go
time.Sleep(20 * time.Millisecond) //nolint:forbidigo // debt(time): polls the machines View row until it settles
```

When that line already has a `#nosec` comment, write it as a block comment before the mark, so
gosec and golangci-lint both honour the line: `{ /* #nosec G306 -- a document. */ //nolint:...`.
A mark on its own line covers the whole next statement, an `if` body included, so use that form
only above a single assignment.

`debt(<class>)` marks a site that should change. `sw-dev-loop` counts these marks into the
`devloop.marked.go.<class>@dev-loop` scorecard lines, and the ratchet lets each count only fall.
`ok(<class>)` marks a legitimate exception that is not debt, for example a directory swap, a test
harness fixture, or a message that keeps a secret out. These are not counted. The reason after the
class says what the wait, write, command or dropped error is, in a few words. A new site is fixed,
not marked, unless it is a legitimate exception. `lint/plant_test.go` proves that each class
fires on a planted example, and that the two homes stay exempt.

golangci-lint's cache does not notice a change to a rule file under `lint/rules`. After
editing one, run `go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@<version> cache
clean` in `tools/` before you trust a lint run.

New dependencies need `go mod tidy` in `tools/`; `make tidy-check` fails on a stale `go.mod`.

## Agent worktrees

Each agent works in a worktree and a branch of its own
([phase 4](gates.md)). The commands
work from any worktree of the repository:

- `make worktree-add LANE=core NAME=k5` makes `.claude/worktrees/core-k5` on the new
  branch `lane/core/k5` from the local `main`, not `origin/main`, and records the lane in the
  worktree's git directory, in `sw-lane`. The lane is one of `core`, `checks`, `families`,
  `providers`, `interfaces`, `scenarios` and `orchestrator`. It refuses when the disk, less 40 GiB
  for the new worktree's own `target/`, would have under 150 GiB free. Pass `REMOTE=<provider>`
  (`sw-worktree add --remote`) to bind a remote sandbox immediately and default the local target
  reserve to 0 GiB while still enforcing the 150 GiB free floor. The new worktree builds
  into its own `target/`; sccache, below, once set up, makes its first build warm for the
  registry crates.
- `make worktree-list` shows each worktree, the primary checkout first, with its branch,
  lane, commits ahead of and behind the local `main`, whether it is dirty, its disk, the part of it in `target/`, and its
  pre-commit hook cache.
- `make worktree-remove NAME=core-k5` removes the worktree, its branch and its pre-commit
  hook cache, and first prints the tip commit of each. It refuses a dirty tree or a tip that the
  local `main` does not hold, a detached one included, unless `FORCE=1` is set. It keeps a branch
  that the worktree adopted with `--adopt`; `FORCE=1` deletes that too. It works when the
  worktree's folder was deleted by hand.
- `make worktree-prune` prunes worktrees that are gone, deletes their hook cache entries
  and the pre-push hook's leftover worktrees, and lists the lane branches that have no worktree
  without deleting them. It also keeps the `target/` of every linked worktree of the repository
  (including `.claude/worktrees/`, T3 worktrees and cache worktrees, leaving only active pre-push
  worktrees untouched) under `TARGET_BUDGET_GB` (25 by default; `--target-budget-gb N`, 0 for
  none), and keeps their combined size under `TOTAL_TARGET_BUDGET_GB` (80 by default;
  `--total-target-budget-gb N`, 0 for none) by trimming the least recently written unlocked
  targets first: over budget, it deletes `target/debug/incremental` and, if still over, the whole
  `target/`. It never touches a target in which a Cargo holds `target/<profile>/.cargo-lock`; it
  holds those locks itself while it deletes. `DRY_RUN=1` prints what it would delete and deletes
  nothing. `FORCE` and `DRY_RUN` act only when set to 1.
- `worktree-prune` also bounds the host's other build caches, which Cargo, Go and Docker never
  shrink. Sizes print in GiB.
  - **The primary checkout's target**, under `PRIMARY_TARGET_BUDGET_GB` (60 by default;
    `--primary-target-budget-gb N`, 0 for none): over it, it deletes `target/debug/incremental`
    and, if still over, `target/debug`. It never deletes the whole target, which also holds the
    `gates`, `dist` and live-gate builds.
  - **Stale incremental folders**: in the primary checkout and each linked worktree, each crate
    folder of `target/debug/incremental` and `target/<triple>/debug/incremental` unused for
    `INCREMENTAL_DAYS` (3 by default; `--incremental-days N`, 0 for none). rustc touches a crate
    folder at each incremental build, so its time is its last use; a deleted one costs one full
    compile of that crate. This runs before the budgets. It never ages out `deps`, `build` or
    `.fingerprint`.
  - **The Go build cache** (`go env GOCACHE`), under `GO_CACHE_BUDGET_GB` (15 by default;
    `--go-cache-budget-gb N`, 0 for none): over it, it runs `go clean -cache`.
  - **The Go module cache** (`go env GOMODCACHE`), under `GO_MOD_CACHE_BUDGET_GB` (15 by default;
    `--go-mod-cache-budget-gb N`, 0 for none): over it, it runs `go clean -modcache`.
  - **Docker's orphan volumes**: `docker volume prune -f`, which deletes the anonymous volumes
    that no container uses and keeps named ones. `DOCKER_VOLUMES=0` (`--docker-volumes=false`)
    leaves them. Without Docker, or when its daemon does not answer, it says so and goes on.

  Each `make land` runs the same prune with the default budgets after it moves `main`,
  and prints one line of what it freed. A failed prune prints `land: prune: <error>` and leaves
  the land landed. `land-check` does not prune; `SOMEWHERE_LAND_PRUNE=0` turns the land's prune off.

### Regular workstation build-cache guard (macOS & Linux)

`make worktree-prune` runs on demand and at `land`, which is not frequent enough when
parallel agent worktrees spike Rust `target/debug` and Go caches between commits. Build hosts
should pair it with a lightweight background timer (`systemd --user` on Linux, `launchd` on macOS)
and two toolchain defaults:

1. **Cargo global registry auto-clean:** add `[cache] auto-clean-frequency = "1 week"` to
   `~/.cargo/config.toml` so Cargo automatically ages out unused registry/git caches.
2. **Non-incremental throwaway builds:** pre-commit snapshots (`tools/scripts/git-hooks/pre-commit.sh`)
   set `CARGO_INCREMENTAL=0`, keeping throwaway targets small and maximising `sccache` hit rates.
3. **15-minute watermark guard + hourly sweep (`workstation-storage-maintenance`):**
   - Runs every 15 minutes (`OnCalendar=*:00/15` on Linux; `StartInterval = 900` on macOS) and
     fast-exits in `<10 ms` when free space is healthy and a routine sweep ran `< 55 min` ago.
   - Drops into **pressure** or **emergency** mode immediately when free space crosses host
     watermarks (e.g. `150/80 GiB` on a 2 TB Linux host; `120/60 GiB` on a 1 TB Mac), sending a
     desktop alert in emergency mode.
   - Uses **per-target non-blocking `flock`** on Cargo's `.cargo-lock` files rather than a global
     lockout, so idle worktrees and repos clean safely while an active Cargo build runs.
   - Validates `CACHEDIR.TAG` before modifying any Cargo `target/` directory, ages out stale
     `incremental/` crate directories (`3 days` normal, `1 day` pressure, `0` emergency), enforces
     LRU size caps on `target/debug`, and always preserves `release/` and `dist/`.
   - **LRU-trims `GOCACHE`** (`go env GOCACHE`) by access/modification time so hot build objects
     stay warm (falling back to `go clean -cache` only in emergency), and bounds **`GOMODCACHE`**
     (`go clean -modcache` when over cap and no `go` build is active), since Go never auto-trims
     downloaded module archives.
   - Prunes `~/.cache/somewhere/harness/` (keeping the newest entries while sparing any active
     git worktree) and optionally bounds `pnpm`, `uv`, and anonymous Docker build/volume caches.

### sccache for every build

`make sccache-setup` makes sccache the rustc wrapper of every Cargo build of the user on
this host: the primary checkout, the agent worktrees, the pre-commit hook's snapshots, the
pre-push hook's worktree, the merge queue's harness build, cargo-mutants' copies and the CI
runner, which runs as the same user. It first checks that an sccache of at least the
`SCCACHE_VERSION` that `Makefile` pins is on `PATH` and that its server starts, then merges
four settings into `$CARGO_HOME/config.toml` (`~/.cargo/config.toml`): `[build]` `rustc-wrapper
= "sccache"`, and in `[env]` `SCCACHE_DIR` = `${XDG_CACHE_HOME:-~/.cache}/somewhere/sccache`,
`SCCACHE_CACHE_SIZE` = `40G` and `SCCACHE_IGNORE_SERVER_IO_ERROR` = `1`, so a cache sccache
cannot use makes it run rustc itself. The merge parses the file and only adds lines: every
other byte stays, blank lines, comments, CRLF endings and a missing final newline included. It
prints the change as a diff and backs the old file up in the Cargo home as
`config.toml.bak-<UTC time>`, with `-2`, `-3` and on when that name is taken, so no backup is
ever overwritten. A `config.toml` that is a symbolic link, such as one into a dotfiles
repository, is edited in place through the link, which stays a link; the backup still goes in
the Cargo home. It refuses, and writes nothing, when the file is not TOML, is read-only (it names
the file), sets one of those keys to another value, defines `[build]` or `[env]` by dotted keys
or an inline table, or when a legacy `config` file sits beside it, unless that is a link to
`config.toml`. Each line it writes ends `# sw sccache-setup`; `make sccache-unset`
removes exactly those lines and gives back the file it started from, byte for byte, and removes
the file when nothing else was in it. `DRY_RUN=1` prints the change of either and writes
nothing. `make sccache-setup-check` says whether it is set up and usable, and fails when
it is not; then it prints the server's state: its cache, its limit and the Rust compilations it
served since it started.

- **A host that never runs the setup builds without sccache**, as before. Nothing else writes
  the file. `worktree-add` says which case a new worktree is in.
- **sccache missing after the setup** makes every Cargo build of the user fail with `could not
  execute process `sccache ...` (never executed)`. `sw-checks` (smoke and `targeted`), the
  pre-commit hook and the merge queue's harness build stop before any build with one line that
  names the file and the two ways out; `worktree-list`, `worktree-add` and
  `sccache-setup-check` warn. To recover, run `make sccache-unset`, which needs no
  cargo, or reinstall sccache; for one build, prefix it with `RUSTC_WRAPPER=`, which turns the
  wrapper off.
- **It applies to every Cargo build of this user**, not only Somewhere's: any other Rust project
  of the account, and the Linux CI runner, which runs as the same user.
- **A dead server or a full disk shows only as slower builds**, because of
  `SCCACHE_IGNORE_SERVER_IO_ERROR`; `sccache-setup-check` prints whether the server answers
  and its hit rate.
- **The worktrees' own file.** Before the setup, `worktree-add` wrote the same settings into
  `.claude/worktrees/.cargo/config.toml`, for the worktrees only. It no longer writes it. The
  setup removes it when it holds only what `worktree-add` wrote, `worktree-prune` removes it
  when the user's file makes it redundant or when no usable sccache is on `PATH`, and removing
  the last agent worktree removes it. Until this lands, `main`'s `worktree-add` writes it again
  (it did on 17 November 2026), and in a worktree it wins over the user's file, since Cargo
  prefers the closer file: its 20G limit among them. `make worktree-prune` after the land
  removes it. `[env]` does not override a variable already set, so an `SCCACHE_DIR` in your
  environment wins.
- **Every dist build opts out.** Each `--profile dist` build sets `RUSTC_WRAPPER` empty: the
  release workflow's `Build the daemon` step, `swd-dist`, `docker-bundle`, the guest agent's
  builds and the harness's `swd` under `SOMEWHERE_HARNESS_PROFILE=dist`. A test of
  `tools/internal/checktier` refuses a dist build in `Makefile`, `tools/mk` or a workflow
  without it. sccache keys a compilation by the compiler, its flags, the sources and the
  environment, `option_env!` values included, so it would be sound in principle; one rule, no
  cache in any build with the shipped profile, is simpler to reason about. The Mac's
  linux/arm64 build runs in a container that does not read the host's Cargo configuration.
  Every other CI job on the Linux runner goes through sccache. Measured on 17 November 2026: a
  cold `swd` with the dist profile took 331 s without a wrapper and 294 s with a warm
  sccache, at load 8 to 15: the opt-out costs about 40 s a cold local dist build, since the fat
  link-time step, which no cache serves, is most of it.
- **The harness key** leaves out the wrapper and its `SCCACHE_` settings
  ([the harness cache](gates.md#the-harness-cache)), so the setup changes no key.
- **The cache size.** 40G, where the worktrees alone filled 8.8 GiB of the earlier 20G: with
  every build using it, the registry crates of the dev, `gates`, `dist` and `release` profiles,
  and their C objects, share it, and sccache drops the least recently used past the limit. A
  running sccache server keeps the size it started with until it stops, after ten idle minutes.
  The shared server on the Linux host was started with 20G and takes 40G when it next starts.
  On a busy host it may never be idle that long: when no build runs, `sccache --stop-server`
  stops it, and the next build starts it with the new limit. Stop it only then: a build running
  at that moment loses the server, and with `SCCACHE_IGNORE_SERVER_IO_ERROR` runs rustc itself.

sccache serves registry crates. It never caches incremental compilations, which are every
workspace crate of a dev build, nor executables nor procedural macros. So incremental
compilation stays on and no base directories are set. The gain is in cold builds: a new
worktree, a cold pre-commit snapshot, the harness build in its own target, and mutants' copies.

sccache keys a Rust compilation by every `CARGO_` variable in its environment, so a build that
sets `CARGO_TARGET_DIR` shares nothing with a build that sets another value or none: measured
with a tiny crate, two target folders named by `--target-dir` shared 7 of 9 compilations, and
two named by `CARGO_TARGET_DIR` none. The pre-commit hook's snapshot and the merge queue's
harness build therefore name their target folders with `--target-dir`; a script that adds a
cold build should do the same. cargo-mutants sets `CARGO_ENCODED_RUSTFLAGS` for its copies, so
they share cached compilations with each other only.

Measured on 17 November 2026 on the Linux host with a private sccache server, at load 11 to
46 with other agents building, so compare within a row:

| Build | No sccache | sccache, empty | sccache, warm |
| --- | --- | --- | --- |
| The merge queue's harness build, cold, `sw-land harness-populate` | 332 s | 328 s (19 of 1,296 served) | 215 s (1,213 served) |
| A new worktree's first `cargo clippy --workspace --all-targets` | 47 s | 42 s | 31 s (639 of 672 served) |
| The pre-commit hook on a partial stage, cold snapshot | 29 to 39 s | 50 s | 36 to 62 s (98 of 115 served) |
| `make smoke BASE=HEAD`, no change, three runs | 4.0 to 4.3 s | | 3.8 to 4.2 s |
| The same, one line in `family-pools`, three runs | 9.9 to 20.5 s | | 8.7 to 13.7 s |

The harness build gains most: its gates profile compiles every crate, the workspace's
included, without incremental compilation, so all of them are cacheable. The hook gains
nothing measurable: its 17 misses, the build scripts and procedural macros, and clippy of the
staged crate dominate. Smoke in a warm checkout passes no compilation through the cache, and the
wrapper costs no measurable time. After the setup, a build of `sw-kernel` in a clone outside
`.claude/worktrees`, with a new target folder, was served 88 of 105 compilations by the shared
server.

Install the pinned version into `~/.cargo/bin`, without sudo, from the prebuilt release, after
checking its published SHA-256:

```sh
v=0.19.0 d="$(mktemp -d)" && cd "$d"
n="sccache-v$v-x86_64-unknown-linux-musl"   # aarch64-apple-darwin on an Apple Mac
curl -fsSLO "https://github.com/mozilla/sccache/releases/download/v$v/$n.tar.gz"
curl -fsSLO "https://github.com/mozilla/sccache/releases/download/v$v/$n.tar.gz.sha256"
[ "$(shasum -a 256 "$n.tar.gz" | cut -d' ' -f1)" = "$(cat "$n.tar.gz.sha256")" ] &&
  tar -xzf "$n.tar.gz" && install -m 0755 "$n/sccache" ~/.cargo/bin/sccache
```

Measured on 17 November 2026 in a temporary clone on the Linux host, three new worktrees made
with `worktree-add` in turn, each running `make smoke BASE=main` to a pass: without
sccache (`RUSTC_WRAPPER=`) 69 s, of which `cargo check` 37 s and the Go build 29 s, cold for
the new path; with an empty sccache 50 s (Rust 40 s); with a warm sccache 32 s (Rust 22 s, Go
8 s), with 638 of 670 compilations served from the cache. The Go build cache was warm for the
last two only, so compare the Rust step: 37 s without sccache and 22 s with it warm. The cache
held 95 MiB.

`cargo install --locked sccache --version 0.19.0` builds the same version from source in a few
minutes. The Linux host has it from the release since 17 November 2026.

Other clones of this repository share the hook cache root,
`${XDG_CACHE_HOME:-~/.cache}/somewhere/pre-commit`. The pre-commit hook writes `<key>.owner`
beside each snapshot, naming the git directory the key comes from, and prune deletes an entry
only when that git directory is gone. It keeps an entry with no owner file, which an older hook
wrote, and says how many it kept; `prune --legacy --older-than DAYS` deletes those whose snapshot
is older than that and whose key belongs to no live worktree of this repository.

`go run ./cmd/sw-worktree` in `tools/` takes the same commands, with `add --adopt BRANCH` for an
existing branch, `add --min-free-gb N` and `--reserve-gb N` for another floor and reserve, and
`list --json`.

### The mold linker

On a Linux x86_64 host, mold is a requirement since 17 November 2026. Install it with:

```sh
sudo apt install mold
```

The committed `.cargo/config.toml` gives every build for `x86_64-unknown-linux-gnu`
`-C link-arg=-fuse-ld=mold`. The file is committed so that every way a build starts uses the
same flags: a make target, a bare `cargo`, the pre-commit hook's snapshot, the merge queue and
its harness build, and nextest. Two flag sets in one target folder rebuild each other's
artefacts. The flag names no path, so sccache keeps serving the same compilations to every
worktree; a `linker` wrapper script would not, because Cargo passes its absolute path to every
compilation. A `RUSTFLAGS` or `CARGO_ENCODED_RUSTFLAGS` in the environment replaces the flag.
From Rust 1.90, rustc links this target with its own `rust-lld` by default: it passes
`-B<toolchain>/gcc-ld -fuse-ld=lld` before the flags of the file. gcc takes the last `-fuse-ld`,
and that folder holds only `ld.lld`, so mold links the dev builds and GNU ld the dist builds, as
`readelf -p .comment` shows on Rust 1.100.
In an agent worktree Cargo also reads the primary checkout's copy of the file, so the flag is
passed twice there. The link is the same, but sccache keys a compilation by its flags, so a
worktree's entries are not shared with a build that passes the flag once: the primary
checkout, the hooks' snapshots and the harness build under `~/.cache`. Measured on 17 November
2026 with a private sccache: a tiny crate with `itoa` and `serde` served 7 of 9 compilations
to a second single-flag checkout and 0 of 9 to a nested one; `sw-kernel`'s build served 88
of 104 and 1 of 104. So each of the two flag sets fills the cache once: a worktree's first
build is warm from earlier worktrees, not from the primary checkout, and the reverse.

Cargo appends arrays from every configuration file but takes one value for a string, so
`rustflags = "-C link-arg=-fuse-ld=mold"` in both files is passed once, and a string
`dist.toml` replaces it with GNU ld's flag (tested with Cargo 1.89). It is not done: Cargo
refuses to merge a string with an array, so while the primary checkout and a worktree hold
different forms, every Cargo build in that worktree fails with `failed to merge config value
... expected string, but found array` until it rebases. It needs a moment when no worktree is
open on an older `main`. The harness key reads a setting repeated in two files once, so the
doubled flag does not split its keys ([the harness cache](gates.md#the-harness-cache)).

- **Without mold**, `make smoke` and `targeted`, the pre-commit hook's Rust check, the
  merge queue's harness build and `mutants-kernel` stop before any build with
  `... no ld.mold is on PATH ...: install it with sudo apt install mold`. A bare `cargo` fails at
  the first link with gcc's `collect2: fatal error: cannot find 'ld'`. The configuration cannot
  hold a condition, so there is no fallback.
- **The shipped binaries keep the default linker.** Rustflags cannot be set for one profile on
  stable Rust, so every `dist` build passes `--config .cargo/dist.toml`, which adds
  `-fuse-ld=bfd` after the mold flag; gcc takes the last `-fuse-ld`. GNU ld is the default on
  the Ubuntu hosts. A test of `tools/internal/checktier` refuses a dist build in `Makefile`,
  `tools/mk` or a workflow without it, and the harness build passes it too. A `cargo build
  --profile dist` typed by hand without it links with mold.
- **Other targets are untouched**: the Mac, an arm64 Linux host and the static musl
  `sw-guestd` build for targets the table does not name.
- **Which linker linked a binary**: `readelf -p .comment <binary>`. mold writes a line such as
  `mold 2.40.4 (compatible with GNU ld)`; GNU ld writes none, so only the `GCC:` and `rustc`
  lines show.

On 17 November 2026, `make smoke BASE=HEAD` with one line added took, best of three, 8.7 s
for a family crate against 20.9 s with GNU ld, and 21.8 s for the kernel, whose change runs the
unit tests of 22 dependants, against 37.8 s. The host's load was 13 to 24 in both.

## Lanes

A lane changes only its own paths and the shared ones
([Orchestration](gates.md)). The map is
`tools/internal/lane/lanes.toml`; only the orchestrator or the owner changes it. In brief:

| Owner | Paths |
| --- | --- |
| `core` | `core/`, `daemon/`, `testing/` except `testing/scenario/`, `contract/`, `fuzz/`, the TLA+ models in `spec/` and their review in `docs/reviews/forge-statechart-2026-11-04/` |
| `checks` | the Git hooks, `tools/scripts/ast-grep.sh` and `tools/scripts/lib/`, `Makefile`, `tools/mk/`, the Go lint configuration and `lint/`, the development-loop packages and tools (`checktier`, `landqueue`, `worktree`, `lane`, `register`, `scorecard`, `runner`, `atomicfile`, and `sw-checks`, `sw-dev-loop`, `sw-land`, `sw-lane`, `sw-register`, `sw-scorecard`, `sw-worktree`), `lint/`, `sgconfig.yml`, `_typos.toml`, `deny.toml`, `.github/`, `.cargo/`, `docs/contributing/` |
| `families` | `families/` |
| `providers` | `providers/`, `guest/` |
| `interfaces` | `clients/`, the rest of `clients/cli/` / `tools/`, `workloads/`, `sdk/ts/alchemy/`, `blueprints/` |
| `scenarios` | `testing/scenario/`, `tools/internal/gates/`, `docs/proposals/forge/core-platform/fixtures/` |
| shared | `Cargo.lock`, `clients/cli/go.mod`, `clients/cli/go.sum`, the scorecard's `thresholds.json`, the registers, the code generated from the contract and the registry and `docs/` |
| orchestrator | `boundary.toml`, the root `Cargo.toml`, `clippy.toml`, `AGENTS.md`, `README.md`, the development loop plan, `lanes.toml`, the root `.gitignore`, `.claude/` and `.agents/` |

The most specific pattern wins, so `testing/scenario/` belongs to scenarios although `testing/`
belongs to core. `go run ./cmd/sw-lane show PATH...` in `tools/`, or `make lane-show
PATHS="..."`, prints the owner of each path before you edit it.

A branch's lane is its name: `lane/<lane>/<name>`, as `worktree-add` makes it. The pre-commit
hook's `lane` check reads the lane from `SOMEWHERE_AGENT_LANE` (recorded as a `claim` when it differs),
else from the branch's name, else, on a branch not under `lane/` or a detached HEAD, from
`sw-lane` in the worktree's git directory. The merge queue judges by the branch's name alone,
whatever the lane file says, and refuses a worktree whose lane file names another lane. A branch
not under `lane/`, or under `lane/orchestrator/`, is the orchestrator's and is not lane-checked:
the queue prints `not lane-checked: <why>` and records it, so a builder that renamed its branch
out of `lane/` cannot pass unseen. The check judges every staged path, deletions and both names of
a rename included. A refusal names each path and its owner.

A lane branch is linear. The `pre-merge-commit` hook refuses a merge commit on a branch under
`lane/<lane>/`, the pre-commit hook refuses committing a merge that stopped on a conflict, and the
queue refuses a branch whose range holds a merge or a root commit, or a repository with a grafts
file. The queue's rebase replays a merge's parents and drops its resolution, so a merge could land
a change the orchestrator never read. Replace refs never change what the check or the queue sees.

The hook builds `sw-lane`, with the map built in, from the primary checkout's `clients/cli/` / `tools/`, the
folder above the common git directory, into `forge/bin` of that directory, whatever checkout the
hook was loaded from, so a lane's edit of its own copy of the map changes nothing. `make
hooks` sets `core.hooksPath` to the primary checkout's hooks folder as an absolute path, so a
lane's edited copy of the hook is not run either; run it again in a clone whose path is
relative. A checkout with no lane builds nothing, so the owner can commit when the primary's Go
code does not build; a lane's commit then fails and names the build error.

Every path is judged exactly as git names it, never trimmed: a folder named ` families`, with a
leading space, is not `families/`. No pattern owns a name with a space, a control character, a shell
character, a quote, a glob character, an `=` or a `.git` element, so such a path is refused.

A path the primary checkout's map gives no owner, such as one under a new top-level folder, is
judged by the branch's own `lanes.toml` when the branch changes it: in the commit or since the
local `main` for the hook, in the range for the merge queue (`tools/internal/lane/newpath.go`):

- The branch's map may only add patterns. A removed pattern or a changed owner is refused.
- An added pattern is a literal path, or a literal folder ending in `/`, with no wildcard. It
  must not fold, by case and Unicode normal form, onto, into or over a pattern of the primary
  map or a path `main` tracks: `Core/` is refused beside `core/`. It must not be a path the
  ignore rules ignore, such as `target/`.
- An added pattern belongs to the branch's own lane. One under another table, `[shared]` or
  `[orchestrator]` included, is named with its owner: `newtop/=shared`.
- A pattern that is or holds a name the checks read is refused outright, but from the checks lane
  for itself or the orchestrator.
- A gitlink (a submodule) is refused from every lane.

The names the checks read are listed, each with the tool that reads it, in `checkConfig` in
`newpath.go`: the Cargo, rustup, clippy, rustfmt, cargo-deny, typos, uv, ruff, ast-grep, Go,
golangci-lint, gitleaks, shellcheck, lychee, mise, direnv, npm, pnpm, yarn, pre-commit, make and
Docker files, `.gitignore`, `.ignore`, `.rgignore`, `.gitattributes`, `.gitmodules`, `.mailmap`,
`.editorconfig`, the Python test and tool settings (`conftest.py`, `pytest.ini`, `setup.cfg`,
`tox.ini`, `.python-version`, `pyrightconfig.json`), `AGENTS.md`, `CLAUDE.md`, the folders `.cargo/`, `.config/` and `.github/`, the
rule folders `sgconfig.yml` names, and any root dotfile. A NEW file with one of these names, in
any folder of any lane, is admitted only when the grant names that exact file, such as
`core/verb/Cargo.toml` for a new crate; editing an existing one needs nothing beyond the lane.
The checks lane's own files and the orchestrator's need no grant from the checks lane.

`SOMEWHERE_AGENT_LANE` outranks the lane file. When it names another lane than the file, the hook
says so and records a `claim`; when `SOMEWHERE_HOOK_SKIP` skips `lane` in a worktree with a lane, it
says so and records a `skip`. `tools/testdata/scorecard/thresholds.json` is shared, so a lane adds
its own lines, but it is a ratchet: for any lane but the orchestrator the check refuses a line
removed, a limit moved the worse way by its `better` field, a `better` changed or a `noise`
widened, and names the line.

### Requests and grants

An agent that needs a change outside its lane stops and asks the orchestrator, who makes the
change in the owning lane or allows it in the brief. The builder then declares the paths for the
commit:

```sh
SOMEWHERE_LANE_EXCEPTION="core/kernel/src/names.rs families/family-pools/ newtop/ newtop/Cargo.toml" git commit
```

The value is a list of globs in the map's syntax (a folder ending in `/`, or a path whose
elements may use `*` and `?`, each beginning with a literal folder or file name, so `*/` is
refused), and the exact names of what a grant must name: an added pattern, `PATTERN=OWNER` for
one under another owner, and a new file the checks read. The hook lets the commit through and
appends the declaration to `forge/lane-exceptions.jsonl` in the common git directory, saying
"recorded as a request; the orchestrator grants it at landing". That file is the builders'
request log, one JSON object a line with `kind` (`exception`, `claim` or `skip`), `time`,
`lane`, `lane_file`, `globs`, `paths`, `branch` and `worktree`. It grants nothing.

A merge or a cherry-pick runs no pre-commit hook, so the merge queue judges the whole branch at
land time with `sw-lane check --range BASE..HEAD --lane LANE`, and lands a path outside the
lane, or a need, only when the orchestrator's grant covers it. When one is missing it refuses,
lists what is missing (each name quoted for display), writes the list to
`forge/lane-needs/<id>.json`, and suggests `make lane-grant NEED=<id>`: the suggestion
names that id, never a path, so no name a builder chose reaches a shell. The orchestrator reads
the request log and the branch (`git diff main...BRANCH`, and for a new folder `git diff main --
tools/internal/lane/lanes.toml`), then grants from the primary checkout:

```sh
make lane-grant NEED=0123456789abcdef           # the list the queue wrote; it is printed
make lane-grant BRANCH=lane/core/k5 HEAD=<sha> PATHS="core/kernel/src/names.rs tools/internal/lane/lanes.toml newtop/" [OWNER=shared]
go run ./cmd/sw-lane grants --branch lane/core/k5   # in cli/: list them
go run ./cmd/sw-lane revoke --branch lane/core/k5   # drop them
```

The recipe hands its values to `sw-lane` in the environment, never through the shell. `PATHS`
is split at white space; no grantable name holds any. A name with a space anywhere, a format,
bidirectional, private-use or unassigned character, a leading `-` or `~`, a control character, a quote, `$`, a backtick, `;`, `&`, `|`, `<`, `>`, `*`,
`?`, `[`, `{`, `=` or a `.git` element is grantable by no one: the check refuses it. The owner of
a pattern is given with `OWNER=` (`--owner`), never inside a name, and must be a lane, `shared`
or `orchestrator`.

A grant is for the commit the orchestrator read. The queue's list records the tip it judged
(the branch's tip before its rebase), main's merge base with it, and for each path its mode and
blob there and its kind of change; `NEED=` grants exactly that, refuses when the branch has moved
since ("land it again to get a new list"), refuses a list whose content no longer hashes to its
id, and refuses a listed path the branch does not change, or a folder or glob where the queue
named a file. The explicit form takes `HEAD=<sha>` and refuses unless the branch is there. Both
print, before writing, the commit and each path's kind of change (added, modified, deleted, a
mode or type change, renamed from) and its mode and blob. A path's mode counts as much as its
content: a file turned into a symbolic link, or made executable, after the grant is not what was
granted, and a deletion is granted as a deletion.

`sw-lane grant` writes to `forge/lane-grants.jsonl` only for a branch under `lane/<builder
lane>/`, only on the primary checkout with no lane recorded, and not from a working folder inside
a lane's worktree. It records the branch's head commit now, main's merge base with it, the blob
each granted path has at that head, and who ran it (working folder, `SOMEWHERE_AGENT_LANE`, whether
standard input is a terminal, the parent process). Each record is one whole line, written under a
lock and read back; a reader refuses a file with a line that is not a whole record, naming it.

A grant applies while its commit is the branch's tip or an ancestor of it, so a recreated branch
of the same name gains nothing. It covers a path only when what lands is what was read: the
path's blob at the rebased tip is the blob granted, and main's blob of it is the one at the
grant's merge base, so the change that lands for that path is exactly the change granted. Work
added after the grant, a merge's dropped resolution, and a change to the path on main since all
need a new grant (on main's change, after a rebase). The land record in `forge/lands.jsonl`
names each grant a land used and what it covered, or why a branch was not lane-checked.

The checks the hook, the queue and `make land`, `land-check` and `lane-grant` run
(`sw-lane`, `sw-land`, `sw-register`) are built by `tools/scripts/lib/check-tool.sh` from
`main`'s committed `clients/cli/` / `tools/` tree (`refs/heads/main`, whatever the primary checkout has checked out),
exported with `git archive`, with `GOWORK=off`,
`GOFLAGS=-mod=readonly`, `GOENV=off` and no other Go setting of the caller's: no untracked
`go.work`, `vendor/` or edited file in the primary checkout enters them, and the branch's code
runs only after the lane check, the linear check and the grants passed (the queue regenerates the
registers with the primary's `sw-register`). `worktree-add` and the other targets still `go
run` from the checkout they run in. Every git command of the lane tool and the queue runs with no
system or global configuration, no replace objects, no inherited `GIT_*` variable, no hooks and
fixed values for every setting that changes what git reports (`tools/internal/lane/gitsafe.go`);
the queue refuses to run, and `worktree-list` warns, while the repository's local or worktree
configuration holds a key that could change that (a hooks path other than the primary's hooks
folder, `core.fsmonitor`, `diff.*`, `filter.*`, `include.*`, `alias.*`, `rebase.*` and the like),
naming each key, where it is set and how to remove it.

Every package of this module that a check tool builds from (`sw-lane`, `sw-land`,
`sw-register`, `sw-checks`, `sw-worktree`, `sw-dev-loop`), and every file they embed,
is owned by the checks lane or the orchestrator; `closure_test.go` in `tools/internal/lane` fails,
naming the package and the tool, when one is not. `clients/cli/go.mod` is shared so that any lane may add
or bump a `require` of a module the check tools do not build from; a `require` change for one
they do (`CheckToolModules`, which the same test holds to `go list -deps`), and a change to any
other directive (`replace`, `toolchain`, `go`, `godebug`, `exclude`, `retract`, `tool`) needs a grant
naming the file, and the refusal says which. In Rust, `Cargo.toml` at the root is the
orchestrator's; Cargo ignores a `[patch]` or `[replace]` in a member crate's manifest, with a
warning, and a `Cargo.lock` whose `source` lines no longer match the manifests fails every
`--locked` build. The root `.gitignore` is the orchestrator's, and the ast-grep rules read the
files git tracks named one by one, so an ignore line cannot hide tracked code from them; typos
and ripgrep still walk the tree with the ignore rules.

What this gives, and does not: the grants file is in the same git directory, writable by the
same OS user, so an agent can still append a grant by hand, or `cd` to the primary checkout and
run the command, which the record then shows. A grant is a line an agent must deliberately
cross, visible in review and in the land record, not a security boundary.

To wait on a long check, wait on its process id or on a file it writes when it ends, never on
`pgrep -f` of its name in a loop: the pattern matches the waiting shell's own command line, and
the loop never ends.

Preserve unrelated working-tree changes. Run application commands inside the target VM; follow the
machine brief for paths, local database selection, and browser authentication.
