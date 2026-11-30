# Somewhere gates: reference and optimisation report

This report lists every check that verifies Somewhere, says how the heavy ones work, records what each
costs, and ranks the ways to make them cheaper. It is for an agent or a person who has not seen this
repository's test system. It describes the gates on `main` at `755f092b`, 15 November 2026, with
the changes of that day on top: the dev-profile fix for the restart cost, the check tiers
(`make smoke` and `targeted`), the kill gate's resume, parallel scenarios and event log,
and the CI path fix. All of them are built. The kill gate's changes have unit tests only and have
not run against the engine; [Built, not yet run live](#built-not-yet-run-live) says what the
first permitted run must be watched for. On 16 November 2026 the live Firecracker gates gained a
lock for each machine, a machine for each scenario, parallel scenarios and pass records, and
`live-firecracker-all` runs the three at once. These too have unit tests only. On 17 November
2026 the development loop added
the pre-push hook, `typos` in the pre-commit hook, the scorecard lines in `targeted`, and CI's
deterministic Linux checks to `make pre-push`. Phase 2 added the `ast-grep` rules to
smoke and both hooks, the shell rules against GNU-only forms, a lint of every declared feature
and `GOOS=darwin go vet` in `targeted`, the structural test of what the tiers reach and the
marked-site counts.

Sources: `Makefile` and the files it includes from `tools/mk`,
`tools/scripts/git-hooks/pre-commit.sh` and `pre-push.sh`, the workflows under `.github/workflows`, the code under `testing/scenario`, `testing/power-loss` and
`tools/internal/gates`, the [implementation log](../proposals/forge/core-platform/implementation-log.md),
the [findings register](../proposals/forge/core-platform/findings.md), the
evidence pages, the commit messages, and the
GitHub Actions records of the runs named in each table. Every number names its source. A number
with no record behind it is in [Not verified](#not-verified).

## Terms

| Term | Meaning |
| --- | --- |
| Gate | A `make` target or CI job that must exit 0 before work is folded, pushed, installed or cut |
| Check | One step inside a gate, such as `cargo fmt --check` |
| Live gate | A gate that drives a real engine: this host's Docker engine or the Firecracker runtime. It is never part of CI |
| Harness | `swd-harness`: the Rust daemon built with its `harness` feature. It adds the fake provider kind, a manual clock, fault points and a private control socket |
| Boundary | A point in an Operation's journal where the daemon can die: after one committed journal entry |
| Kill point | One transaction's boundaries. A kill lands after a transaction commits, so the boundaries of one transaction share one kill point |
| Sweep | A run that kills the daemon once at each distinct boundary of a scenario and checks the invariants after each restart |
| Kill (live) | One row of a live kill gate: the harness dies by `SIGKILL` at one boundary or after one answer, starts again, and the outcome is judged |
| Scorecard | `tools/bin/scorecard.jsonl`: one JSON line per measured metric, checked against `tools/testdata/scorecard/thresholds.json` |
| Milestone cut | The point where a phase is recorded as done in the delivery plan |

## The gates at a glance

| Tier | What runs | Who starts it | Typical time | Source of the time |
| --- | --- | --- | --- | --- |
| Check | `make check`: compiles and tests only the changed crates or Go packages; no linters, `ast-grep`, spelling or reverse dependants | The person or agent, while iterating | Seconds warm | Added 20 November 2026 |
| Commit | The pre-commit hook: format, vet, lint, tidy, shell, workflows, Rust format and clippy for the staged crates, the structural rules, spelling, secrets | Git, at each commit | Seconds to minutes, by what is staged | Not measured |
| Smoke | `make smoke`: the cheap checks, then only the changed language's compile (changed crates `--all-targets` plus transitive reverse dependants `--lib --bins` for Rust; `go build ./...` only when Go changed), format, lint and tests for what the change touches | The person or agent, after every change | 0.96 s with no change; seconds warm for a single crate or package | Phase 7, 17 November 2026; scoped 20 November 2026 |
| Targeted | `make targeted`: smoke, then the sweep files, transitive Go importer tests, subsystem-scoped `swd-rust` (`SOMEWHERE_HARNESS_PROFILE=dev`, `SOMEWHERE_GATES_RUN`) and scorecard lines the change reaches; no live gate | The person or agent, once at the end of a feature | Seconds to a few minutes by subsystem (was 8 min 14 s for one line in a family before `dev` profile and `SOMEWHERE_GATES_RUN` scoping) | 17 November 2026; scoped 20 November 2026 |
| Push | The pre-push hook: refuses a push to `main` onto a failed CI run, then smoke over the pushed commits and twelve whole-tree checks at once | Git, at each push | 15 s warm for a push with no change; smoke's time for the change on top | This report, 17 November 2026 |
| CI | Somewhere CI: 12 jobs, 13 with the test matrix, on two self-hosted runners | A release tag (`v1.2.3`), or started by hand | 1 h to 2 h 12 min wall time | CI runs 43472873987, 43735862239 |
| Local full | `make pre-push`, a superset of CI's deterministic Linux checks since 17 November 2026 | The person or agent | 2,562 s before the additions | Implementation log, 14 November 2026, at `288e5e5a` |
| Nightly and weekly | Full P7, the four Go fuzz targets (no workflow runs the Rust ones), vulnerability scan. The kernel's mutants report is on demand, not scheduled | The schedule | 10 min to 30 min; the mutants report about 4 h, estimated | CI records; [the weekly mutants report](#the-weekly-mutants-report) |
| Live | The `live-*` targets | The person or agent, with the engine or runtime | 5 s to 3 h 35 min | Live gate evidence |
| Milestone | `pre-push`, the whole kill gate, the Mac gate, the live Firecracker gates | The owner's explicit permission (policy of 15 November 2026) | More than 5 h serial | Sum of the rows above |

## Inventory

Each table row says what the check proves, the class of bug it exists to catch with an example
where the records hold one, what it needs, whether it gives the same result each run, and what it
leaves behind. "Deterministic" means the result depends only on the code. "Load-sensitive" means a
busy host can fail it. "Network" means the first run downloads a tool or a module; a warm cache
needs none.

[Where each behaviour is proven](test-ownership.md) says which of these suites owns each kind
of behaviour. Read it before you add or delete a test.

### Static checks

| Target | What it checks | Bug class, with an example | Needs | Deterministic | Leaves behind |
| --- | --- | --- | --- | --- | --- |
| `fmt` | Every Go file is formatted by the toolchain's own `gofmt` | Formatting drift between Go releases | Go | Yes | Nothing |
| `tidy-check` | `go mod tidy -diff` is empty | A stale `go.mod` after a dependency change | Go, network | Yes | Module cache |
| `vet` | `go vet ./...` | Suspicious Go constructs | Go | Yes | Build cache |
| `lint` | golangci-lint v2.13.2 over `./...` with `.golangci.yml`; no baseline | Any Go defect the enabled linters find | Go, network | Yes | Lint cache |
| `dead-code` | `deadcode -test ./...` prints nothing | Functions no entry point or test reaches | Go, network | Yes | Nothing |
| `vulncheck` | govulncheck v1.7.0 | Known vulnerabilities in reachable code. On 12 November 2026 it required Go 1.26.11 and `klauspost/compress` 1.20.2 (implementation log) | Go, network (vulnerability database) | No: the database changes | Nothing |
| `secret-scan` | gitleaks v8.30.1 over the repository | A committed credential | Go, network | Yes | Nothing |
| `shell-syntax` | `bash -n` on every script under the shell file list | Shell syntax errors | Bash | Yes | Nothing |
| `shellcheck` | shellcheck `-x -e SC1091` | Shell defects | shellcheck, or Docker | Yes | Nothing |
| `workflow-lint` | actionlint v1.7.12 over `.github/workflows` | Broken workflow syntax or expressions | Go, network | Yes | Nothing |
| `workflow-audit` | zizmor 1.16.0, offline, low severity and up | Expression injection, token persistence, broad permissions, unpinned actions | uv, network | Yes | uv cache |
| `image-lint` | hadolint over three Containerfiles | Container recipe defects | hadolint, or Docker | Yes | Nothing |
| `spellcheck` | typos 1.38.1 with `_typos.toml` | Spelling in code and documents | uv, network | Yes | uv cache |
| `doc-links` | lychee, offline, relative links and anchors in every Markdown file except dated records | A broken link or anchor | lychee, or Docker | Yes | Nothing |
| `skills-check` | Regenerates the Agent Skills from `swd --print-registry` and diffs them with `clients/cli/pkg/assets/skills` | A capability changed without its skill, or a hand edit | Rust, Go | Yes | `target/debug/swd` |
| `names-check` | Regenerates the capability-name constants from `swd --print-registry` (`clients/cli/pkg/skills/names`) and diffs them with `core/names/src/generated.rs` (the `sw-names` crate) and `clients/cli/pkg/capability/names.gen.go`; `make names` rewrites them. Pre-push, CI's `lint` job, and `targeted` when a change reaches a crate `swd` builds from, a workspace file or the generated files | A verb added or renamed without its constants, or a hand edit | Rust, Go | Yes | `target/debug/swd` |
| `contract-check` | Regenerates the Go contract types and fails if they changed; runs `TestContractSamples`; runs two Rust tests that every reconcilable write registers an interrupted history | A stale generated type; a write registered without its recovery history | Go, Rust | Yes | Build caches |
| `rust-fmt` | `cargo fmt --all --check` | Rust formatting | Rust 1.100 | Yes | Nothing |
| `rust-clippy` | Six clippy passes with `-D warnings`: the workspace, then `sw-scenario` with `faults`, `swd` with `harness`, and the three crates with `planted` | A lint in code only a feature compiles | Rust | Yes | `target/debug` |
| `rust-deny` | cargo-deny 0.20.2 with `deny.toml` | A banned licence, source or duplicate crate | Rust, network | No: advisories change | cargo-deny install |
| `rust-boundary` | `cargo test -p sw-boundary` with `boundary.toml` | A crate that imports across a recorded boundary, or a test-only crate in `swd`'s graph | Rust | Yes | `target/debug` |
| `rust-contract-check` | `sw-contract-gen --check` against `contract/openapi.yaml` | Stale Rust wire types | Rust | Yes | Nothing |
| `ast-grep` | The rules under `lint/ast-grep` (`sgconfig.yml`) over the whole tree, with `--error=unused-suppression`, through `tools/scripts/ast-grep.sh`, which refuses an `ast-grep` missing or older than `AST_GREP_VERSION` (0.51.1) and names the install command. Then `ast-grep test` holds each rule to its planted cases in `lint/ast-grep-tests`: what it must find and what it must not. The `shell-*` rules refuse, in scripts that may run on a Mac, `sed -i` with no suffix and the BSD `sed -i ''` (only `sed -i.bak` means the same to both), `sha256sum` with no `shasum -a 256` fallback, `timeout` in the command position, wrappers such as `env` and `sudo` included, `base64 -w`, `readlink -f`, `date -d`, `stat -c`, `grep -P` and `xargs -r`; the guest provisioning bundle, `workvpn/boat-guest.sh` and `install-runtime-linux.sh` run only on Linux and are left out. `tools/scripts/lib/portable.sh` has the portable `sha256` and `bounded`. Makefile recipes are not read: make's `$$` breaks the bash parse. The `no-capability-literal-go`, `-rust` and `-swift` rules refuse a capability name written as a string literal in non-test code; a literal kept in place carries an `ast-grep-ignore` mark that gives `home(names)` or `debt(names)` and its reason, and `dev-loop-measures` counts the marks as `devloop.exempt.names` and `devloop.marked.names`. The phase 6 rules mark their sites the same way: `no-debug-assert-outside-invariant` refuses a `debug_assert!` in the non-test code of `core/`, `daemon/`, `families/` and `providers/` outside `core/kernel/src/invariant.rs`, `no-debug-check-outside-invariant` a `#[cfg(debug_assertions)]` item or a `cfg!(debug_assertions)` there, `Kernel::transact`'s call into the registry aside, and `proptest-names-an-invariant` a `proptest!` in `core/kernel` or `testing/` whose text names none of `check_all`, `check_step`, `Invariant::` or `.invariants(`, both counted as `devloop.marked.invariant` and `devloop.exempt.invariant`; `no-new-state-flag` refuses a visible `bool` field of a struct in the non-test code of `core/kernel/src`, `faults.rs` aside, counted as `devloop.marked.flag` and `devloop.exempt.flag`. The `no-real-timeout-in-tests` and `no-real-timeout-in-test-files` rules (`rust-timeout.yml`) hold the Rust test code that the time rules hold to tokio's `timeout`, `timeout_at`, `interval` and `interval_at`, a test under `#[tokio::test(start_paused = true)]` aside; syntax cannot tell a deadline from an expected expiry, so each site is marked by reading it, `bound(timeout)`, `debt(timeout)` or `ok(timeout)` | A GNU-only command that fails on the Mac; a capability name the generated constants do not hold to the registry; a claim about kernel state that the invariant registry does not name; a new boolean flag on a kernel state type | ast-grep | Yes | Nothing |
| `lint-planted` | `lint/planted/check.sh`: a scratch crate calls each path `clippy.toml` bans and must be reported for each, and planted test files must meet the Rust rules under `lint/ast-grep` where they should and nowhere else. `targeted` runs it when `lint/planted`, a `lint/ast-grep/rust-*` rule or `clippy.toml` changes | A ban that names no function, so it is silent | Rust, Python, ast-grep | Yes | `target/planted` |
| `public-hygiene` | Stage 8 qualification of tracked host and account captures, wire samples, archive-only paths and the public release signer (about 2 s) | Personal machine or account data in the public cut | Git, Python 3 | Yes | None |
| `go-test-times` | Not a check: writes `tools/internal/checktier/gotimes.json`, each package's test time from `go test -count=1 -json ./...`, the better of two runs for a package over 5 s, with the commit and the load average, for smoke's importer budget | Not a check | Go | Load-sensitive | `tools/bin/go-test-times.jsonl` |

### Tests and builds

| Target | What it checks | Bug class, with an example | Needs | Deterministic | Leaves behind |
| --- | --- | --- | --- | --- | --- |
| `test`, `test-race` | `go test ./...`, with the race detector for `test-race` (121 packages) | Go defects and data races. CI run 43726758715 found a cancel race in `clients/cli/pkg/job`, fixed in `c89f2878` | Go | Mostly. Load-sensitive in `machined`, `baseinputs`, `machine`, `updater` (F176, F180) | Go test cache |
| `test-installer` | Five Python test files, `install_test.sh`, five compatibility scripts, the two hooks' own tests, `lib/portable_test.sh`, then `test-host-role` | Installer and compatibility script regressions | Python 3, Bash; ast-grep for the hooks' ast-grep cases, which are skipped without it | Yes | Temporary folders |
| `build-all` | `build-cross`, then `swd-dist`, and `guestd-dist` on Linux | A platform that no longer builds | Go, Rust | Yes | `dist`, `target/dist` |
| `build-cross` | Cross-compiles `somewhere`, `sw`, `sw-guest`, `sw-machined` and `sw-vpnd` across supported platforms, in a few seconds | A platform that no longer builds | Go | Yes | `dist` |
| `swd-dist` | `swd`, `sw-broker` and `sw-conform` with the `dist` profile (LTO, one codegen unit, stripped) for this host | A release build failure | Rust | Yes | `target/dist`, `dist` |
| `guestd-dist` | Static musl Rust `sw-guestd` with the `dist` profile and release stamp for this Linux host's architecture | A guest agent release build failure | Rust with the musl target, Linux | Yes | `target/*-linux-musl/dist`, `dist` |
| `cli-smoke` | Builds `bin/somewhere` and runs `scripts/smoke_test.py` against it. Named `smoke` before 15 November 2026 | A CLI that builds but does not start | Go, Python | Yes | `clients/tools/bin/somewhere` |
| `check` | `tools/cmd/sw-checks check`: inner-loop check over files that differ from `BASE` (`origin/main` by default, or `BASE=HEAD` for the working tree). Runs only tests of the changed Rust crates (via `rust-test.sh`) and changed Go packages (`go test`). Skips linters, clippy, `ast-grep`, spelling, reverse dependants and cross-language compiles. Replaces no commit or feature gate | Fast inner-loop feedback while editing | Go, Rust | Yes | Build caches |
| `smoke` | `tools/cmd/sw-checks smoke`: reads the files that differ from the merge base with `origin/main`, runs the `<200ms` delta-safe working-tree static-debt ratchet against `tools/testdata/scorecard/thresholds.json` (`SOMEWHERE_LAND_SKIP_RATCHET=1` bypasses only in tests or emergencies), compiles only the changed language (for Rust, `cargo check --all-targets` on changed crates and `cargo check --lib --bins` on their transitive reverse dependants, avoiding recompiling untouched integration test binaries; for Go, `go build ./...` and linking every Go command into `tools/bin/compile` without the VCS stamp only when Go changed), then formats, lints and tests the changed crates and packages, the unit tests of their direct dependants, the shell checks of changed scripts, the `ast-grep` rules over the whole tree on every change (including `no-provider-coupling-in-blueprints` over `blueprints/**/*.env.ts`), each file whose bytes passed the same rules and script left out by the list in `tools/bin/ast-grep-cache`, which only smoke's `--cache` reads (0.22 s with no change; `targeted`, `make ast-grep` and both hooks scan every file, 0.9 s), `bun test` over changed TypeScript SDKs, providers and blueprints (~0.8 s when Bun is installed), TLC over every model (`statecharts`) and the statechart test when a file under `spec/` or `tools/scripts/statecharts.sh` changed (about 10 s), and the spelling of changed files. A direct importer whose tests take over 30 s by `tools/internal/checktier/gotimes.json` is left to `targeted`. The steps run by groups, as [Order, failures and output](#order-failures-and-output) says. Prints what it chose and why first. `PLAN=1` prints only that; `BASE=HEAD` takes the working tree alone | A defect in what the change touches, in seconds to minutes | Go, Rust, Bun (optional for TS), network once | Yes | Build caches |
| `targeted` | `smoke`, then what the change reaches by the map in `tools/internal/checktier/targets.go`: clippy with each declared feature of a changed crate on its own, as `cargo metadata` lists them, save those `unlintedFeatures` names with a reason (none on 17 November 2026), the crash-sweep files' own tests, such as `sweep_file_s3`, by name, extra tests, `rust-boundary` when a crate or a workspace file changed, `lint-planted` when `lint/planted`, a Rust rule under `lint/ast-grep` or `clippy.toml` changed, the transitive Go importers of changed packages (or `./...` on module/layout changes), `go-boundary` and `GOOS=darwin go vet ./...` (`GOOS=linux` on a Mac) when Go changed, and `swd-rust` with `SOMEWHERE_HARNESS_PROFILE=dev` when the change reaches what swd, the bundle or the broker builds from, or `tools/cmd/sw-eval` or `tools/internal/eval` — scoped with `SOMEWHERE_GATES_RUN` to the touched subsystem for leaf families, providers, extensions and federation, and full for kernel, store, transport, daemon and contract changes. A path the map cannot place runs the whole sweep. Two narrowings rest on Cargo's own data and print why; neither leaves out a suite that can execute the change. A change confined to a crate's `tests/` runs no sweep when the dep-info under `target/debug/build`, present for every unit the sweep and the gates build from and no older than each crate's manifest, build script and `src/`, shows no other unit reads the folder; it keeps every live gate, the kill gate and `swd-rust` that runs one of the crate's test targets (`LiveRuns` and `ForgedRustRuns` in `tools/internal/checktier/suites.go`, held equal to `tools/mk/live.mk` and `tools/mk/gates.mk` by a test), and a test refuses any code that reads another crate's `tests/`. A change to `Cargo.lock` alone runs the tests of the crates whose build or tests link a package whose entry changed, by the resolve of `cargo metadata --all-features`, the sweep when the scenario, kernel, store, power-loss or fake-provider crates link one, and `swd-rust` and the kill gate when the gates' binaries or the crates whose tests `swd-rust` runs do; a test bumps every package of the resolve and checks each plan. Missing or stale dep-info, or no resolve, runs everything. A change to `sw-client-core` or `sw-scenario` runs `swd-rust`, which runs their `client_fixtures` and `statechart` tests, and a kernel change runs the kernel's tests with `faults` too. When the change reaches a crate `swd` builds from, a Go package that `go list` says `cmd/sw-eval`, `cmd/sw-scorecard` or `internal/skills/generate` builds from or tests with, or the thresholds, it also runs `eval-quick` and `descriptor-counts` into a fresh `tools/bin/scorecard-local.jsonl` and checks it with `scorecard-check`, without `--complete`. Runs no live gate and prints the live gate commands the change reaches | A defect the change reaches before the full gates | Go, Rust | Yes | As `swd-rust` |
| `quick` | `fmt`, `vet`, four small packages, `cli-smoke` | Fast feedback only; the file says it replaces no gate | Go, Python | Yes | `clients/tools/bin/somewhere` |
| `rust-test` | The workspace's tests under cargo-nextest through `tools/scripts/rust-test.sh`, with the doctests of the crates in `DOCTEST_CRATES` (`sw-digest`, `sw-kernel`, `sw-kernel-types`, `sw-sdk`, `sw-store`, `sw-verb`) and the two harness-less security binaries under `cargo test` beside it, then four reruns with planted bugs (below), and the fake kind's conformance suite with the `faults` feature its file is gated on. Without the pinned nextest, all of it under `cargo test`, and it says so ([The Rust test runner](#the-rust-test-runner)) | Rust defects; a security test that cannot see its bug; a test that hangs or passes only on its retry | Rust; cargo-nextest | Mostly. F177 on a loaded Mac | `target/debug`, `target/nextest` |
| `rust-sweep` | The crash sweep over 23 scenario files, one test for each across the cores, then `sweep_total`; the step loop's p99 under S8 (quick), and the Firecracker published-clone count | A kernel that loses, repeats or misreports work at a crash | Rust; cargo-nextest, or `cargo test` | Yes: fake providers, a manual clock | Scorecard lines |
| `rust-power-loss` | `sw-power-loss`'s own tests, then the power-loss sweep and power cuts | A write acknowledged before it was synced | Rust | Yes, apart from F153 (once in six runs on a busy host) | Scorecard lines |
| `rust` | `rust-fmt rust-clippy rust-test rust-sweep rust-power-loss rust-deny rust-boundary rust-contract-check` | All of the above | Rust | As its parts | As its parts |
| `rust-test-slow-commits` | The workspace tests and `swd`'s harness tests with every Full commit 6 ms slower | A test that waits on real time instead of on an event, as the Mac's `F_FULLFSYNC` exposes (F164, F168) | Rust | Yes | `target/debug`. Manual only |
| `swd-rust` | Takes `swd` built with the `gates` profile (or `dev` debug build with `SOMEWHERE_HARNESS_PROFILE=dev`, as `targeted` sets it, or the shipped `dist` profile with `SOMEWHERE_HARNESS_PROFILE=dist`, as `pre-push` and CI set it), debug `swd-harness`, `sw-kind-docker` and `sw-broker` from [the harness cache](#the-harness-cache), or builds them and stores them when the cache lacks the checkout's binary key; runs `swd`'s harness tests unless the key records a pass of the checkout's tests key; the Go gates in `tools/internal/gates` and the evaluation's harness tests in `tools/cmd/sw-eval` (optionally filtered by `SOMEWHERE_GATES_RUN`), which skip anywhere the harness is not named; the five statechart rules over every journal the gates kept; the client fixtures against the harness | The daemon's behaviour through its real socket and CLI. It caught the next-action grammar on new reasons in K2, D3 and K4, an undescribed argument in K3, and a pinned registry list in D2 (implementation log, 14 November 2026) | Rust, Go | Yes, by the manual clock | `target/gates-stores` (142 MB on 15 November 2026) |
| `client-core` | `sw-client-core` format, clippy, tests and fixtures against its fake daemon | Client core regressions | Rust | Yes | `target/debug` |
| `compat-check` | Cross-version wire and bundle manifest compatibility suite over golden `vN-1`, `vN`, and `N+1` fixtures under `contract/compat/`: `sw-contract --test compat`, `sw-extensions --test compat`, `sw-client-core --test compat`, and Go `TestCompat*` in `clients/cli/pkg/contract/contracttest/`. Runs in `targeted` (when `sw-contract`, `sw-extensions`, `sw-client-core`, or `contract/` changes), `pre-push`, and CI's `rust` job. Measured on `sw-contract` + `sw-extensions` compat suites: 0.03 s test execution (36.5 s initial worktree compile) | Wire or bundle manifest compatibility breaks across `vN-1`, `vN`, and `N+1` skew | Rust, Go | Yes | `target/debug` |
| `guestd-rust` | `sw-guestd` format, clippy, tests, the static musl `dist` build, then the Go agent's `TestExternalAgent` scenarios and a byte comparison against it | A guest agent that answers differently from the protocol | Rust with the `x86_64-unknown-linux-musl` target, Go, Linux | Yes | `target/x86_64-unknown-linux-musl` |
| `fuzz` | Every Go fuzz target for `FUZZTIME` (10 s default) | Parser crashes on unplanned input | Go | No | Failing inputs under `testdata/fuzz` |
| `rust-fuzz` | Every `cargo-fuzz` target for `RUST_FUZZTIME` (30 s) on nightly. Not a gate, and no workflow runs it. The kernel target starts with no seeds: the recipe looks under `core/kernel/testdata`, and the seeds are under `core/kernel-types/testdata` (plan, phase 0 item 1) | As `fuzz` | Rust nightly, cargo-fuzz | No | `fuzz/corpus`, `fuzz/artifacts` |

`contract-kotlin` and its CI job were deleted with the Android module in `453b02d8`, 15 November
2026; `clients/macos` and CI's `mac-app` job were deleted on 27 November 2026.

### Performance, evaluation and models

| Target | What it checks | Bug class, with an example | Needs | Deterministic | Leaves behind |
| --- | --- | --- | --- | --- | --- |
| `p7-quick` | The socket and catalogue rigs in `tools/internal/gates` at the small sizes, up to three runs (best of three), the descriptor counts, then `sw-scorecard check --complete quick`. Each step runs whatever the one before did, and the run exits with the worst status. A miss that [the known failures](#the-scorecard-and-its-ratchets) list is recorded and printed as known and fails nothing | A latency or size regression. F169: the relayed path became about 5 ms slower at `15627539` | Rust, Go, a disk under `~/.cache` | Load-sensitive (F170, F172, F174) | `tools/bin/scorecard.jsonl` |
| `p7` | The same at the plan's sizes, measured once, plus the step loop's p99 at full load. F36's miss is a known failure | As above, at scale. F36 and F37 | As above; up to 90 min | Load-sensitive | Scorecard |
| `eval-quick` | `tools/scripts/eval-quick.sh` runs `sw-eval` over every task's scripted agent once against a scratch harness and appends its measures. Results are cached under `~/.cache/somewhere/scorecard-eval/` by the SHA-256 of the `sw-eval` binary, `swd-harness`, `tools/internal/eval/tasks/*` and host identity; cache hits rewrite only the `commit` field so `scorecard-check` still validates live against current thresholds and known failures. Set `SOMEWHERE_EVAL_FRESH=1` to bypass the cache | Payload or tool-count growth. F166: `eval.payload_bytes` 44,391.7 bytes against 36,887, fixed in `788eb161` | Rust, Go | Yes | `tools/bin/eval-state`, `~/.cache/somewhere/scorecard-eval`, scorecard lines |
| `scorecard-check` | Every line in the scorecard against its threshold, host and commit, and the known failures | A metric past its limit; a line from another commit; a known failure whose finding is closed or whose metric meets its limit | Go | Yes on a given file | Nothing |
| `descriptor-counts` | `TestQualityDescriptorCoverage` over `swd --print-registry`, appended to `SCORECARD` | A capability described without an example or prerequisites. `quality.descriptors.without_prerequisites` limit 25 | Rust, Go | Yes | Scorecard lines |
| `scorecard-local` | A fresh `tools/bin/scorecard-local.jsonl` with `eval-quick` and `descriptor-counts`, then `scorecard-check` without `--complete`. 43 s warm on Linux, 17 November 2026 | The scorecard regressions that do not depend on the host's load | Rust, Go | Yes | `tools/bin/scorecard-local.jsonl` |
| `scorecard-ratchet` | Rewrites thresholds to every limit the run beat | Not a check: a tool to tighten limits | Go | Yes | A changed `thresholds.json` to commit |
| `dev-loop-measures` | The development loop plan's measures: the newest fix-commit review in `defect-reviews.json`, the `fix` and `test` share of the 7 days to the commit, three runs of smoke, each twice with no change and twice with one line in a family, judged on the best run; one parallel stream; the marked-site counts, `devloop.marked.rust.<class>`, `rust_test.time`, `rust_test.timeout` and `go.<class>`, `devloop.bound.rust_test.timeout` and `devloop.polls.go`, a line for each class of the marks listed under the scorecard rules, from the tracked Rust and Go files, failing on a mark of an unknown class; the test lines and test counts, `devloop.tests.lines.<kind>` and `devloop.tests.count.<kind>` for `rust`, `go` and `gates`, each printed with its change since the newest run in the history; `quality.known_failures`; then `sw-scorecard check --complete dev-loop`, which passes a count that has no threshold yet as untracked | Not a check of the code: a slower loop or more repair work. A first family-line run in a new checkout took 85 s against 15.0 s warm | Go, Rust, a clean working tree for the smoke times | Load-sensitive for the smoke times | `tools/bin/dev-loop-scorecard.jsonl`, `tools/bin/dev-loop-history.jsonl` |
| `mutants-kernel` | The weekly mutants report: cargo-mutants 27.1.0 over `sw-kernel` with `.config/mutants.toml`, 4 mutants at once, then `sw-dev-loop mutants` writes `quality.mutants.kernel.caught`, `.missed`, `.unviable`, `.timeout` and `.missed_share` under the run kind `mutants` and the missed mutants to `tools/bin/mutants-kernel-missed.txt`, and `sw-scorecard check --complete mutants` checks them. `MUTANTS_ARGS` narrows it to a trial, run kind `mutants-trial`, which no threshold holds. No tier, hook or push runs it ([The weekly mutants report](#the-weekly-mutants-report)) | A check no test can fail: a kernel branch, comparison or return value that every test passes with either way | Rust, cargo-nextest, cargo-mutants (installed at the pin when missing), Go; about 4 h | Yes for the mutants listed; load-sensitive for the timeouts | `target/mutants/mutants.out`; `tools/bin/mutants-scorecard.jsonl`, `mutants-history.jsonl`, `mutants-kernel-missed.txt` |
| `statecharts` | TLC 1.7.4 model-checks each statechart model with its rules and a deadlock check | A broken state machine rule or a deadlock | Java 11 or later, network once (pinned jar) | Yes | The jar under `~/.cache/somewhere/tla` |
| `provider-eval` | `RUNS` fresh model agents each write a provider kind from the SDK documents alone until `sw provider conform` passes | That the SDK guide is enough. 3 of 3 passed on 14 November 2026 | The `claude` tool, `jq`, credentials | No: a model | `target/provider-eval` |

### Live gates

All live targets refuse to start without their switch, print their record, and are never run by
CI. Each Docker gate takes the lock `$TMPDIR/sw-docker-live-gate.lock` for its whole run with
`flock`, so two Docker gates on one host run one after the other. The Firecracker gates hold
`$TMPDIR/sw-firecracker-live-gate.lock` shared and each machine's own lock,
`$TMPDIR/sw-firecracker-live-machine-<machine>.lock`, exclusively. So `live-firecracker-kill`,
`live-firecracker-trackd` and `live-firecracker-broker` run at once, and two runs that use the same
machine run one after the other. `live-firecracker-runtime-kill` kills the runtime that every other
gate's machines run on, so it holds the shared lock exclusively: it waits for every other
Firecracker gate to end, and they wait for it. Every gate takes the shared lock before its machine
locks.

| Target | What it checks | Bug class, with an example | Needs | Go timeout | Leaves behind |
| --- | --- | --- | --- | --- | --- |
| `live-docker` | `providers/compute/docker/tests/live.rs`: the Docker kind and the conformance suite against the real engine | A kind that passes the fake engine and fails the real one | `SOMEWHERE_DOCKER_LIVE=1`, Docker | Cargo default | Nothing labelled |
| `live-docker-kill` | Runs `live-docker`, then the kill gate (13 scenarios, 723 kills), the fence by owner across two daemons (9 rows) and a fork three ways (3 rows) | Lost, repeated or orphaned engine work after a crash. F146 (a lookup bounded by a passed deadline) and `a629b561` (a restored daemon that never started its bundle) | As above | 360 min | `target/live-docker-kill/record.md`, `record.json`, `fence.md`, `fork.md`, `scorecard.jsonl` |
| `live-docker-export` | Checkpoint export: kills at every boundary of an export and of the restore's create, damaged exports refused, a restore into a second home | An export that restores wrong or not at all | As above | 40 min | `target/live-docker-export` |
| `live-docker-broker` | Brokered access against a local HTTPS stand-in for four services: clone, calls, 100 revocations, fork, capture search for every token | A token that reaches the machine or survives a revoke | As above, and the musl `sw-guestd` | 40 min | `target/live-docker-broker` |
| `live-docker-pool` | Pools: borrow, return, reset, a delegation that ends | A member lent with another run's state | As above | 40 min | `target/live-docker-pool` |
| `live-store-floor` | The store held below its 256 MiB floor on a 320 MiB tmpfs inside a container (F51) | A daemon that corrupts its store on a full disk | As above | 10 min | `target/live-store-floor` |
| `live-untrusted` | `sw-kind-hostile` installed untrusted tries every escape: 8 rows | A second-tier box that leaks a file, a socket or the network (F141) | Linux, bubblewrap, the user's systemd; no Docker | 20 min | Nothing |
| `live-firecracker-kill` | Start and stop, each on a disposable machine of its own (`o6-test-kill-start`, `o6-test-kill-stop`), killed at every boundary, after the runtime's answer, and with one answer lost (22 kills). The two scenarios run at once and carry over from pass records | As the Docker kill gate, on the runtime | `SOMEWHERE_FIRECRACKER_LIVE=1`, the runtime, the installed `somewhere` CLI, root-owned runtime state | 90 min | `target/live-firecracker-kill/record.md`, `record.json`, `passes/`. Each machine is deleted unless `SOMEWHERE_FIRECRACKER_KEEP=1` |
| `live-firecracker-runtime-kill` | The gate waits while the owner runs `scripts/o6-runtime-kills.sh` with sudo, case by case, and judges from the runtime's records. It uses `o6-test-kill` and holds the Firecracker lock alone | Work lost when the runtime itself or a VM dies | As above, `sudo`, the owner present | 90 min | The record |
| `live-firecracker-trackd` | Capture, revert, retire and fork killed at their boundaries, each scenario on a machine of its own (`o6-test-trackd-<scenario>`), up to four at once, carried over from pass records | Track D's verbs on ZFS. 15 November 2026: a machine with captures could not be destroyed; a fork's retire always failed | As above, the runtime from `runtime-d-install.sh` | 300 min | `target/live-firecracker-trackd/record.md`, `record.json`, `passes/`, and (F188) a fork's copy the CLI cannot delete |
| `live-firecracker-broker` | Brokered access from a fork of `o6-test-broker` through the runtime's vsock relay | A token in a Firecracker guest | As above, the musl `sw-guestd` | 60 min | The record |
| `live-firecracker-all` | `live-firecracker-kill`, `live-firecracker-trackd` and `live-firecracker-broker` at once, after one build. It prints each gate's record and make's exit status, and fails if any gate failed | As the three gates | As the three gates | As each gate | `target/live-firecracker-all/<gate>.log` and each gate's own record |

`clients/macos` and its `make -C clients/macos check` / `mac-app` CI job were deleted on
27 November 2026 when `Somewhere Desktop` was retired in favour of the unified `clients/` UI layer.

### What pre-push expands to

`make pre-push` runs, in this order and serially:

`fmt tidy-check ast-grep contract-check compat-check skills-check names-check rust swd-rust client-core guestd-rust
database-rollback test-race test-installer vet lint workflow-lint workflow-audit image-lint
spellcheck doc-links dead-code shell-syntax shellcheck secret-scan vulncheck drift-static
statecharts scorecard-local build-all cli-smoke`

`guestd-rust` and `database-rollback` run on Linux only: one builds for musl, the other unpacks
the server with `apt-get`. Since 17 November 2026 the list holds every deterministic check
of CI's Linux jobs: `database-rollback` unpacks the PostgreSQL server as CI does when none is
installed, `drift-static` is `env-drift-audit/check-static.sh` with
`SOMEWHERE_AUDIT_SKIP_GO_CHECKS=1`, and `scorecard-local` is the scorecard job without `p7-quick`.
It leaves out `p7-quick`, whose latencies fail on a busy host (F170, F172, F174), the Mac gate
and every live gate. `client-core` repeats `rust` (see below); it stays so that the list is a
plain superset. No full `pre-push` has run with the additions; each added target passed on its
own on 17 November 2026: `client-core` 27 s, `guestd-rust` 11 s, `statecharts` 3 s,
`drift-static` 4 s, `database-rollback` 4 s, `scorecard-local` 43 s.

### Order, failures and output

`smoke` and `targeted` run their steps in four groups (`tools/internal/checktier`, see the implementation in that package):

1. `first`, one step at a time, cheapest first: `bash -n`, `shellcheck`, `ast-grep`, `typos`,
   `cargo fmt --check` and `registers-lint`.
2. `rust` and `go` at once, each one step at a time. `rust` holds `cargo check`, `clippy`, the
   Rust tests, the sweep and `rust-boundary`; `go` holds `go build`, `vet`, the tests,
   golangci-lint, `go-boundary` and the other operating system's `vet`. Only `rust` and `last`
   call cargo, so Cargo's lock on the build directory never crosses groups.
3. `last`, one step at a time: the other make targets, such as `swd-rust`, `doc-links` and
   `lint-planted`, and the scorecard chain.

A failure of a critical step (`cargo check`, `go build`, `ast-grep`, and in `targeted`
`rust-boundary` and `go-boundary`) stops everything: the running step of the other group is ended
with every process under it, and the rest are reported `not run`. Any other failure is collected
and the run goes on, except that the later steps of its chain are skipped: the scorecard's `rm`,
measures and `scorecard-check` are one chain. The exit status is 1 when any step failed.

The steps stay in the process group make runs `sw-checks` in, so a signal to that group, the
merge queue's SIGTERM and then SIGKILL, ends every step and its children, as it did when the
steps ran one at a time. SIGINT, SIGTERM and SIGHUP to `sw-checks` alone end each running step
by its process tree, stopped and then killed, and the run exits non-zero. `make smoke` and
`targeted` build `tools/bin/sw-checks` and `exec` it, so a SIGTERM that make passes on reaches
it; under `go run` it did not. On Linux a running step also gets SIGKILL when `sw-checks`
dies (`Pdeathsig`); its children then end only with make's group. The Mac has no `Pdeathsig`:
there a SIGKILL to `sw-checks` alone leaves its running steps, as it left the serial runner's
step. A step that exits 0 while a child it left holds its output passes after 10 s, and its line
says `a child process kept its output open`. A failed step's line and the summary give its error,
such as a command that is not on `PATH`.

A step that runs alone streams its output under `smoke: [n/N group] <command>`. A step that runs
beside the other group is buffered and printed whole when it ends, under a header such as
`smoke: [3/9 rust] failed in 4.2s: <command>`, so two steps' output never interleaves. The run
ends with `passed: N steps in T`, or with a summary that lists each failed, stopped, skipped and
not-run step with its reason and command. `PLAN=1` prints each step as
`[n/N] <group> critical|collect: <why>: <command>` and an `Order:` line that names the groups
that run at once. Every Rust test command is built by `checktier.RustTestCommand`.

### Where the time goes

`SOMEWHERE_CHECKS_TRACE=1 make smoke` prints, on standard error, the wall time in
milliseconds of each command the plan reads (`git`, `cargo metadata`, `go list`), of the plan
itself, of each preflight and of each step, with when each ended from the start of
`sw-checks`. It changes nothing that runs. What make and the build of `tools/bin/sw-checks`
take is the run's wall time less the trace's last line.

Smoke with no change on 17 November 2026, one traced run each, before phase 7 at `3bd6ad71`
(load 7) and after it (load 6.4):

| Phase | Before | After | What changed |
| --- | --- | --- | --- |
| make and the sw-checks build | 85 ms | 70 ms | `GOFMT` and `SHELL_FILES` are worked out at first use |
| The plan: git, `cargo metadata`, `go list` | 300 ms, `go list` 235 ms | 56 ms | `go list` runs only for a change under `clients/cli/` / `tools/`, beside `cargo metadata` |
| The preflights: mold, the rustc wrapper | 1 ms | 1 ms | Nothing |
| `ast-grep`, alone first | 950 ms | 153 ms | Smoke leaves out the tracked files that passed the same rules |
| `cargo check` and the Go compile, at once | 2,416 ms, all Go | 273 ms, Go | 17 commands were linked on every run; now only those a change reaches |
| The run's wall time | 3,756 ms | 553 ms | |

The ast-grep scan is about 6 s of CPU over 2,651 files and 23 MB, 4.5 s of it the Rust files,
so it is CPU-bound and slows with the host's load; the file list was never the cost.

The importer budget: smoke tests a changed Go package's direct importers too, but leaves to
`targeted` an importer whose tests took over `ImporterBudgetSeconds`, 30 s, in
`tools/internal/checktier/gotimes.json`, and says so, for example
`Go: importers over the 30 s budget, left to targeted: internal/baseinputs (116 s); SOMEWHERE_SMOKE_FULL_IMPORTERS=1 runs them in smoke`.
A changed package is tested whatever its time, and a package the table does not name counts as
within the budget. `SOMEWHERE_SMOKE_FULL_IMPORTERS=1` switches the budget off, and the plan says so:
the pre-push hook and a land, the last guards before code leaves the machine, are to set it.
`make go-test-times` writes the table from `go test -count=1 -json ./...`, runs each
package over 5 s again and keeps the better time, and records the commit and the host's load
average at the start and the end. The packages run at once, so the times are under load. The
table of 17 November 2026, at `b6c00537`, was measured at a load of 7.7 rising to 15.2 while
other agents worked; the packages over 15 s were `internal/machined` 141.9 s,
`internal/baseinputs` 116.5 s and `internal/cli` 29.9 s. A test refuses a key that is not a
package of the module.

### The pre-commit hook

`make hooks` points Git at `tools/scripts/git-hooks`, which holds this hook and the pre-push
hook. The hook formats fully staged Go files
and stages them again, then copies the index into a snapshot under
`~/.cache/somewhere/pre-commit/<key>` and checks that snapshot, so it judges what is committed.

| Check | Runs when | What it runs |
| --- | --- | --- |
| `lane` | Anything is staged in a checkout with a lane; first, and a failure stops the hook | `sw-lane check`, built from the primary checkout's `clients/cli/` / `tools/`: it refuses a staged path that another lane or the orchestrator owns, and a loosened scorecard threshold ([Lanes](README.md#lanes)). A checkout with no lane builds and runs nothing. It takes about 0.1 s warm |
| `fmt`, `vet`, `lint` | A Go file under `cli` is staged | `gofmt -l`, `go vet` and golangci-lint on the staged packages only |
| `tidy` | `clients/cli/go.mod` or `clients/cli/go.sum` is staged | `go mod tidy -diff` |
| `shell` | A `.sh` file is staged | `bash -n` and shellcheck on the staged files |
| `workflows` | A workflow is staged | actionlint on it, zizmor on all workflows |
| `rust` | A `.rs` or crate `Cargo.toml` is staged; every member when a workspace file is | `cargo fmt --check` and `cargo clippy --all-targets -D warnings` for the owning crates, in the checkout on its own target when the index equals the working tree for every Cargo input, else in the snapshot with `CARGO_TARGET_DIR` beside it (see below) |
| `typos` | Always | typos at `TYPOS_VERSION` on the staged files, with the exclusions in `_typos.toml` |
| `ast-grep` | A staged file has the extension of a language a rule names, or is a rule, a rule's test or `sgconfig.yml` | `tools/scripts/ast-grep.sh` over the snapshot, at `AST_GREP_VERSION`; skipped, with a line that says so, on a branch whose `Makefile` has no pin |
| `secrets` | Always | gitleaks on the staged changes |

`SOMEWHERE_HOOK_SKIP="lint secrets"` skips named checks; a skipped `lane` in a lane's worktree is
recorded. The project rules forbid `--no-verify`. The
hook runs no tests. Its Rust target directory held 23 GB on 15 November 2026 (`du` of
`~/.cache/somewhere/pre-commit`).

The `rust` check takes one of two paths, and prints which and why
([phase 3](gates.md), item 5):

- **In the checkout**, on the checkout's own warm `target/`, when the index equals the working
  tree for every file Cargo reads. Those inputs are the root `Cargo.toml`, `Cargo.lock`,
  `clippy.toml`, `rustfmt.toml`, the toolchain files and `.cargo/`; each workspace member's
  folder, from the staged `Cargo.toml`; and each file that an `include_str!` or
  `include_bytes!` in a staged `.rs` file names, a call over several lines included, with the
  folder that holds it, such as `docs/proposals/forge/core-platform/fixtures/`. Equal means
  none of them has an unstaged change, none is untracked, no ignored file is present under them
  and none is marked assume-unchanged or skip-worktree.
- **In the snapshot**, with its own target `<key>-cargo-target`, otherwise: a partially staged
  Rust file, a new module not yet staged, an ignored file inside a crate. The snapshot never
  shares the checkout's target: two copies of the workspace at two paths must not share one,
  since Cargo judges freshness by mtime, and a test once linked the other copy's newer library
  and passed.

An ignored file under an input sends the check to the snapshot, because Cargo could read it in
the checkout (a `mod` or an `include_str!`) while the snapshot does not have it. What remains
outside the comparison is a file that a build script or a procedural macro reads by a path the
hook cannot see; the workspace has neither today. A Cargo configuration in a parent folder,
such as the sccache wrapper in `.claude/worktrees/.cargo/config.toml`, applies to the checkout
and not to the snapshot; it changes how rustc runs, not what it checks.

On 17 November 2026, with a comment staged in `families/family-pools/src/lib.rs` on Linux, the
check took 14 s on the first run in a worktree and under 1 s after that in the checkout, and
16 s cold and 4 s warm in the snapshot. The snapshot is slower when warm because the copy gives
every file a new modification time.

### The pre-push hook

`tools/scripts/git-hooks/pre-push.sh` runs three steps in order and stops at the first that fails:

1. `red-main`. For a push to `refs/heads/main` on a GitHub remote, `main` is red when both hold:
   - the most recent completed Somewhere CI run, from a release tag or started by hand, concluded
     `failure` or `timed_out` (`cancelled` is not red);
   - the remote `main`'s current commit, the remote commit Git passes for `refs/heads/main`, is
     that run's head commit or the commit its tag points at.

   On a red `main` the hook refuses the push and prints the run's URL and age;
   `SOMEWHERE_PUSH_ONTO_RED=1` lets through the first push onto the red commit, which should fix it.
   Once the remote `main` has moved on from that commit, pushes are not blocked. If `gh` is
   missing, signed out, offline or slower than 5 seconds, the hook prints one line and goes on.
2. `smoke`. `make smoke BASE=<remote's old commit>`, with `SOMEWHERE_SMOKE_FULL_IMPORTERS=1`
   so that it also runs the tests of the slow importers smoke otherwise leaves to targeted, or for a new branch or tag the merge
   base with the remote's `main`, so smoke judges exactly the pushed commits. A tag is peeled to
   its commit, and a commit pushed under several refs is checked once.
3. The whole-tree checks smoke never selects, run at once, each reported with its time:
   `tidy-check`, `dead-code`, `skills-check`, `names-check`, `doc-links`, `workflow-lint`, `secret-scan`,
   `drift-static`, `go-boundary` (`go test ./internal/boundary/...`), `rust-boundary`,
   `config-reference` (`TestReferenceDocumentMatchesTheFieldTable`, the table in
   `docs/cli/config.md`), `registers-check` (see [The registers](#the-registers)) and
   `ast-grep`, which smoke also runs. `doc-links` needs lychee or a running Docker daemon, as `make
   doc-links` does; without either it fails.

It judges the pushed commit, not the working tree. With a clean tree whose `HEAD` is the pushed
commit, it checks the checkout, where the caches are warm. With uncommitted changes, or a pushed
commit that is not `HEAD`, it says so and checks a new detached worktree of the commit under
`~/.cache/somewhere/pre-push`. It fails unless that worktree is at the pushed commit. The
worktree builds Rust and the Go tools cold, which takes minutes, and the hook says so first. It
removes the worktree and its target folder, and deregisters it, when it ends, passed, failed or
interrupted. Commit or stash first to use the warm checkout.

The hook never prints or records a URL's user information, such as a token in
`https://x-access-token:...@github.com/...`.

Each run appends a JSON line to `~/.local/state/somewhere/dev-loop/pre-push.jsonl`: the date,
`pass` or the failed step and checks, the seconds taken, the remote and the refs.
`SOMEWHERE_HOOK_SKIP` names steps or checks to skip, as in the pre-commit hook. A push with no change
took 15 s warm on Linux on 17 November 2026; `dead-code` (12 s) and `secret-scan` (13 s) set the
time.

### The local merge queue

`make land BRANCH=<branch>` lands a branch on the local `main`. It never pushes. Whatever
worktree make runs in, it builds the command, `tools/cmd/sw-land`, from the primary checkout's
`clients/cli/` / `tools/` into `forge/bin` of the common git directory, so a lane's edited copy cannot move `main`.
The command does these steps:

1. It takes the branch's lock, `forge/branch-locks/<branch>.lock`, which a land and a check hold
   for all their work on the branch. Then it takes an exclusive `flock` on `forge/land.lock` in
   the common git directory, which every worktree sees, and records how long it waited.
2. It finds the branch's worktree. It refuses `main`, a branch that no worktree has checked out
   and a worktree with changes or untracked files.
3. In that worktree it drops a tip commit that an earlier land made: one with the trailer
   `Somewhere-Generated: registers` that changes only the two register indexes,
   `findings.md` and `implementation-log.md` in `docs/proposals/forge/core-platform/`. A tip
   with the trailer that changes any other file stops the land. Then it rebases the branch on
   the local `main`.
4. If the tree has `tools/cmd/sw-register`, it runs `sw-register generate` and commits the
   two indexes, and only them, with that trailer. Then, when the worktree's `sw-lane` file
   names a lane other than `orchestrator`, it runs `sw-lane check -C <worktree> --range
   main..<head> --lane <lane> --json` from the primary checkout's `clients/cli/` / `tools/`. A merge or a
   cherry-pick skips the pre-commit hook, so the land is where a lane's paths are checked without
   a way round. Exit 1 refuses exactly the paths the JSON lists; a path that an `exception` or
   `claim` record for the branch in `forge/lane-exceptions.jsonl` names passes, and the rest
   stop the land as `lane-refused`. A loosened threshold is never excepted. Any other exit, a
   run that prints no verdict, and a primary checkout without `tools/cmd/sw-lane` stop the land
   as `lane-error`. Both restore the branch, and the record lists the branch's exception
   records.
5. It runs `make smoke BASE=main`, or `targeted` with `TIER=targeted`. A pass at the same
   head commit at that tier or a higher one, in `forge/passes.jsonl`, stands for the run.
6. It fast-forwards `main`: with a merge in the checkout that has `main` checked out, or by
   moving the ref when no checkout has it. If `main` moved after the rebase, it starts again from
   step 3 once.
7. It appends a line to `forge/lands.jsonl`.
8. It releases both locks and runs `make worktree-prune`'s prune with its default
   budgets ([agent worktrees](README.md#agent-worktrees)), unless `SOMEWHERE_LAND_PRUNE=0`. It
   prints one line of what the prune freed, or nothing. A prune that fails prints
   `land: prune: <error>` and leaves the land landed. On this Linux host on 25 November 2026,
   with a 19 GiB primary target, a 6.7 GiB Go build cache and five agent worktrees, a dry run
   took 0.6 to 2.5 s with a warm file cache and 26 s with a cold one. `land-check` does not prune.
9. It builds the new `main`'s prebuilt harness into
   [the harness cache](#the-harness-cache), unless the cache already has its binary key or
   `--no-harness` was given, runs `swd`'s harness tests unless the key records a pass of the
   tests key, and appends a second line, with result `harness`, holding the binary key, the
   build's result, the tests key, whether the tests ran, and the time. The land's own line is written first, so a kill during a
   long build loses no land. A build that fails leaves the land landed: the second line's
   `detail` says why, and the queue prints it.

Before it records a pass, before it moves `main` and before it resets the branch, the queue
checks that the branch's tip is the one it made and the worktree is clean. If not, it leaves
the branch as it is, prints both tips, and records `changed-during-check` with what changed.

A rebase conflict, a failed check, a change in the `main` checkout that the fast-forward would
overwrite, SIGINT, SIGTERM and SIGHUP all stop the land. git runs in a process group of its own,
so a Ctrl-C reaches only the queue. The land stops the check's whole process group, resets the
branch to its first tip and prints the rebased tip. A killed land leaves
`forge/land-in-progress.json` with its check's process group. The next land ends that group,
restores the branch if it is still as the killed land left it, and records `recovered`.
`make land-check BRANCH=<branch>` does steps 2 to 5 under the branch's lock only, and
leaves the branch rebased when the checks pass. A line of `passes.jsonl` or `lands.jsonl` that
does not parse is skipped with a warning.

In a worktree with a `sw-lane` file in its git directory, `smoke` and `targeted` without
`BASE` measure the change from the local `main`. `make dev-loop-measures` reads
`lands.jsonl` for two lines. `devloop.parallel.agents` is the number of worktrees that landed at
least one commit in the 24 hours to the measured commit, and never less than 1.
`devloop.parallel.faults` counts, in the same hours, the lands that waited over a minute for the
lock, the recoveries that could not restore a branch and the `changed-during-check` records. Its
limit is 0.

### CI workflows and jobs

Every job runs on one of two self-hosted runners: `somewhere-linux` (X64) and
`somewhere-macos` (ARM64). Each runner takes one job at a time, so jobs on one runner run in
series. The Linux runner's service runs with `CPUQuota=400%`, `CPUWeight=20` and `Nice=10`
(F174). `TMPDIR` is `/var/tmp` for Somewhere CI because `/tmp` is a 30 GiB RAM disk, below the
runtime's 64 GiB headroom. A job without `timeout-minutes` has GitHub's default of 360 minutes.

**Somewhere CI** (`somewhere-ci.yml`). Since 17 November 2026 it runs only on a release tag (`v1.2.3`) or
when started by hand, with no path filter. A tag push has no base commit, and a run by hand has
none either, so every job runs. A newer run on the same ref cancels the older one. When there is
a base, the `changes` job runs `go run ./cmd/sw-checks targeted --plan --base "$BASE"
--outputs "$GITHUB_OUTPUT"`, the classifier of the local tiers (`checktier.ChooseCI`). It writes
`code=false` when every changed path is under `docs` or is a Markdown file, except the embedded
assets and the kernel fixtures; then only `documentation` runs. It writes `mac=false` only when
the change is documents alone or is confined to Rust crates with no code for macOS. The crates
with such code are the client core and the crates it builds from, and `swd`,
`sw-extensions`, `sw-family-accounts` and `sw-provider-apple`; a test holds the list to
the sources that name `target_os = "macos"`. Every other change sets `mac=true`: any Go code,
since Go branches on `runtime.GOOS` beyond its `_darwin.go` files and the Mac leg's race tests,
installer test, `build-all` and signing check covered every Go change before; `clients/`, the
contract, the workflow, `clients/cli/pkg/assets`, and the workspace files. `mac-app` and the Mac leg
of `test` run only when it is true. If `test (macos)` or `mac-app` is a required status check, a
skipped job never reports and the check waits; only the owner can see that in the repository's
settings. Until 15 November 2026 a path list started the
run, and it named neither `crates/`, `Cargo.toml`, `Cargo.lock`, `boundary.toml`, `deny.toml`
nor `fuzz/`, so a push that changed only the Rust workspace started no CI run. The list was a
second classifier that disagreed with the `changes` job, so it was removed rather than extended.

| Job | Runner | Timeout | Runs | When |
| --- | --- | --- | --- | --- |
| `quick` | Linux | 10 min | `make quick` | Manual dispatch with suite Quick |
| `changes` | Linux | 360 min | `sw-checks targeted --plan --outputs`, as above; `code=true` and `mac=true` with no base | Every automatic run |
| `documentation` | Linux | 360 min | `make doc-links spellcheck` | Documents only |
| `test` (matrix: Linux and Mac) | Both | 360 min | `gofmt -l`, `go test -race -timeout 20m ./...`, `test-installer`, `go vet`, `build-cross`, `cli-smoke`; the Mac signs `forge` and builds again; Linux runs the native binary. `swd-dist`, the release build with link-time optimisation (27 to 41 minutes on the Mac), runs only for a release tag or when the run is started with `release_build`, since 19 November 2026. `fail-fast: false` | Code changed; the Mac leg only when `mac` is true |
| `database-rollback` | Linux | 360 min | Unpacks the PostgreSQL server package and asserts `TestFailedCopyPreservesLocalRows` ran and passed | Code changed |
| `rust` | Linux | 60 min | `make rust`, `make contract-check` (since 15 November 2026), `make compat-check`, then `make swd-rust` | Code changed |
| `client-core` | Linux | 20 min | `make client-core` | Code changed |
| `guestd-rust` | Linux | 20 min | `make guestd-rust` | Code changed |
| `scorecard` | Linux | 50 min | `wait-quiet-host.sh` (load below 5, at most 20 min), `p7-quick`, `eval-quick`, `scorecard-check`, `statecharts`; keeps the scorecard as an artefact | Code changed |
| `lint` | Linux | 360 min | `lint`, `tidy-check`, `vulncheck`, `workflow-audit`, `image-lint`, `dead-code`, `skills-check`, `names-check`, `doc-links`, `spellcheck`, `workflow-lint shell-syntax shellcheck secret-scan`, `env-drift-audit/check-static.sh` | Code changed |

**Somewhere scorecard** (`sw-scorecard.yml`), daily at 02:00 UTC and on dispatch: `full` runs
`make p7` and `scorecard-check` (120 min); `eval-model` runs `eval-quick` with a model hook
only when the repository variable `SOMEWHERE_EVAL_HOOK` is set (120 min). **Somewhere fuzz**
(`somewhere-fuzz.yml`), Mondays at 08:00: `make fuzz` with 2 min a target; its `mutants` job has no schedule and runs `make mutants-kernel` with 2 jobs only when started by hand with the input `mutants` (720 min). **Somewhere vulnerability
scan** (`somewhere-vulncheck.yml`), Mondays at 07:00: `make vulncheck`. **Somewhere Release**
(`somewhere-release.yml`), on a version tag: its `verify` job runs `fmt tidy-check test-race vet lint
workflow-lint workflow-audit shell-syntax shellcheck secret-scan vulncheck`, then builds, signs and
publishes. It runs neither `rust` nor `swd-rust`.

## How the heavy gates work

### The crash sweep

`testing/scenario` runs the scenario files `scenario-s1.yaml` to `scenario-s24.yaml` under
`docs/proposals/forge/core-platform/fixtures`: 23 files, since S5 has none. Each file sets up a
world of one or more daemons over the fake providers, a manual clock and seeded randomness, and
lists steps with their expectations.

1. A counting run records the signature of every journal boundary: daemon, capability, Intent key
   and entry kind.
2. For each distinct signature, the scenario runs again. The daemon dies at the first boundary
   with that signature, at the end of the transaction that committed it. Signatures of one
   transaction share a kill point.
3. The world starts the daemon again at its next epoch, as systemd restarts a failed `swd`. A
   client action that the kill interrupted is sent again with the same key.
4. Every invariant is checked after every step and at rest. Step expectations are not checked,
   because a kill can make a planned fault inapplicable.

Each file is a test of its own in `testing/scenario/tests/sweep.rs`, `sweep_file_s1` to
`sweep_file_s9`, made by a macro over the list of swept files, so the runner spreads the files
over the cores. `every_fixture_file_has_its_sweep_test` holds the list to the files on disk, so a
new file cannot be left unswept. Each file's test holds its file to no failure and writes its
counts to the folder `SOMEWHERE_SWEEP_REPORTS` names. The ignored `sweep_total` reads the reports
after the file tests: it fails on a file with no report, a file that fails without a kill, a
failure at any kill and a count below the floor, and writes `quality.sweep.boundaries` and
`quality.sweep.failures`. `rust-sweep` runs the file tests, then `sweep_total`, which runs even
when a file failed. A whole sweep in `targeted`, for a change that reaches every file or a path
the map cannot place, does the same as one chain in the `last` group: it empties
`target/sweep-reports`, runs the file tests with `SOMEWHERE_SWEEP_REPORTS` naming it, and runs
`sweep_total`, which holds the floor and the files but writes no scorecard line. For a change
that reaches some files, `targeted` runs only their file tests, by name: a partial sweep is held
to no failure, not to the floor, and writes nothing to the scorecard. On 17 November 2026 the split gave the same boundaries, kill points, passed and
unrun counts for each of the 22 files as the single test before it, and the same scorecard
values; a planted lost worker in S2 alone failed `sweep_file_s2` and `sweep_total`.

The sweep also kills between each reconcilable write's answer and its receipt. It checks that each
acknowledged root Intent is still held, and that each checkpoint export reported written still
verifies. The fake providers do not key writes by attempt, so one effect per Operation is the
kernel's own doing. On 15 November 2026 the sweep covers 1,186 distinct boundaries in 451 kill
points with 0 failures (implementation log, every entry from 14 November). The floor in
`thresholds.json` is 1,186 and may only grow.

### The Rust test runner

`rust-test`, `rust-sweep`, `smoke` and `targeted` run the Rust tests under cargo-nextest at the
version `NEXTEST_VERSION` pins in `Makefile` (0.9.152) or newer, each test in a process of
its own. `tools/scripts/rust-test.sh` takes cargo test's arguments and runs them so; every Rust
test run of `rust-test`, `smoke` and `targeted` goes through it (`RustTestCommand` in
`tools/internal/checktier`).
`tools/scripts/nextest.sh` checks the version and names the install command. On Linux, without
sudo, the prebuilt release goes into `~/.cargo/bin`:

```sh
curl -LsSf https://get.nexte.st/0.9.152/linux | tar zxf - -C "${CARGO_HOME:-$HOME/.cargo}/bin"
```

The release's SHA-256 is in its `.sha256` asset on GitHub; for `x86_64-unknown-linux-gnu` it is
`d039b43c3e0958441b6ad0a39c8884d018b3d2e8fb9928f209074b1100b5e17a`, which the copy installed on
the Linux host on 17 November 2026 matched. `cargo install --locked cargo-nextest
--version 0.9.152` builds the same from source. Without the pinned nextest both targets fall
back to `cargo test` and print a line that says so: one process for each test binary, no timeout
and no flaky check. The Mac and CI have not run under nextest yet.

Scoped `swd-rust` runs include the successful provision and cancelled-create-with-undo tests.
Together they produced journals for all seven TicketFlow rules in 0.43 seconds on Linux.
The statechart check reads those journals on each run.

Before an unfiltered suite that includes `swd`'s `w4_external_org_pack` test, the runner
starts a transient systemd user scope with `true`. This applies to smoke, targeted and
`make rust-test`, including the Cargo fallback. The probe took about 0.09 s per invocation
over ten runs on Linux. When `XDG_RUNTIME_DIR` is empty or unset, the probe tries
`/run/user/$(id -u)`. On Linux the runner exports that directory to its child processes
when its user bus socket exists. Direct and filtered Wave 4 runs probe at the start of the proof.
On a runner intentionally lacking user scopes, `SOMEWHERE_ALLOW_NO_SYSTEMD_SCOPE=1`
allows the synthetic proof to skip. An explicit `SOMEWHERE_EXTERNAL_PACK_DIR` requires a working scope.

`.config/nextest.toml` sets, in the default profile:

- `retries = 1` and `flaky-result = "fail"`: a test that passes only on its retry fails the
  run and is reported `FLKY-FL`. A retry shows a flake; it never hides one.
- `slow-timeout = { period = "60s", terminate-after = 3, grace-period = "5s" }`: a test is
  reported slow each minute and killed after three.
- `fail-fast = false`, and a JUnit report at `target/nextest/<profile>/junit.xml`.
- For the sweep, power-loss and property binaries and `sw-power-loss`: no retry, since they
  are deterministic, and a 180 s period killed after five.
- The test group `harness`, at most four at once, for `swd` and the client fixtures, which
  start daemons and sockets.

`smoke` and `targeted` set `NEXTEST_PROFILE` to the tier on every Rust test step: the `smoke`
profile stops at the first failure, and the `targeted` profile runs everything, with its own
report, which `dev-loop-measures` also runs under. Both inherit the default's settings,
overrides and groups.

What nextest does not run, the script runs under `cargo test` beside it:

- The doctests of each selected library listed in `DOCTEST_CRATES` (`sw-digest`, `sw-kernel`,
  `sw-kernel-types`, `sw-sdk`, `sw-store`, `sw-verb`), unless the run names its targets
  with `--test`, `--lib`, `--bins` or `--tests`; `--doc` alone runs the doctests alone. Crates with
  no doctests skip the `cargo test --doc` pass altogether, and
  `TestTheRustTestScriptNamesEveryDoctestCrate` in `tools/internal/checktier` holds `DOCTEST_CRATES`
  to every library crate that contains a doctest. Runs restricted to `--lib` or `--bins` also skip
  nextest's binary listing passes.
- The test binaries with `harness = false`, whose own `main` lists no test to nextest:
  `sw-extensions`' `security` and `provider`, the K2 security rows, whenever the selection
  reaches them. Their planted rerun names only them and runs under `cargo test` alone. The
  script's `HARNESS_LESS` names them, and `TestTheRustTestScriptNamesEveryHarnessLessBinary` in
  `tools/internal/checktier` holds it to every `[[test]]` with `harness = false` in the workspace.

Any other test binary that lists no test fails the run, unless the script's `FEATURE_GATED` names
it: the sweep and power-loss files compile only with `faults`. With no test-name filter, a
selected crate with no test passes (`--no-tests=pass`); a filter that matches nothing fails. The
script takes `-p`, `--package`, `--exclude`, `--features` and `-F` in their spaced, `=` and
joined forms, `--workspace` or `--all`, `--test`, `--lib`, `--bins`, `--tests`, `--doc`,
`--all-features`, `--no-default-features`, `--locked`, `--offline`, `--frozen` and `--release`,
passes the feature and resolution flags to every run, and refuses any other argument.
`tools/scripts/rust-test_test.sh`, under `make test-installer`, holds it to this with a fake
`cargo`. The other planted reruns keep their features under nextest.

Proved on 17 November 2026 in a scratch crate outside the repository, with this file less its
two overrides, whose filters name this workspace's packages: a test that failed once and then
passed ended the run `FLKY-FL 2/2 ... flaky_once` and `error: test run failed`, exit 100; a test
that never ends was `TRMNTG` and `TMT` at 180 s, retried once and timed out again, exit 100
after 360 s. Three runs of the whole workspace under nextest passed all 865 tests with no flake
in 50, 58 and 51 s; nothing needed a test group or a serial run beyond the `harness` group. The
statics a test sets, in `sw_store::faults`, `core/kernel/tests/kernel/schedule.rs` and
`daemon/extensions/tests/provider.rs`, become one per test under nextest, and no test reads
another's.

### The weekly mutants report

`make mutants-kernel` runs cargo-mutants over `sw-kernel` alone (development loop
plan, phase 6 item 8). A mutant is one small change to the code, such as `==` made `!=` or a
function made to return `true`. A mutant that every kernel test passes with is missed: the
tests cannot fail the check it changed. Phase 7 reads the list of those to find the tests that
carry weight.

- **Pin.** `MUTANTS_VERSION` is 27.1.0, released on 2 June 2026, the newest release and more
  than five months old on 17 November 2026; it needs Rust 1.88, below the workspace's 1.100. The
  target checks `cargo mutants --version` and runs `cargo install --locked cargo-mutants
  --version 27.1.0` when it differs. The release has no checksums beside its binaries, so it
  builds from source, about 80 s.
- **Configuration.** `.config/mutants.toml`, passed with `--config`, holds the test tool
  (cargo-nextest, so no doctest runs), the `faults` feature, `--retries 0 --fail-fast` for the
  tests, capped lints, and a timeout of three times the baseline test run, at least 120 s. It
  excludes `faults.rs` and `fuzz.rs`, `Debug` and `Display` impls, and the three faults seams
  the sweep calls (`Core::boundaries`, `Kernel::lose_worker`, `Kernel::exhaust_budget`), each
  with its reason. cargo-mutants already leaves out `#[cfg(test)]` code. That leaves 3,225
  mutants of 3,311.
- **The copies.** `gitignore = true` makes cargo-mutants leave out what `.gitignore` names
  when it copies the tree. Version 27.1.0 has it off by default and leaves out only the
  top-level `target/`, so a run from the primary checkout copied every agent worktree under
  `.claude/worktrees` with its `target/`, tens of GB a job, and failed when a file there
  changed during the copy. In a test of a small crate with a nested worktree holding a 200 MB
  `target/`, the copy fell from 200,000,396 bytes to 198. cargo-mutants passes its own
  `RUSTFLAGS` (`--cap-lints`), which replaces the mold flag of `.cargo/config.toml`, so the
  target passes `MUTANTS_RUSTFLAGS`, the same flag, on Linux x86_64, and stops with the install
  command when no `ld.mold` is on `PATH`. A test of `tools/internal/checktier` holds the two flags
  the same. A `mutants` profile with `debug = "none"`, which the cargo-mutants documentation
  suggests, measured no faster and is not used.
- **Cost.** Each mutant builds in a copy of the tree under `target/mutants`, never the RAM disk.
  On 17 November 2026, at load 8, a trial of 81 mutants (`--shard 1/40 --sharding round-robin`)
  took 374 s with 4 jobs: 30 s of baseline, then about 17 s for each mutant in its job. The whole
  crate is about 3.8 hours at 4 jobs. The copies peaked at 3.3 GB and are removed at the end.
  Later that day, the same shard of 82 mutants, in clones of the tree back to back at load 17 to
  31, took 337 s with GNU ld (843 s of builds and 400 s of tests, summed over the mutants), and
  238 and 254 s with mold (540 and 606 s of builds); every run caught 40, missed 26 and found
  16 unviable. The four slowest builds are each job's first, cold, build in its copy.
- **The report.** `sw-dev-loop mutants` reads `mutants.out/outcomes.json`. It refuses a run
  with no end time, a failed or skipped baseline, a mutant of another crate, or counts that differ
  from the outcomes. The missed share is the missed mutants over those a test judged: caught,
  missed and timed out. The trial's figures were 43 caught, 22 missed, 16 unviable and no
  timeout, a missed share of 33.8%. No whole run has finished, so `thresholds.json` has no
  `mutants` line; the first whole run sets the missed count's ceiling.
- **When.** On demand only, until the owner says a schedule may run it: no schedule, tier,
  hook, `pre-push` or push workflow runs it. In CI: the `mutants` input of Somewhere fuzz. By hand: `make mutants-kernel`, or
  `make mutants-kernel MUTANTS_ARGS='--shard 1/40 --sharding round-robin'` for a trial.
- **A branch's lines.** `make mutants-diff` writes `git diff` of `core/kernel` from the
  merge base with `MUTANTS_DIFF_BASE` (`main`) to the working tree, and runs `mutants-kernel`
  with `--in-diff` over it: only the mutants in changed lines. It is a trial, under
  `mutants-trial`, with its own `tools/bin/mutants-diff-scorecard.jsonl` and
  `tools/bin/mutants-diff-missed.txt`. With no kernel change, or a change that reaches no mutant,
  it says so and exits 0 without a build. On demand only, as above. A scratch branch that
  rewrote one arm of `InstallCheck::opening` gave 2 mutants, both missed, in 56 s.

The plan's trials of `shuttle` on the driver and of Quint for new models are not tried yet.
Neither has a target, a configuration or a measured result.

### The power-loss sweep and power cuts

`testing/power-loss` is a test-only SQLite VFS. It passes every call to the platform's VFS and
records each write, truncate and sync on the database, WAL and journal files under an enrolled
folder. At a power loss it puts the files back to what stable storage could hold: every change
since the file's last sync is lost, or a seeded subset survives. It also models the folder entries
and the export tree. It does not model a torn write inside one `xWrite` or a sync that fails or
lies (F157). The boundary check keeps it out of `swd`.

`testing/scenario/tests/storage_loss.rs` runs the crash sweep's kill points with each kill also a
power loss (1,186 boundaries), then cuts the power inside commits and checkpoints before chosen
store writes and syncs (1,371 cut points of 15,640 store calls on 15 November 2026, floor 1,371),
with reordered writes over three files, and between an export's file writes (floor 18). It is a
separate test binary, because the VFS becomes the process's default once installed. It is
not split by file as the crash sweep is: it is already six tests, whose
floors are sums over the files, and its file is at the size the ratchet in `boundary.toml`
allows.

### The planted-bug checks

A gate that cannot fail proves nothing. Each heavy gate runs again against a build with a known bug
and must fail on it.

| Planted bug | Where | Must fail |
| --- | --- | --- |
| A lost worker left unfenced | `invariants/planted.rs` over S2 | `effects_in_flight_hold_busy_claims`, at the busy rule and at the world's check of a resumed run |
| A rerun without its lookup | `sweep.rs` | The crash sweep |
| The ownership bugs of O4 | `sweep.rs` over S16 | S16 without a kill, naming the broken invariant; the whole sweep for an owner released on an unknown outcome, in its run without a kill and at a kill |
| Full commits under `synchronous=NORMAL` | `storage_loss.rs` | The power-loss sweep, on `acknowledged_record_survives`. The crash sweep must pass |
| An export that skips its capture's sync (F161) | `storage_loss.rs` over S23 | Both power-loss sweeps and the export cuts. The crash sweep must pass |
| A start that skips the executable's digest; a process run outside its box | `sw-extensions` `planted` | The security and provider tests (K2) |
| A decision that skips the epoch check; a broker that forwards a guest's own credential | `sw-family-access`, `sw-broker` `planted` | The copy and refusal rows (D2) |
| A pool reset that skips the revoke of the member's grants | `sw-family-pools` `planted` | The reset row (D3) |

### The invariants

`testing/scenario/src/invariants.rs` checks thirteen invariants on every daemon after every step and
at rest: `one_operation_per`, `intent_entry_before_effect_begun`,
`result_entry_before_published`, `no_effect_begun_after`, `exclusive_lease_single_holder`,
`every_wait_subject_indexed`, `view_coverage_never_folds`, `provider_effects_equal_receipts`,
`compaction_preserves_records`, `effects_in_flight_hold_busy_claims`,
`no_second_effect_without_absence`, `accepted_work_has_one_owner` and
`unknown_retains_ownership`. The ones about effects read the fake provider's truth ledger, not the
kernel's receipts alone. The sweeps add `acknowledged_record_survives`,
`a_key_is_answered_with_one_operation` and `export_reported_done_verifies`.

### The Go gates against swd

`tools/internal/gates` (51 files, 18,501 lines on 18 November 2026) starts `swd-harness` as a subprocess with `HOME`
set to a new temporary folder, waits for `GET /v1/daemon`, and drives it only through the contract
socket, the CLI's own root command and the control socket. `Pair` starts two harnesses on a fake
tailnet. The optimised `swd`, built with the gates profile or, at a cut, the shipped dist
profile ([the harness cache](#the-harness-cache)), serves only the tests of `--version`,
`--check-store`, `--print-registry` and the CLI's install check; each names the profile
([the gates profile](#the-gates-profile)).

- A test whose binary variable (`SOMEWHERE_SWD_HARNESS` and the rest) is unset is skipped. With
  `SOMEWHERE_GATES_REQUIRED=1` it fails instead, so a gate cannot pass by skipping. Every `make` target
  that runs this package sets it.
- With `SOMEWHERE_GATES_STORES` set, each harness's store is kept in that folder when its test ends.
  `swd-rust` then runs the statechart rules over every journal kept there.
- Each harness's home is under `$TMPDIR`, named `fg…`. The live gates and the P7 rigs use the same
  launcher.

### swd's daemon-wiring rows

A claim that a flag, a configuration key or a route reaches the code behind it is a Rust row,
not a Go gate ([test ownership](test-ownership.md); phase 7, item G of the
[development loop plan](gates.md)).
The rows are `swd`'s integration test `harness`, `daemon/swd/tests/harness`, which only
the `harness` feature compiles: `cargo test -p swd --features harness --test harness`. Cargo
builds `swd` and `swd-harness` from the same source for it and names them in
`CARGO_BIN_EXE_*`, so no variable selects a binary and none can be stale. The crate
`testing/harness` (`sw-harness`) lays out the home and the flags and holds the client, which
goes through `sw-client-core`.

- Each row starts its daemon in a new home under `/tmp`, named `fh…`, whatever `TMPDIR` says,
  so no socket's path passes 103 bytes, with `--foreground`, `--socket`, `--store`, `--config`
  and `--control`. The start waits for the line `swd-harness: ready` on standard error,
  which the daemon writes once its store is open and its contract socket bound, then for its
  answer to `GET /v1/daemon`, which it gives only once its control socket is bound too, and for
  the control socket to accept. There is no poll and no sleep. A start may set a soft limit on
  open files (`Config::open_files`, by `setrlimit` between fork and exec). An unattended restart
  (`restart_unattended`) starts the same store at another manual clock, as the init system
  does after a crash, and connects to neither socket: it waits for the ready line, then for a
  line of the log, which `tail -f` reads as the kernel reports each write.
- Every wait is bounded, 60 s by default: a start, an exit after a give-way or a signal, a death
  after SIGKILL, a run of `swd` to its end, a log line after an unattended restart, and an
  Operation's settling or a View's change,
  followed on the daemon's event stream, where a watchdog ends the stream because its 15 s
  keep-alives would keep it open. A bound that runs out kills the process group and fails the
  row, naming what did not happen and, for an Operation, its last entry. The bounds are
  `recv_timeout`, `poll` and read timeouts, so no row sleeps or reads the clock.
- The daemon leads its own process group, which every kill reaches. Drop kills it, a panicking
  row's too, and removes its home. On Linux the kernel also sends it SIGKILL when the test
  thread that started it dies (`PR_SET_PDEATHSIG`), so a `kill -9` of the test leaves no
  daemon, only its home under `/tmp`. macOS has no such signal and the daemon watches no pipe
  from its parent: there a killed test leaves its daemon running.
- Smoke runs the rows for a change to `swd` or `sw-harness`; `swd-rust` runs them in
  targeted, as part of `swd`'s harness tests, and the tests key covers `sw-harness` as a
  development dependency of `swd`; the binary key does not, so a change to a row or to the
  harness crate runs the rows again against the cached binaries. `swd-rust-gates` runs the `--check-store` row again
  with `SOMEWHERE_SWD_BINARY`, so it judges the optimised `swd` as the deleted Go gate did.

| Row | Moved from |
| --- | --- |
| `a_configuration_key_another_build_wrote_is_skipped_and_named_in_the_log`, `a_hand_edited_unknown_configuration_key_stops_the_start_naming_it` | `TestForgedRustNamesAnUnknownConfigurationKey` |
| `the_installers_give_way_through_the_socket_exits_cleanly_and_the_next_start_resumes_the_store` | `TestForgedRustGivesWayThroughTheSocket` |
| `an_entry_a_newer_build_wrote_refuses_its_operation_and_the_daemon_carries_on`, `check_store_refuses_a_store_holding_an_entry_this_build_cannot_read` | `TestForgedRustRefusesAnUnknownEntryAndCarriesOn` |
| `an_instances_placement_capacity_reaches_the_providers_view_and_the_plan`, `two_applies_raced_through_the_mcp_export_admit_once_and_only_at_the_owner` | `TestTwoAppliesForOneCapacityAdmitOnlyOnce`, with the compute family's tests |
| `an_edit_by_a_bare_machine_name_steps_the_workspace_the_machines_view_names` | `TestTwoDelegatedRunsEditOneCheckoutInTurnUnderLeases`, with the workspace family's tests |
| `the_retired_routes_answer_not_found`, `a_second_start_on_a_held_store_is_refused_store_locked`, and the give-way row's removed socket and epoch-2 cursor | `TestForgedServesTheMachinesAndWakesByIntent`, its route, store-lock and give-way parts; the rest stays a gate |
| `a_daemon_started_at_a_low_file_limit_raises_it_and_serves_past_it` | `TestForgedRustTellsAStalledFollowerToResnapshot`, whose resnapshots the transport's `streams.rs` proves |
| `a_killed_daemon_serves_its_overdue_wait_once_with_no_client_connected` | `TestAKilledDaemonServesItsOverdueWaitOnceWithNoClientConnected` |
| `machines_idle_timeout_reaches_the_sweep_that_stops_an_idle_machine` | `TestTheIdleSweepStopsAnIdleMachineThroughAnOrdinaryStopChild` |

Twenty rows, the harness's seven lifecycle rows among them, take about 3 s once built.
On 18 November 2026, 200 nextest iterations (3,600 runs) at a load of 23 to 43 and 50 runs
under `cargo test` passed every row. A smoke after a one-line change to `testing/harness` took 26 s while it built the
binaries, then 6 and 7 s.

### The harness cache

The interface and provider lanes do not build the daemon (phase 4, item 7 of the
[development loop plan](gates.md)).
`swd-rust` takes its four binaries from a cache under `~/.cache/somewhere/harness/`
(`SOMEWHERE_HARNESS_CACHE` moves it), one folder for each binary key. Two keys split what is
built from what is tested, so a change to a test runs the tests again against the cached
binaries and builds none:

- **The binary key** is the SHA-256 of the binaries' inputs:
  - the git id of each entry of each crate folder that `swd`, `sw-kind-docker` and
    `sw-broker` build from, but its `tests` folder, found from `cargo metadata`: the normal
    and build dependencies of the three packages, every optional one among them, followed to
    the end, and no development dependency, since `cargo build --bin` builds none. On 18
    November 2026 that was 27 of the 35 workspace crates;
  - the blob ids of the root `Cargo.toml`, `Cargo.lock`, a toolchain file and
    `.cargo/dist.toml`, which the dist build passes with `--config`;
  - the settings of every Cargo configuration file cargo reads: `.cargo/config.toml` and
    `.cargo/config` in the checkout and each folder above it, and in `CARGO_HOME`. A setting is
    keyed by its table, not by where its file is. Settings that do not change what a build makes
    are left out: the `alias`, `term`, `net`, `http`, `registries`, `registry`, `source`,
    `cargo-new`, `credential-alias` and `doc` tables, and `[build]` `rustc-wrapper`, `jobs` and
    `target-dir`, and the `SCCACHE_` settings in `[env]`, so the `sccache` wrapper and its
    settings, which `make sccache-setup` puts in the user's configuration, keep the key.
    `[build]` `rustflags`, `[target]`, `[profile]` and the rest of `[env]` are keyed, the mold
    flag of the committed `.cargo/config.toml` among them. A file whose keyed settings equal
    those of the file kept just before it is keyed once: an agent worktree reads the committed
    file in its checkout and again in the primary checkout above it, and before 17 November
    2026 that, with the worktrees' own `SCCACHE_` settings, gave every worktree a key that no
    build after a land had stored. Only a whole identical neighbour collapses: two files that
    differ in a line, or the order mold, `bfd`, mold, stay whole in the key. Cargo's own resolved
    view, `cargo config get`, is unstable on Rust 1.100;
  - `rustc -vV`, `cargo -V`, the C compiler's `--version` (`$CC`, else `cc`), which builds
    `aws-lc-sys`, `ring` and `libsqlite3-sys`, and `mold --version`, or `none`, since mold links
    the debug binaries;
  - the variables that change the output: any `*RUSTFLAGS*`, `CARGO_ENCODED_*`,
    `CARGO_PROFILE_*`, `CARGO_BUILD_*` and `CARGO_TARGET_*` but the job count, the target folder
    and the wrapper; `CC`, `CXX`, `AR`, `CFLAGS`, `CXXFLAGS`, `CPPFLAGS`, `LDFLAGS` and
    `CRATE_CC_NO_DEFAULTS`, bare, with a target suffix or a `TARGET_` or `HOST_` prefix;
    `AWS_LC_SYS_*`, `LIBSQLITE3_*`, `SQLITE_*`, `RING_*` and `SOURCE_DATE_EPOCH`;
  - the optimised `swd`'s profile, `gates` or `dist` (below), and each binary's cargo
    command: package, binary, profile, features, and `--config .cargo/dist.toml` for a dist
    `swd`, which keeps the shipped default linker. A key of one profile never serves the
    other, and a `key.json` that names another profile fails its check.

  A test of `tools/internal/landqueue` adds a file to the `src` and the `tests` folder of each
  workspace crate in turn and checks the binary key against an independent walk of `cargo
  metadata`'s resolve: it moves for a source exactly when the crate is in the binaries'
  closure, and never for a test. Feature unification cannot reach the binaries through a
  development dependency: on 18 November 2026 a cold build without sccache of a commit that
  changed only a harness row gave the four binaries the cache held for the commit before it,
  byte for byte, and a family source line and a `Cargo.lock` bump each gave the cache's build
  and a build in another target folder the same four SHA-256s.
- **The tests key** is the SHA-256 of the binary key, the tests' cargo command, the tree id of
  each crate folder the tests build from, whole (the binaries' closure with each crate's
  development dependencies, `sw-harness` and `sw-power-loss` among them), and the tree id
  of each top-level folder that holds one of those crates (`core`, `daemon`, `families`,
  `providers`, `sdk`, `testing`), because `swd`'s tests read every crate's sources there: the
  `next_actions` test scans each crate's `src` in those folders, `testing/conform` among them, and
  two tests read files under `providers/compute/`. A change to the binaries moves both keys. The Go
  gates, the evaluation's harness tests, the statechart rules and the client fixtures are in
  neither key: `swd-rust` runs them every time.

  The build stamp's variables, `SOMEWHERE_VERSION`, `SOMEWHERE_COMMIT` and `SOMEWHERE_BUILD_DATE`, are
  unset for every build, and the optimised `swd`'s are set from the key, so a shell's values never
  reach a cached binary. `CARGO_BUILD_TARGET`, or `[build] target` in a configuration, refuses the
  cache with a message: its binaries are not where the cache copies them from.
- **The working tree's keys** are computed through a copy of the index that keeps the index's
  modification time, then refreshed with `git update-index --really-refresh`. Git reads a file
  changed in the second the index was written as "racily clean" and compares its content; a copy
  with a new time would read a same-size edit made in that second as unchanged.
- **A hit** of the binary key builds no binary. `swd`'s harness tests then run in the
  checkout unless the key's folder records a pass of the checkout's tests key; a pass is
  recorded when the checkout has no uncommitted change to what the tests key covers and the
  key is the same after the run. `sw-land harness -- COMMAND` then runs the gates with the
  binaries' paths in `SOMEWHERE_SWD_BINARY`, `SOMEWHERE_SWD_HARNESS` and
  `SOMEWHERE_DOCKER_BUNDLE`, holding a shared lock on the key, which the prune skips. Before use it
  checks each binary against the SHA-256 that `key.json` records, and that it is executable; a key
  that fails is built again and replaced. `swd-rust` says which key it used. The statechart
  rules and the client fixtures still build their own test crates.
- **A miss** builds the binaries in the checkout, as `swd-rust` did before. It stores them
  under the key only when the checkout has no uncommitted change to what the binary key covers,
  its key being its `HEAD`'s, and the key is the same after the build; then it goes on as a hit.
  A checkout with such a change runs `swd`'s harness tests and the gates against its own
  `target/` and stores and records nothing: a key stored from an uncommitted edit is one no commit has, and a build that
  raced an edit would store binaries under a key that every later checkout would trust.
- **After a land**, off the queue's lock, the queue builds the new `main`'s binary key in the
  cache's own worktree, `src/`, with its own target folder, `target/`, and runs `swd`'s
  harness tests there unless the key records a pass of the tests key. A land that changes
  nothing the binaries build from has the binary key of the `main` before it, and builds
  nothing; one that changes only tests runs the tests, about 7 s on 18 November 2026. One lock lets one
  build at a time use `src/`, and a lock for each key makes a second build of the same key wait
  and use the first. `go run ./cmd/sw-land harness-populate [REV]` does the same for a
  revision.
- **A key's folder** holds `gates/swd` or `dist/swd`, `swd-harness`, `sw-kind-docker`, `sw-broker`
  and `key.json`, which records the inputs and each binary's SHA-256 and is written last. A
  folder without it is a build that did not finish; nothing uses it, and the next build or prune
  removes it. A failed build removes its folder. `tests/` in it holds a file for each tests key
  whose tests passed with these binaries, named for the key and naming the binary key; a
  record that names another binary key is not a pass. The cache keeps the five binary keys used
  last, and a key's tests records go with its folder.
- **The build stamp.** A cached `swd` serves every commit with the same inputs, so a commit in
  its stamp would be false for all but one. The cached optimised `swd` is stamped
  `harness-<first 12 hex digits of the key>` as its version and commit, which names its inputs
  exactly, and every build checks that `--version` reports it, which keeps the path by which
  make passes a stamp to `stamp.rs` checked. No gate reads the stamp's value: the `--version`
  gate checks `command`, `implementation` and `activation`, and `sw daemon status` checks that
  the build starts `swd `. `make build-all`, which builds the `swd` that is
  installed, still stamps the commit, and a test of `tools/internal/landqueue` checks that
  `tools/scripts/build-version.sh` prints `dev-<UTC time>-<commit>`.
- **A guard.** Before it stores a key, the build reads each binary's cargo dependency file and
  resolves each path's symbolic links. Every source must be a tracked file of a crate in the
  binary key, outside its `tests` folder, or lie in the target folder, the sysroot of the rustc
  cargo runs, or Cargo's registry or git folders. Anything else stops the store, named in the
  message, because a change to it would not change the key: a file an `include_str!` reads
  from outside its crate or from a crate's `tests`, a link that leads out of the key, an
  ignored file such as a `.env` in a crate folder, an absolute include, or a path dependency
  outside the checkout. The key also reads a rustc wrapper other than sccache,
  `RUSTC_WORKSPACE_WRAPPER`, `RUSTC` and `CARGO_BUILD_RUSTC` (and asks that rustc for `-vV`),
  `RUSTC_BOOTSTRAP`, `CARGO_UNSTABLE_*`, `ICU4X_DATA_DIR` and `PKG_CONFIG*`; a Cargo
  configuration that includes another file refuses the cache. A review found these five gaps
  on 18 November 2026; the single key before the split had each of them.
  Ignored files the tests read at run time, such as a `.env` that `swd`'s accounts code looks
  for in the working folder and its parent, are not in the key.

Measured on 17 November 2026 on the Linux host: one key's folder is 670 MB, most of it the debug
`swd-harness` (444 MB); the cache's target folder is 9.9 GB and its worktree 114 MB. A build
after a land took 103 s with a warm target. `swd-rust` on a branch that changed only a file
under `clients/cli/pkg/cli` took 281 s against a cached key: 209 s of Go gates, and the rest building
`sw-scenario` and `sw-client-core` for their two test steps. It took 8 to 13 minutes when it
built the daemon each time. On 18 November 2026, before the key was split, 7 of the last 30 lands
rebuilt the binaries for a change that touched none of their inputs, 769 s in all, and in a
worktree with a warm debug target and a scratch cache, the step before the gates took 135 s
after a one-line edit to a harness row, 129 s of it the binaries. With the two keys the same
edit took 6.7 s: no binary built, the rows run, and the gates given the cached binaries.

Where a harness build's time goes, measured later on 17 November 2026 in a clone of `a4ba1d37b`
without sccache, each step once. Cold, at load 4 to 10: the dist `swd` 295 s, of which
`cargo build --timings` puts 171 s in the final `swd` unit (fat LTO, one codegen unit and
the link) and 62 s in the build script of `libsqlite3-sys`; `swd-harness` 43 s,
`sw-kind-docker` 23 s, `sw-broker` 6 s and `swd`'s harness tests 29 s. After a
one-line edit to `sw-kernel`, as a land makes, at load 8 to 11: the dist `swd` 269 s, of
which 208 s in the final unit and the rest the kernel and its dependants rebuilt with one
codegen unit each, then 12, 5, 0.1 and 15 s. The dist build is nine tenths of the time.
sccache would serve none of it: the changed crates miss, the others are already fresh in the
warm target, and it never caches a binary. The same dist build with `lto = false` and
`codegen-units = 16` took 60 s after the edit, at load 24 to 27, and 162 s cold.

#### The gates profile

The owner decided on 17 November 2026 that the gates may test a `swd` that is not the shipped
binary. The harness builds its optimised `swd` with the root `Cargo.toml`'s
`[profile.gates]`, which inherits `dist` and changes two keys:

| Key | `dist` | `gates` | Why |
| --- | --- | --- | --- |
| `lto` | `true`, fat, from `release` | `false`: each crate optimised alone, no link-time optimisation across crates | The fat link-time step was 208 of the 269 s of a dist `swd` after a kernel edit |
| `codegen-units` | 1, from `release` | 16 | Each crate's code is generated in parallel |

Every other key is dist's: `opt-level` 3, `panic` unwind, `overflow-checks` and
`debug-assertions` off, `debug = "line-tables-only"` and `strip = true`. So the gates binary
behaves as the shipped one in all but speed and size: the same code paths, the same arithmetic
and the same panics. It links with mold, as dev builds do: the harness passes no
`--config .cargo/dist.toml` for it, and `readelf -p .comment` shows mold's line. Nothing a
person installs is built with it: `build-all`, `swd-dist`, `docker-bundle`, the guest
agent's builds and the release workflow still build `--profile dist` with `.cargo/dist.toml`.

Three tests read the cached optimised `swd`, through `SOMEWHERE_SWD_BINARY`, so day to day
they judge the gates binary, not the shipped one: `TestForgedRustOptimisedBinaryReportsItsBuildAndRegistry`
(it is stripped, its `--version` and its `--print-registry`),
`TestTheCLIsInstallCheckRefusesABuildThatCannotRunWhatTheStorePins`, whose install check
refuses a build that cannot run what the store pins (`SOMEWHERE_DAEMON_BUILD_PINNED`), and the
Rust row `check_store_refuses_a_store_holding_an_entry_this_build_cannot_read`, which
`swd-rust-gates` runs with the variable set so that `--check-store` refuses an unknown entry
on the optimised build, as the deleted `TestForgedRustRefusesAnUnknownEntryAndCarriesOn` did.
The Go gates each run a subtest named
for the profile, and the row names it in its failure, such as `the gates swd`, from `SOMEWHERE_HARNESS_PROFILE`, which `sw-land
harness` exports beside the binary, and logs the binary's path. All they assert holds for both
profiles: the strip, the version JSON, the registry and the refusals. None reads its size,
speed or linker. Before 17 November 2026 the first was named for the shipped binary. The scorecard
lines do not read it: `eval-quick` and `targeted`'s lines run the debug `swd-harness`, P7 a
release `swd-harness`, and the kill gates the debug one, none of them from the cache.

**Debug `swd` and scoped gates in `targeted`.** `make targeted` sets
`SOMEWHERE_HARNESS_PROFILE=dev`, which builds the harness's `swd` with the default `dev` profile
instead of `gates` (avoiding an optimised `swd` rebuild on feature checks) and skips the
stripped-binary assertion in `TestForgedRustOptimisedBinaryReportsItsBuildAndRegistry`. For leaf
families, providers, extensions and federation, `targeted` also sets `SOMEWHERE_GATES_RUN` to the Go
gate regex for that subsystem (`tools/internal/checktier/targets.go`, held to real tests by
`TestEveryGatesRunPatternMatchesARealGateTest`), while kernel, store, transport, daemon and
contract changes still run the full Go gate suite.

**Gating the shipped binary.** `SOMEWHERE_HARNESS_PROFILE=dist make swd-rust` builds the
harness's `swd` with the dist profile and its linker, under a key of its own, and runs the
gates against it. `make pre-push`, which runs only at a cut, sets it for its
`swd-rust` unless the environment names a profile, and CI's `rust` job sets it, since CI
runs before a tag. Smoke, `targeted` and the merge queue never set it. It costs a dist build:
after a one-line kernel edit about 4 to 5 minutes more than the gates build on this host, cold
about 7 minutes, and a land never stores it, so each cut builds it once.

Measured on 17 November 2026 in a clone of `72421f53b` with the profile added, without sccache,
each step once, at load 13 to 40 (the host ran other agents' builds throughout):

| Step | Cold | After a one-line kernel edit |
| --- | --- | --- |
| `swd`, dist | 430 s | 313 s, 346 s |
| `swd`, gates | 159 s | 71 s, 65 s |
| `swd-harness` | 62 s | 7 s, 6 s |
| `sw-kind-docker` | 40 s | 4 s, 3 s |
| `sw-broker` | 15 s | 0.2 s, 0.2 s |
| `swd`'s harness tests | 70 s | 9 s, 10 s |

Through the merge queue's own path, `sw-land harness-populate` in a clone, the whole gates
build took 332 s cold and 102 s after a one-line kernel edit committed on top, at load 26 to
31, against 3 to 8 minutes a land with the dist profile. With a warm sccache the cold build
took 215 s: the gates profile is not incremental, so sccache serves the workspace's crates as
well as the registry's. The cache's build names its target folder with `--target-dir`, not
`CARGO_TARGET_DIR`, which sccache would key every compilation by.

### The live Docker kill gate

`TestTheDockerKindSurvivesARealKillAtEveryBoundary` in `docker_kill_test.go` runs 13 scenarios,
the cheapest first: in ascending order of kills, ties by name (since 18 November 2026, built, not
yet run live). Each scenario's kills are its boundaries, as its dry run counted them on
14 November 2026 and as `killScenario.boundaries` holds them, plus its answers and three for each
engine point, so the order is checkpoint, delete, start and stop (11 each), delete-running (14),
retire (33), create and restore (40), revert (51), revert-running (66), pool-reset (88), fork
(169) and pool-fill (178). A live run counts the boundaries again and notes a difference in the
record. Before the first scenario it ends any
`swd-harness` an earlier run left serving the gate's instance, removes their homes
(`endOrphans`, `2e722e20`; `removeLeftHomes`, `5857d0c7`) and sweeps the engine. For each
scenario:

1. It starts a harness with a new home and store. One store across scenarios made later starts
   fold a long journal, so each scenario has its own.
2. A dry run executes the scenario undisturbed and records its boundaries. The count is the number
   of boundary kills.
3. For boundary n of N: set up a fresh machine, start the harness armed to die at boundary n,
   send the Intent, wait for the death, start plainly, let recovery run, send the same key again,
   and judge.
4. One kill after each provider answer before its receipt, one for each listed capability.
5. For each engine request point: a death after the engine answered, the answer lost at the
   socket with the daemon alive, and the bundle's process killed with the daemon alive.
6. Sweep the engine of the gate's objects and remove the home once its rows pass. A home with a
   failed row is kept.

So kills per scenario are boundaries plus answers plus three per engine point. Create has 32
boundaries, 2 answers and 2 engine points: 40 kills. The verdict reads the engine's own events and
objects, not only Somewhere's: one container per machine, each action as often as the Operation asked,
and nothing left.

Since 15 November 2026 (built, not yet run live) each scenario's daemon serves an instance of its
own, `sw-docker-test-kill-<scenario>`, with that name and a dash as its container prefix, so
each scenario has its own label, names and fence records, and its sweep removes only its own
objects. The other live Docker gates still serve `sw-docker-test-kill`. Up to
`SOMEWHERE_DOCKER_KILL_PARALLEL` scenarios run at once, each in a subtest, the longest first. A
scenario whose rows all pass writes a pass record keyed by the SHA-256 of `swd-harness`,
`sw-kind-docker` and the gate's test binary and by the engine's version. A later run resumes it
from a record with the same key, unless `SOMEWHERE_DOCKER_KILL_FRESH=1`. The record says which
scenarios ran now and which were resumed, and from which run and commit.

**The event log.** The verdict counts the engine's events. The engine keeps a few hundred past
events for all its callers, and scenarios at once would push a row's events out of that history,
so each scenario follows its instance's events live from before its daemon starts. When the
stream breaks or a body does not decode, the log reconnects from its newest event and records a
gap: from that newest event until one second after the stream is read again. The stream's own
start is a gap too, until one second after its first read, and the log returns only after that
read, before the scenario's daemon starts. A row whose window meets a gap, or that ends while the
stream is down, is judged from the engine's history instead: every caller's events, read from an
hour before the row. The engine drops its oldest events first, so an event at or before the row's
start in that read shows that none of the row's events was dropped. Without one the row is "not
judged", which counts as failed and writes no pass record: a lost event could hide a second create
or start. A row outside every gap is judged from the live log alone.

The same `go test` also runs the fence by owner across two daemons and a fork three ways. The
target's `-timeout` is 360 minutes since `25c6067d`; at 180 minutes a full run on 14 November
2026 timed out in pool-fill. A Go test that reaches its timeout runs no cleanup, so its last
harness lived on and served the instance during the next run. `SOMEWHERE_DOCKER_KILL_ONLY=fork,retire`
runs named scenarios only. With the pass records, a failed run is resumed by running the gate
again: it skips the scenarios that passed with the same binaries.

Since 18 November 2026 (built, not yet run live; `docker_kill_plan_test.go`):

- **A scenario ends at its first failed row.** The record names that row, and lists the rows
  after it as not run. A breach read at a later restart fails the row whose daemon printed it,
  and the record names that row. Its rows hold the failed one, so it keeps no pass record.
- **Invariant breaches.** A breach of a `Commit` invariant or an action property panics the
  debug `swd-harness` the gate runs, with `invariant <name>: <detail>` on its standard error,
  and the daemon exits. The gate reads that line once the daemon has exited and fails the row
  with it. A release, dist or gates build checks no invariant and prints nothing. A breach read
  only in the scenario's cleanup, such as one a bundle process held back past `Kill`'s 10 s,
  takes away the pass record the run wrote.
- **The sample.** Outside a cut, fork and pool-fill run one boundary in eight: boundary n when
  n - 1 leaves the scenario's remainder on division by eight. The next remainder follows the
  scenario's last pass record: a sampled pass's remainder plus one, else 0. A sampled run keeps
  that record until it passes, so a failed or interrupted run repeats its remainder and eight
  passes cover every boundary; a missing record starts the rotation again. A sampled
  pass is keyed by its remainder, so it is never carried over, as a whole pass or as another
  sample; a whole pass with the same binaries covers any sample. The answer and engine rows
  always run. Such a pass makes 444 of the 723 kills. The first line of its record, "Run ... at
  commit ...: 13 scenarios, ...", says "SAMPLED, not a cut" and which scenarios ran sampled, and
  the scorecard gets no timings from it. A run in which no scenario runs sampled, such as
  `SOMEWHERE_DOCKER_KILL_ONLY=stop`, is not labelled. A cut is `SOMEWHERE_DOCKER_KILL_FRESH=1` with
  every scenario: it runs every boundary and leaves `passes/cut.json`. Each later run then runs
  every boundary, and carries over only passes from runs of the cut, until every scenario has a
  whole pass with the same binaries from one of them. So a resumed cut is never sampled.
- **The plan.** `cd cli && SOMEWHERE_DOCKER_KILL_PLAN=1 SOMEWHERE_DOCKER_KILL_PASSES=../target/live-docker-kill/passes
  go test -count=1 -v -run '^TestTheDockerKillGatesPlan$' ./internal/gates/` prints the
  scenarios in order with the kills of each this pass, the sample and the totals. It reads the
  pass records' folder and starts no daemon and no container. It reads no binary, so it does not
  say which scenarios a run would carry over. `SOMEWHERE_DOCKER_KILL_ONLY` and
  `SOMEWHERE_DOCKER_KILL_FRESH` apply to it as to the gate.

### The live Firecracker gates

`live-firecracker-kill` makes a machine for each scenario, `o6-test-kill-start` and
`o6-test-kill-stop`, with the installed CLI's machine stage (a clone took 28 to 50 s on
10 November 2026), then kills start and stop at every boundary, after the runtime's answer, and
with one answer lost. The verdict reads the runtime's launch history, its observations and
systemd's units, read only. `live-firecracker-runtime-kill` sends no signal: the owner runs each
case with sudo. `live-firecracker-trackd` kills capture, revert, retire and fork, each on its own
machine, `o6-test-trackd-<scenario>`; the fork is killed at every boundary only with
`SOMEWHERE_FIRECRACKER_TRACKD_FORK_EVERY=1`. All of them need the runtime installed and refuse to
start without it. A new machine needs its data plus 64 GiB free on the runtime's file system
(`clients/cli/pkg/machined/disks_native.go`).

Since 16 November 2026 (built, not yet run live), in `tools/internal/gates/firecracker_run_test.go`
and the shared run in `live_run_test.go`:

- **A machine for each scenario.** Each scenario makes its machine, adopts it into a test
  daemon of its own, and deletes it when the scenario ends, so no scenario depends on another's
  machine, a carried-over scenario included. A fork row's copy is named after its scenario's
  machine, `o6-test-trackd-fork-copy-<n>`. With one scenario at a time this costs one clone and
  one delete more for each scenario than the single machine did.
- **Parallel scenarios.** Up to `SOMEWHERE_FIRECRACKER_KILL_PARALLEL` scenarios of one gate run at
  once, each in a subtest, the longest first: by the rows of the run of 16 November times their
  settled p95, revert, retire, fork and checkpoint, then start and stop. The default is one for
  every four CPUs, no more than the available memory holds at 4.5 GiB a scenario (the machine's
  2 GiB, a copy's 2 GiB and the daemon), no more than the runtime's file system holds at 32 GiB
  a scenario above the 64 GiB a new machine needs free, and at most four. On this host (16 CPUs,
  59 GB, 516 GB free) that is four, which runs track D's four scenarios at once. `1` runs them
  one at a time, in the gate's order.
- **Pass records.** A scenario whose rows all pass, and whose machine was then deleted, writes a
  pass record under the gate's `passes/` folder. Its key is the SHA-256 of `swd-harness`, of
  the gate's test binary and of the installed `somewhere` CLI, and the installed runtime's identity:
  the pinned binary's digest from the unit's `ExecStart`, and the protocol, registry schema and
  registry from `GET /v1/status`. A fork killed at every boundary is keyed apart from the sampled
  fork. A later run carries the scenario over from a record with the same key and says so at its
  start and in its record: the scenario's line reads "carried over from run X (commit Y, at),
  not run now", its rows are listed apart under that run and the key, and the totals count
  them apart from the rows run now. `SOMEWHERE_FIRECRACKER_KILL_FRESH=1` ignores every record, and a
  cut sets it. Without the runtime's identity the gate reads and keeps no record.
- **The scorecard.** Timings measured with more than one scenario at once, or while another
  Firecracker gate held its machine's lock, stay in the record and out of the scorecard. The
  gate looks at the other gates' machine locks every five seconds and names what it saw.

Later on 16 November 2026 (built, not yet run live), four cuts of measured overhead. A profile
of a kill found the whole launch history read twice a kill, 14 pages and 70 MB in 2 to 7 s each
(each row carries its launch plan, about 130 KB), and each observations read 1 to 7 s:

- **Each kill reads its own machine's launch history.** The runtime's
  `machine-launch-history` capability serves `GET /v1/launches/page?machine=ID`, the same pages
  for one machine's rows ([one machine's history](../runtime/execution/launch-history.md#one-machines-history)).
  The rows before and after each kill, and the runtime-kill gate's snapshots, are read that way
  where `GET /v1/status` lists the capability. Elsewhere the gate reads the whole history and
  keeps its machine's rows, as before, and logs which it does once a run. The other-machines
  check still reads the whole history once before and once after each scenario. This takes
  effect only on a runtime installed from this commit or later; the reinstall changes the
  runtime's identity, so it also invalidates every pass record.
- **A retire row seals once after the first.** The newer seal a retire row leaves was named by
  no retire, so the next row retires it after one new seal, which stays the pinned last seal.
  The gate reuses it only when the runtime lists its capture `ready` with no retire request,
  found by the seal's request ID; otherwise the row seals twice and logs why.
- **A reset starts from the last row's settled observation.** The first check of `bring`, in the
  kill gate and in track D's `arguments` and `seal`, reuses the observation the last row's
  verdict read, when the machine was at rest (not `unknown`, `starting` or `stopping`) in the
  state it was asked to be in, its standing was not unknown (a resolve goes through the daemon),
  and the run has sent no Intent and not restarted the daemon since. Every other reset reads the
  runtime. A fork row's copy deletes in between act on the copies alone.
- **A running machine is stopped before its delete.** The delete of a running machine reads it
  through about 160 guest commands, some 150 s; the start scenario's machine ends running. The
  gate stops it with `sw-machined host runtime stop`, then runs the same analysis and delete, which
  must still leave the machine gone.

Later still on 16 November 2026 (built, not yet installed or run live), the observations read.
In the run of that night three gates made machines at once, one `GET /v1/observations` took
20.0 s and the runtime answered `500 machine-observation-failed`; the journal held 114 more of
these 500s in the 12 hours before, 53 of them under a second. The read decoded every retained
launch record of every machine twice, 909 records and 71 MB, 66 MB of them retired machines'
that the read never used; concurrent reads queued behind each other, because a read took longer
than the one-second cache it shared; and a caller that left, such as a test daemon the gate
killed, was logged as the same 500 with no cause
([cost](../runtime/execution/observations.md#cost)):

- **The read skips retired machines' launches.** 0.91 s on a registry of the same size became
  51 ms. The runtime's supervisor, which decoded the whole history every five seconds, reads
  only unfinished launches. A failed read's refusal now names its cause and a caller that left.
- **Each row reads its own machine's observation.** Where the runtime lists
  `machine-observation-filter`, the rows' observations read `GET /v1/observations?machine=ID`
  ([one machine's observation](../runtime/execution/observations.md#one-machines-observation)),
  5 ms on that registry. Elsewhere the gate reads every machine and keeps the row, as before,
  and logs which it does once a run. Making and removing a machine read every machine, as only
  its name is known then.
- **A failed read is retried.** Every runtime read of the Firecracker gates is a GET. A read the
  runtime fails with a 5xx or that times out is tried up to four times, one second apart and
  doubling, within one minute (`firecracker_reads_test.go`). The record shows each retried read
  in the Engine column of the row it served, or in the scenario's notes when it came after the
  last row; the runtime-kill gate's record gives them a row of their own. A read still failing
  when the bound is spent fails the run as before. A refusal that is not a 5xx is not retried,
  and an unknown observation never passes a row that needed a known state.

Every check that assumed the gate was alone, and how it reads now:

| Check | Why it holds beside other gates |
| --- | --- |
| No other machine's launch history changes under a request ID this run made | Judged per scenario, against every other machine, its sibling scenarios' and the other gates' machines included. Other gates add and change rows; those are listed, not failed. A request ID derives from a daemon's Operation ID, a ULID, so two daemons do not share one. The launch history is append-only (`launch_history_linux.go`), so "left the history" stays a failure |
| A machine's live units, its launch attempts and its unit | Read for the scenario's machine ID only; the launch attempts through the runtime's `machine` filter where it lists `machine-launch-history` |
| Track D's captures, restores, clones and unfinished records | Each row counts only its own machine's captures and restores, and the clones of its captures or named as its copies. Before, a row counted every machine's records, which another gate's fork would have broken |
| The ownership View and the machines View | Each scenario has its own daemon; rows are matched by the machine's exact name |
| Removal and copy clean-up | By exact name and runtime ID, never by prefix. No Firecracker gate ends leftover harnesses or homes; that clean-up is the Docker gates' and matches their instances only |
| The broker row's name guard | It checks the copy's name, `o6-test-broker-copied`, before each guest command (`0f1f9ea6`), and no other gate makes that name |
| The stand-in GitLab and its token | One per gate, shared by its scenarios; the token is set in the gate's environment before any scenario starts, and no kill row reaches the stand-in |

What stays one at a time: `live-firecracker-runtime-kill`, which stops and kills the runtime
itself, and two runs that use the same machine name.

The first run, which the owner permits, should be one scenario alone, then the same again to see
it carried over, then the three gates at once with `SOMEWHERE_FIRECRACKER_KILL_FRESH=1`:
`SOMEWHERE_FIRECRACKER_LIVE=1 SOMEWHERE_FIRECRACKER_KILL_ONLY=checkpoint make live-firecracker-trackd`,
the same command again, then
`SOMEWHERE_FIRECRACKER_LIVE=1 SOMEWHERE_FIRECRACKER_KILL_FRESH=1 make live-firecracker-all`.
Watch for these:

- The plan at the start of each gate names its width and why, and each scenario "runs now"; the
  second run names `checkpoint` "carried over from run ...", makes no machine for it, and its
  record lists its rows under "The kills carried over from earlier runs, not run now".
- `machine.stage.machine.v1` makes up to seven machines at about the same time:
  two for the kill gate, four for track D and the broker's. Watch for a refusal of a
  concurrent clone or of the 64 GiB rule, and how long each clone takes.
- No setup fails on a timeout: the 2-minute wait for a machine to settle, the 3-minute and
  30-minute settles, and the in-flight death at 1,500 ms, which assumes a start is still in
  flight then. A slower runtime under load makes that more likely, not less.
- Each track D record's rows show no capture, restore or clone of another scenario, and each
  scenario's note of other machines' launch history lists the other gates' rows without failing.
- `systemctl list-units 'sw-vm-*'` shows each machine's unit and, after the run, none of the
  gate's machines stand in the runtime's observations.
- Each record says the scorecard got no timings, because other gates ran beside it.
- Before the runtime is installed again, each gate logs that the runtime lists no
  `machine-launch-history`; after, that each kill reads its own machine's history. Each kill's
  launch rows are the same either way.
- Likewise for `machine-observation-filter`: before the reinstall each gate logs that each row
  reads every machine's observation; after, that each row reads its own. A record whose Engine
  column says "runtime reads retried" names a read the runtime failed; its detail says whether
  the read ran out of time or the journal failed a check. The runtime's journal should show no
  `route=/v1/observations status=500` without a `detail`, and far fewer of them.
- After its first two rows, each retire row of track D makes one seal, not two. A log line "this
  row seals twice" names a seal the gate could not reuse and why.
- `remove` of `o6-test-kill-start` takes seconds, not about 150 s, and the machine is gone.

### The conformance suite

`sw_conformance::run`, in `testing/conformance` (extracted from `core/compute`'s former
`conformance` feature so provider tests do not double-build `sw-compute`), is one
suite of lines and parts that every provider kind must pass: 16 lines and 54 parts on 14 November
2026 (K3 phase 3). It runs over the fake engine in `rust-test` (`provider-fake`,
`compute/docker`), against the real engine in `live-docker`, and from outside the repository
through `sw-conform` and `sw provider conform <dir>`. The fault points are shared with the
deterministic fake. A kind that declares a verb and leaves it at its default fails.

### The scorecard and its ratchets

- Each measurement writes a JSON line with its metric, value, unit, percentile, sample count,
  commit, host, run kind and, for Go lines, the operating system, the run number, the declared
  runner, the CPU quota and the stores' file system.
- `thresholds.json` holds a limit, a noise band, a direction and a reason for each metric:
  `quick`, `full`, `rust`, `live`, `eval-scripted`, `dev-loop`, `mutants` and `idle` lines.
  `mutants-trial` lines have no threshold by design.
- The `dev-loop` lines include `devloop.exempt.rust.<class>`, `devloop.exempt.rust_test.<class>`
  and `devloop.exempt.go.<class>`: the marks whose reason begins `ok(` or `home(`, counted by
  the lexing rules of the debt marks. Each limit is the count of 17 November 2026 with no noise
  band, so a new exemption fails the check until a reviewer raises the limit with a reason.
- Four kinds of count say how much of the tests' waiting is on the real clock, each with a
  limit that may only fall:
  - `devloop.marked.rust_test.time` and `devloop.marked.go.time` count the marked fixed sleeps
    and clock reads, `debt(time)`: real time a test spends or reads, to be removed.
    `devloop.marked.rust_test.timeout` counts the `debt(timeout)` marks: a tokio timeout whose
    expiry is the expected path, such as a call asserted still waiting or a step that waits out
    25 ms when no commit comes, which costs its whole duration.
  - `devloop.exempt.rust_test.time`, `devloop.exempt.rust_test.timeout` and
    `devloop.exempt.go.time` count the real-clock sites marked `ok(` or `home(`, where the real
    clock is the point: a latency budget, a real timer or process under test, a paused clock.
  - `devloop.bound.rust_test.timeout` counts the `bound(timeout)` marks: a timeout that bounds an
    event the test waits for. It ends when the event comes and runs out only when the test
    fails, so it costs no time; it is counted so that a real wait marked as a bound is seen.
  - `devloop.polls.go` counts the polls on the wall clock in Go test code, which need no mark:
    calls of `wait.For`, `wait.ForEvery` and `wait.Until`, `time.NewTicker` and `time.Tick` in
    `_test.go` files and the gates, and `time.Sleep` in the gates' files that are not tests,
    outside any `synctest` bubble (`tools/cmd/sw-dev-loop/polls.go`). A bounded poll on a
    condition is the right form when the subject is another process, so the lint refuses none;
    the count shows a sleep turned into a poll, which `devloop.marked.go.time` no longer does.
- `devloop.suite.<name>.seconds` is the time of each test suite over 5 s: a Rust test binary,
  the sum of its tests' times in nextest's JUnit report, and a Go package, its elapsed time in
  `go test -json`. `dev-loop-measures` runs the whole Rust workspace under nextest's `targeted`
  profile and every Go package `DEV_LOOP_SUITE_RUNS` times (2) and judges each suite on its
  best run, with a 50% band. Each limit is the slowest of three runs on 17 November 2026, since
  a Rust suite's time, a sum over tests that run beside every other binary's, swings with the
  host's load: `sw-scenario`'s property suite took 30, 52 and 44 s. It removes the old report
  before each run, and a test that fails fails the command. A suite with a threshold keeps its
  line when it falls under 5 s. `DEV_LOOP_SUITES=0` skips them.
- The test lines (phase 7 of the development loop plan): `devloop.tests.lines.rust`, `.go` and
  `.gates` and `devloop.tests.count.rust`, `.go` and `.gates`, counted from the tracked files by
  the rules in `tools/cmd/sw-dev-loop/testlines.go`. Rust test code is a member crate's file
  under a `tests` folder, named `tests.rs` or `*_tests.rs`, or declared with `mod name;` in test
  code, and each item under `#[cfg(test)]` or `cfg(all(.., test))` elsewhere; a test is a
  `#[test]` or `#[tokio::test]` attribute. Go is `clients/cli/` / `tools/`'s `_test.go` files outside the gates and
  any `testdata` folder; a test is a `func TestXxx` as `go test` reads it. The gates are every Go
  file of `tools/internal/gates`. On 17 November 2026: Rust 85,325 lines and 1,070 tests, Go
  110,264 and 2,270, the gates 18,934 and 118. The Rust and Go lines and the counts have no
  threshold, since a ceiling would refuse a new test. `devloop.tests.lines.gates` is a ratchet
  with no noise band: the [rule](test-ownership.md) is no new Go gate for a daemon claim, the
  scenarios lane lowers the limit as it deletes gates, and only the orchestrator raises it. It
  counts only `tools/internal/gates`, so a gate written in another package escapes it.
- **Known failures.** `tools/testdata/scorecard/known-failures.json` lists each failure an open
  finding explains: an id, a kind, the finding, a reason and `at_most`, the worst value the
  entry holds, in the metric's unit, past the limit. Only the kind `metric` is built, whose id is
  a line's key, `metric@run`; on 17 November 2026 it holds
  `p7.core.view.machines_every_row@full` for F36, at most 2,200 ms. `p7Report`,
  `sw-scorecard check` and `retry` read it and apply one rule, `KnownFailures.Judge`: a listed
  line that does not meet the bare limit, with no noise band, and is not past `at_most` is
  recorded with its real value and held as known, not measured again and not failed. The check
  prints it as
  `known     F36: p7.core.view.machines_every_row@full = 1095.208 ms against at most 100 within 50%: <reason>`,
  and `p7Report` as `P7 | known F36: p7.core.view.machines_every_row@full = 1.095208652s against 100ms: <reason>`.
  A listed line past `at_most` fails as an unlisted miss would, "worse than the known failure".
  An entry fails the check when its finding's file under
  `docs/proposals/forge/core-platform/findings` is gone, when its metric meets the bare limit
  ("remove the entry"), when its metric has no threshold or, in a check with `--complete` of its
  run kind, no line, when its `at_most` is not past the limit, when its id is listed twice, and
  when the file has data after the list or a member not spelt exactly. A broken list makes
  `retry` exit 2, which `p7-run` treats as final. `quality.known_failures@dev-loop` counts the
  entries with a ceiling of 1, so the list grows only when the orchestrator loosens it. A
  `go-test` or `rust-test` kind would need its runner to read the list and report a listed
  test's failure as known; neither is built.
- **Set.** A new limit starts at the plan's target or the first measured value, with its reason.
- **Per host.** A threshold may keep a limit for one operating system under `hosts`, with its
  finding. Seven quick transport latencies have one (F165 for the Mac, F173 for Linux). The
  checker refuses a host limit whose noise band passes the design target. `linux/throttled` is a
  host the CI runner declares with `SOMEWHERE_SCORECARD_RUNNER=throttled`; none is set yet (F174).
- **Check.** A value worse than its limit by more than its noise band fails. A line from another
  commit fails. With `--complete <kind>`, a threshold of that kind with no line fails. A latency
  measured on a RAM disk fails whatever its value (F173).
- **Best of three.** `p7-quick` measures again when a latency misses, up to three runs, and judges
  each latency on its best run (F170). Counts and the full run are measured once.
  `dev-loop-measures` times smoke three times and judges each smoke time the same way.
- **Ratchet.** `scorecard-ratchet` moves each limit the run beat to the measured value inside a
  margin of its noise band, never below the threshold's floor. A person or agent commits it. A
  limit never loosens without a recorded reason in the same commit. `make smoke` and
  `make targeted` also run the `<200ms` working-tree static-debt ratchet before compiling
  (including uncommitted and untracked files) so added `debt`/`exempt`/`bound`/`poll`/`known-failures`
  regressions fail immediately rather than waiting for `make land`; `SOMEWHERE_LAND_SKIP_RATCHET=1`
  bypasses it only in tests or emergencies.

### The scripted evaluation and the statecharts

`sw-eval run --all --trials 1` runs each task file of `tools/internal/eval` against a scratch
harness over the task's world, with the task's scripted agent, through the generated skills' `sw
mcp call` and the MCP export. It exports each run and computes the measures from the exports
alone: correctness, duplicate effects, payload bytes, tool executions and time to evidence. With
`SOMEWHERE_EVAL_HOOK` a model drives the tasks instead. `statecharts` checks the TLA+ models under
`spec/` with TLC; `swd-rust` checks the same models' rules
against the journals the Go gates kept.

### The registers

`sw-register` (`tools/cmd/sw-register`) keeps the core platform's two hot registers as one
file an entry, so that two agents who each add an entry add two files and no merge loses a row.
`sw-register migrate` ran on `main` on 17 November 2026: 64 findings and 360 log rows became
entries, and each index changed by its marker line only.

- A finding is `docs/proposals/forge/core-platform/findings/F187.md` and a log entry
  `implementation-log/2026-11-17-1432-k4.md`: the date, the time in UTC, and the slice's slug. Each
  is a `# ID` heading and one `##` section for each cell of its row. `findings.md` and
  `implementation-log.md` are generated from the entries and each folder's `index.tmpl.md`, and
  read as before: every link into them and anchor in them still works.
- `make finding-new SECTION=<slug>` allocates the next number and writes the skeleton;
  `make log-new SLICE=<slice>` writes a log entry's. Fill in the sections and commit the
  entry. Close a finding by deleting its file.
- Never edit an index. The merge queue writes it again in a commit with the trailer
  `Somewhere-Generated: registers`. Without the queue, run `make registers-generate` after the
  entries are committed, then commit `findings.md` and `implementation-log.md` alone with that
  trailer. `registers-lint` refuses any other change to an index, and a trailer commit that
  changes anything else, or whose index is not what its own entries generate.
- `registers-lint` runs in smoke when a change touches either folder or index. It checks the
  entries the change touches: the name matches the heading, every section is known and present, a
  log entry's name starts with its date, and no link is one the `../` rule cannot move (an
  angle-bracketed destination, a bare `#anchor` or an HTML `href`). A new finding must not reuse
  an ID on the base, and its number must be below the clone's counter when there is one: a number
  `finding-new` never gave is refused, and a lower number that lands after a higher one is not.
  `registers-check` fails when an index differs from its entries; it runs in `pre-push` and in the
  pre-push hook's whole-tree checks.
- Deleting a folder does not turn the checks off: while an index holds the generated line,
  `generate`, `check` and `lint` fail without its folder and template, and a later edit of the
  index is still a hand edit. A file in a folder that is neither an entry nor `index.tmpl.md`,
  such as `F904.MD`, is an error too.
- Epoch 0 starts with an empty register exception list and a ceiling of zero in
  `tools/internal/register/exceptions.go`. A new exception requires the owner’s approval.
  The linter checks each listed commit’s ancestry and generated index contents. On the first
  push it checks every register entry against the empty Git tree.

`finding-new` takes the clone's lock, `.git/forge/findings.lock`, and takes 1 + the highest of:
each finding file ever added on any branch of the clone, each finding in the index on `main`, each
finding file in every worktree of the clone, committed or not, and the shared counter
`.git/forge/findings.next`. It reads the history for at most 30 seconds under the lock and fails
with that message beyond it. Every worktree of one clone shares the lock and the counter, so two
agents never take one number. Another clone, such as the Mac's, shares neither and can take the
same number. That shows as an add/add conflict on one file when the later branch rebases, never as
a lost finding: take a new number for the later finding with `finding-new`.

`sw-register migrate` is exact or writes nothing: the entries must generate each original byte
for byte, apart from one generated line after the title, and it names each row that stops it.
`sw-register migrate --prepare` makes the least repair of the source, to review and commit on
its own first: it moves a finding to its numeric place in its section, pads a row with too few
cells with empty ones, which GitHub shows the same, and joins a log row's surplus cell into its
Outcome.

## Timings

All times are wall-clock seconds. "Linux" is the host `host-linux` (16 CPUs, 59 GiB
memory). "Mac" is the MacBook. CI times are from `gh run view <id> --json jobs`.

### Local, Linux

| Gate | Time | Date | Commit | Source |
| --- | --- | --- | --- | --- |
| `pre-push` | 2,562 s | 14 November 2026 | `288e5e5a` | Implementation log, final gate of D1 to D3 |
| `rust contract-check swd-rust lint doc-links spellcheck` | 1,361 s | 14 November 2026 | `c280a85b` | Implementation log, K3 phase 3 |
| `rust` | 434 s | 11 November 2026 | M6 cut | M6 release record |
| `rust` | 527 s | 11 November 2026 | `220659ce` | Install of 11 November |
| `swd-rust` | 300 s and 360 s | 11 November 2026 | `220659ce`, M6 cut | The same two records |
| `swd-rust`, the Go gates step alone | 188.5 to 221.8 s | 14 November 2026 | Several | Implementation log, K2 to K4 and D2 to D3 |
| `rust-test` | 113 s; 1,390 to 1,772 s with a 6 ms commit delay | 11 November 2026 | | F168 |
| `rust-test`, warm, under `cargo test` | 207 s | 17 November 2026 | `1358634e` | Development loop phase 3, before nextest |
| `rust-test`, warm, under nextest | 133 s at a load of 16, 59 s at a load of 2; the workspace alone 41 to 69 s | 17 November 2026 | Phase 3 branch | The same, after |
| `rust-sweep`, warm, one sweep test | 123.5 s and 143.4 s; the sweep 93 to 101 s, the step loop's p99 30 to 42 s | 17 November 2026 | `1358634e` | The same, before |
| `rust-sweep`, warm, a test for each file under nextest | 67.2 s, 51.0 s and 77.0 s at loads of 9 to 16, 46.5 s at a load of 2; the sweep 20 to 30 s, S4 the longest file at 19 to 28 s, the step loop's p99 26 to 55 s | 17 November 2026 | Phase 3 branch | The same, after |
| A clean `cargo build -p swd --features harness` | 57.3 s and 4.34 GB with full debug information; 48.0 s and 2.16 GB with line tables only | 17 November 2026 | `1358634e`, phase 3 branch | The same |
| A clean `cargo test --workspace --no-run` | 89.2 s and 18.9 GB; 65.3 s and 7.3 GB with line tables only | 17 November 2026 | `1358634e`, phase 3 branch | The same |
| `go test -race ./internal/machined` | 448.2 s | 15 November 2026 | | Implementation log, track D on Firecracker |
| `live-untrusted` | 41.9 to 43.8 s | 14 November 2026 | | Implementation log, K4 phase 3 |
| `provider-eval RUNS=3` | 346 to 428 s a run | 14 November 2026 | | Implementation log, K3 phase 3 |

### Local, Mac

| Gate | Time | Date | Commit | Source |
| --- | --- | --- | --- | --- |
| `rust swd-rust` | 2,626 s | 14 November 2026 | `288e5e5a` | Implementation log, final gate |
| `rust` | 1,745 s | 11 November 2026 | `220659ce` | Install of 11 November |
| `swd-rust` | 382 s and 402 s | 11 November 2026 | M6 cut, `220659ce` | M6 release record, install of 11 November |
| A cold build of `swd` | About 5 min | | | `clients/macos/Makefile`, comment on `test` |

### Live gates

| Gate | Kills or rows | Time | Seconds a kill | Date and commit | Source |
| --- | --- | --- | --- | --- | --- |
| `live-docker-kill`, all scenarios, one run | 723 kills, 0 failed | 12,905 s | 17.8 | 15 November 2026, `5857d0c7` | Commit message of `7b945456` |
| `live-docker-kill`, D1's 11 scenarios and process rows | 457 kills | 7,278.5 s and 7,516.9 s | 15.9 and 16.4 | 14 November 2026, `a629b561` and `c280a85b` | Implementation log, K2 phase 3 and K3 phase 3 |
| `live-docker-kill`, six scenarios before K2 | 90 kills | 345 s | 3.8 | 12 November 2026 | M6 live gates |
| `live-docker-kill`, create only | 40 kills | 354.6 s | 8.9 | 14 November 2026 | Implementation log, K4 phase 3 |
| `live-docker-kill`, fork only | 169 kills | 4,015 s | 23.8 | 14 November 2026, `d46381c6` | Implementation log, final gate |
| `live-docker-kill`, retire, pool-reset, pool-fill | 299 kills | 5,417 s | 18.1 | 14 November 2026, `2e722e20` | Implementation log, final gate |
| `live-docker-export` | 36 and 48 runs | 51 s (12 November) | | 12 and 14 November 2026 | M6 live gates; implementation log |
| `live-store-floor` | 26 steps | 5 s | | 12 November 2026 | M6 live gates |
| `live-firecracker-kill` | 22 kills | 890 s, 1,414 s and 1,407 s | 40.5, 64.3 and 64.0 | 12, 15 and 16 November 2026 | M6 live gates; implementation log |
| `live-firecracker-trackd` | 57 kills | 3,216 s | 56.4 | 16 November 2026 | Implementation log |
| `live-firecracker-broker` | 7 rows | 304 s | | 16 November 2026 | Implementation log |
| The three Firecracker gates one after the other | 79 kills and 7 rows | About 82 min | | 16 November 2026 | Implementation log |
| `live-firecracker-all`, a machine for each scenario, the three at once | | Not yet measured | | | |

The 90-kill run of 12 November used the Docker kind compiled into the daemon. Since K2 phase 3 the
kind runs as its own debug process, and a restarted debug daemon waited about 4 s for it. A release
harness with a release bundle serves 73 to 77 ms after a restart (implementation log, D2,
14 November 2026). That is most of the change from 3.8 s to 16 to 18 s a kill.

The cause is confirmed (`93a83974`, 15 November 2026). strace put 4.4 s of each start between the
open of the 162 MB debug bundle and the fsync of its copy: F142's copy and hash, with SHA-256
built unoptimised. The dev profile now builds `sha2`, `digest`, `block-buffer` and
`hybrid-array` at `opt-level = 3`. A start to the bundle's first answer fell from 4,234 to
4,311 ms to 286 to 347 ms, and the copy and hash from 4.4 s to 0.27 s. No kill gate has run since,
so its new seconds a kill are not measured.

### The kill gate's scenarios, 15 November 2026

The full run's record is `target/live-docker-kill/record.json` on the Linux host, written at
13:07Z. It keeps no time per row, but each row names an Operation whose ULID holds its creation
time. The table gives the time from a scenario's first Operation to the next scenario's first,
which includes the scenario's setup and dry run. Delete and delete-running rows name no Operation,
so checkpoint, delete and delete-running are one span. "Settled" is the mean restart-to-settled
time the record holds for each row.

| Scenario | Kills | Seconds | Seconds a kill | Mean settled |
| --- | --- | --- | --- | --- |
| create | 40 | 331 | 8.3 | 3.6 s |
| restore | 40 | 449 | 11.2 | 3.6 s |
| start | 11 | 117 | 10.6 | 3.2 s |
| stop | 11 | 110 | 10.0 | 3.5 s |
| checkpoint, delete, delete-running | 36 | 378 | 10.5 | 3.1 to 4.1 s |
| revert | 51 | 611 | 12.0 | 4.1 s |
| revert-running | 66 | 892 | 13.5 | 4.7 s |
| fork | 169 | 4,310 | 25.5 | 9.3 s |
| retire | 33 | 375 | 11.4 | 3.3 s |
| pool-reset | 88 | 1,161 | 13.2 | 4.8 s |
| pool-fill | 178 | About 4,110 | 23.1 | 9.5 s |
| Total | 723 | 12,844 of 12,905 | 17.8 | |

Fork and pool-fill take 8,420 s, 65% of the run, for 48% of the kills. The other 61 s are the
builds, `live-docker`, the fence and the fork three ways. The figures are derived, not measured
directly; the method is in [Not verified](#not-verified).

### CI, per job

Times in seconds from `startedAt` to `completedAt` of each job. A dash means the job did not
run to its end.

| Job | 43472873987, 13 Nov, `6c7d159e` | 43726758715, 15 Nov, `615a4bfe` | 43735862239, 15 Nov, `a83a411b` | 43750563330, 15 Nov, `2ed3eb5d` |
| --- | --- | --- | --- | --- |
| Conclusion | success (attempt 2) | failure | failure (scorecard) | cancelled |
| `rust`: `make rust` | 1,102 | 1,527 | 1,581 | 1,628 |
| `rust`: `make swd-rust` | 560 | cancelled at 280 | 610 | 619 |
| `rust` job | 1,672 | 1,817 (30 min limit) | 2,202 | 2,262 |
| `test (linux)`: race tests | 663 | 668 | 85 | 71 |
| `test (linux)`: `build-all` | 276 | 421 | 434 | 432 |
| `test (linux)` job | 1,008 | 1,178 | 599 | 574 |
| `test (macos)`: race tests | 493 | failed at 1,088 | 132 | |
| `test (macos)`: `build-all` | 1,598 | | 2,448 | |
| `test (macos)` job | 2,456 | 1,118 | 3,135 | waited 6,833 with no step |
| `mac-app` | 4,106 | failed at 179 | 4,674 | cancelled at 880 |
| `scorecard`: `p7-quick` | 371 | failed at 391 | 396 | 396 |
| `scorecard` job | 440 | 403 | 464 | 465 |
| `lint` (`skills-check` inside) | 147 (59) | 155 (66) | 144 (65) | 129 (65) |
| `client-core`, `guestd-rust`, `database-rollback` | 45, 24, 12 | 44, 24, 12 | 47, 22, 14 | 44, 22, 13 |
| Run wall time | 2 h 12 min | 1 h 2 min | 2 h 11 min | 1 h 55 min, cancelled |

In run 43735862239 the Linux runner was busy for about 3,540 s and the Mac runner for 7,809 s
(`mac-app` 4,674 and `test (macos)` 3,135). The wall time, 7,825 s, is the Mac's. The Mac runner is
the critical path of every full CI run.

The Linux race tests take 71 to 85 s when Go's test cache on the runner holds most packages, and
663 to 668 s when it does not. On the Mac the same step took 132 s and 1,088 s.

### Go packages near their limit

| Package | Time | Where | Source |
| --- | --- | --- | --- |
| `runtime/internal/baseinputs` | 724 s | Mac runner, race | CI run 43726758715 (F180) |
| `clients/cli/pkg/machine` | 614 s | Mac runner, race | The same |
| `clients/cli/pkg/machined` | 570 s; 500 to 556 s earlier | Linux runner, race | The same; CI run 43333629911 (F176) |
| `clients/cli/pkg/updater` | 499 s | Mac runner, race | CI run 43726758715 (F180) |
| `runtime/internal/baseinputs` | 100 to 111 s | Mac, full speed, race | F180 |

Go's default timeout of 600 s would stop `baseinputs` and `machine`. The CI step uses
`-timeout 20m` since `dc7e245f`, 14 November 2026. `make test-race` in `pre-push` still uses Go's
default of 10 minutes.

### Nightly and weekly

| Workflow | Recent runs | Time | Result | Source |
| --- | --- | --- | --- | --- |
| Somewhere scorecard, `full` | 13, 14, 15 November 2026 | 605 to 647 s | Failed each time on F36: the catalogue's machines View read whole, p95 614 ms against 100 ms on 15 November | CI runs 43401163158, 43577816547, 43697865667 |
| Somewhere fuzz | 19 October to 9 November 2026 | 187 to 1,725 s | Last run failed after 64 s | CI records |
| Somewhere vulnerability scan | 19 October to 9 November 2026 | 16 to 202 s | Last run failed after 28 s | CI records |

Until phase 7 the nightly full run stopped at the P7 Go test's failure. `p7Report` fails the
test on F36, the Go test carries on and writes every P7 line, and then `p7-run` exited before
the step loop's test, so `kernel.step.p99@full` has had no line since 13 November, and before
`sw-scorecard check --complete full`, so no run checked the lines it had. The workflow's
next step, `scorecard-check`, did not run either. The run of 17 November 2026 (CI run
44065426651) also missed one more target in the Go test: the catalogue's machines View, first
page, p95 100.38 ms against `p7Report`'s 100 ms target, which the check passes within its 50%
noise band. No finding names it.

Since phase 7 item D, `p7-run` runs every step and exits with the worst status, and F36 is a
[known failure](#the-scorecard-and-its-ratchets). The nightly run therefore writes the step
loop's line and checks every line, and it still fails while any other target is missed, such
as the first page above. F173's first full run on a disk has not happened.

## Where the time goes

The ranking is by the time a full cycle loses, worst first.

1. **The live Docker kill gate ran its scenarios in series.** 12,905 s for 723 kills on
   15 November 2026. Fork and pool-fill take 65% of it. Parallel scenarios are built and not yet
   run. An estimate, not measured: about 1 h 50 min one at a time with the restart fix, and 40 to
   60 minutes four at once, set by pool-fill and fork and by how much the engine serialises.
2. **The debug daemon restarted slowly.** A restarted debug harness waited about 4 s for its
   debug Docker bundle, because it copied and hashed the 162 MB debug executable with SHA-256
   unoptimised (confirmed with strace). Fixed in `93a83974`: 286 to 347 ms a start. Every kill
   starts the daemon at least twice. An estimate, not measured: 723 kills with two starts each at
   about 3.9 s was about 5,600 s, 43% of the full run.
3. **The Mac runner is the CI critical path.** 7,809 s a run (43735862239). It builds Rust from
   nothing twice in each run: `build-all` in `test (macos)` (1,598 to 2,448 s, mostly
   `swd-dist` with LTO) and `mac-app` (4,106 to 4,674 s). The workflow says the checkout starts
   every run cold.
4. **Cold Rust builds in CI.** `make rust` takes 1,527 to 1,628 s on the runner against 434 to
   527 s warm on the same host by hand. The nightly log shows the workspace compiling from
   nothing. The `release` and `dist` profiles use `lto = true` and `codegen-units = 1`.
5. **A failed full gate is restarted whole.** On 14 November 2026 a kill gate run reached its
   180-minute timeout in pool-fill, the next failed after 2,792 s on the fork's setup, and on
   15 November one ended after 424 kills on a full `/tmp`. Each restart repaid every scenario
   before the failure. The kill gate now resumes from its pass records (built, not yet run). `swd-rust` failed and was rerun whole after one fix in K2, D3, K3 and K4
   (about 200 s each).
6. **The throttled runners.** `CPUQuota=400%`, `CPUWeight=20`, `Nice=10` on Linux, and a
   background process at `Nice` 10 with low-priority I/O on the Mac (F180). `make rust` took
   25.5 minutes on 15 November 2026 (`somewhere-ci.yml` comment).
7. **The race detector on four slow packages.** `baseinputs`, `machine`, `machined` and
   `updater` take 499 to 724 s under race on the runners. Go runs packages in parallel, so the
   step lasts at least as long as the slowest.
8. **Disk.** `target/` held 49 GB on 15 November 2026 (47 GB debug), the hook's snapshot target
   23 GB, and the root volume had 97 GB free (95% used). A new Firecracker machine needs its data
   plus 64 GiB free, so the build caches compete with the live Firecracker gates.
9. **`/tmp` is a 30 GB RAM disk with a user quota.** Kill gate homes filled it (F187), and
   latencies measured on it were too good (F173). Both are handled; `/tmp` held 17 GB on
   15 November 2026.
10. **The slow-commit run.** `rust-test-slow-commits` takes about 25 minutes, nearly all in
    `testing/scenario/tests/property.rs` (F168). It is manual and in no chain.

## Failures and flakes

| Item | What happens | Cause | State on 15 November 2026 |
| --- | --- | --- | --- |
| F153 | The power-loss gate panicked once in six runs on a busy host, at `storage_loss.rs:68` | Not found: 70 stress runs at loads up to 72 did not repeat it | Open. The gate now reports a run that stops with its full error (`aa943862`) |
| F175 | A core driver test failed one run in six on a loaded Mac | The test waited 20 ms of real time | Closed 14 November 2026: it waits for the driver to rest (`173746c1`) |
| F177 | An Apple tools runner test fails now and then on a loaded Mac: `machine.script.pid was never written` | Its deadline is one real second of the system clock | Open. F175's fix cannot apply |
| F176, F180 | `machined` (Linux) and `baseinputs` (Mac) passed Go's 600 s test timeout on the runners | Slow packages under race on throttled runners | Verify. The CI step has 20 minutes since 14 November 2026; `baseinputs` reached 724 s |
| F170, F172, F174 | Quick latencies failed on a busy Mac, at host load 14 on Linux, and under the runner's throttle | Load: a backup, the runtime daemon at 44% of a CPU, the cgroup quota | F170 and F174 closed 13 November 2026 (best of three; runner declared). F172 belongs to the runtime agent |
| The `fork-dry` setup failure | The full kill gate failed after 2,792 s at `d46381c6`: `setup: create fork-dry ended failed` | Not proven. A harness the timed-out run left alive served the instance, and `/tmp` was filling | Not seen since. `2e722e20` prints each error of a failed setup |
| The orphan harness | A run that reaches its Go timeout runs no cleanup, so its last harness and bundle live on under init | Go's `-timeout` exits without `t.Cleanup` | Fixed: each live Docker gate ends such harnesses first (`2e722e20`) |
| F187, `/tmp` quota | A full run ended after 424 kills with `disk quota exceeded`; 137 homes of about 320 MB stood in `/tmp` | Each home kept a copy of the debug bundle until the test ended | Fixed in `5857d0c7` (the bundle is a link, a home is removed once judged, an aborted run's homes go next time). One run passed 723 kills with `/tmp` peaking at 18,172 MB (`7b945456`). See the note below |
| CI scorecard, 15 November 2026 | `eval.payload_bytes` failed in run 43735862239 | New daemon-only tools in `tools/list` (F166) | Closed by `788eb161` |
| Nightly full P7 | Fails every night; on 17 November 2026 on F36 and on the catalogue's machines View first page, 100.38 ms against `p7Report`'s 100 ms target | F36 is open, now a known failure; the first page has no finding | Open: the run now measures and checks the rest |
| `landqueue` under load | `TestALandRecordsItsChecksGroup` failed once in `go test -json -count=1 ./...` during `dev-loop-measures` at a load of about 16, 17 November 2026 | Not found; its output was not kept | Open. It passed five runs alone. `dev-loop-measures` now prints a failing test's output |

Note on F187: `7b945456` removed F187 from the findings register, and `615a4bfe` added the open row
back about an hour later, apparently by a merge that kept an older copy. The same pair of commits
put the line "undefined" into the implementation log and took it out again. The register removes
F187 again on 15 November 2026. No other row closed since `c4bc90a8` came back.

## Configuration

### Environment variables

| Variable | Default | Effect |
| --- | --- | --- |
| `SOMEWHERE_DOCKER_LIVE` | Unset | `1` allows the live Docker tests and gates. Unset, the Rust live tests skip and the `make` targets exit 2. Set in a shell, it also makes `swd-rust` run the kill gate inside its Go test run, which then hits Go's 10 minute default (implementation log, K2 phase 2) |
| `SOMEWHERE_FIRECRACKER_LIVE` | Unset | `1` allows the live Firecracker gates |
| `SOMEWHERE_HARNESS_CACHE` | `$XDG_CACHE_HOME/somewhere/harness`, else `~/.cache/somewhere/harness` | The [harness cache](#the-harness-cache)'s folder |
| `SOMEWHERE_DOCKER_KILL_ONLY` | All | Comma list of kill gate scenarios to run, such as `fork,retire`. A name no scenario has is refused |
| `SOMEWHERE_DOCKER_KILL_PARALLEL` | One for every four CPUs, within the available memory at 512 MiB a scenario, at most 4 | Kill gate scenarios run at once. `1` runs them one at a time, in order. Only a run of every scenario one at a time writes the scorecard |
| `SOMEWHERE_DOCKER_KILL_FRESH` | Unset | `1` ignores every pass record and runs every scenario. A milestone cut sets it |
| `SOMEWHERE_DOCKER_KILL_PASSES` | `target/live-docker-kill/passes` (set by the target) | Where pass records are read and written. Unset, none is read or kept |
| `SOMEWHERE_SWEEP_REPORTS` | Unset | The folder each crash-sweep file test writes its counts to, and `sweep_total` reads. `rust-sweep` sets a new one |
| `SOMEWHERE_FIRECRACKER_KILL_ONLY` | All | The same for the Firecracker kill and track D gates, which share it: a name of the other gate's is left to it, and a name neither has is refused |
| `SOMEWHERE_FIRECRACKER_KILL_PARALLEL` | One for every four CPUs, within the available memory at 4.5 GiB a scenario and the runtime's free disk at 32 GiB a scenario above 64 GiB, at most 4 | Firecracker kill and track D scenarios run at once, each on its own machine. `1` runs them one at a time, in order. Only a run one at a time, beside no other Firecracker gate, writes the scorecard |
| `SOMEWHERE_FIRECRACKER_KILL_FRESH` | Unset | `1` ignores every Firecracker pass record and runs every scenario. A milestone cut sets it |
| `SOMEWHERE_FIRECRACKER_KILL_PASSES` | `target/live-firecracker-kill/passes` and `target/live-firecracker-trackd/passes` (set by the targets) | Where the Firecracker pass records are read and written. Unset, none is read or kept |
| `SOMEWHERE_FIRECRACKER_TRACKD_FORK_EVERY` | Unset | `1` kills the Firecracker fork at every boundary. A fork pass of one setting is not carried over to the other |
| `SOMEWHERE_FIRECRACKER_KEEP` | Unset | `1` keeps each scenario's machine, and the broker's, after the gate |
| `SOMEWHERE_FIRECRACKER_CLI` | The installed `somewhere` | The CLI the Firecracker gates make machines with |
| `SOMEWHERE_FIRECRACKER_RUNTIME_KILL_DRY`, `_ONLY`, `_WAIT` | Unset | Dry run of ten seconds a case; one case; how long each case waits for the owner |
| `SOMEWHERE_GATES_REQUIRED` | Unset | `1` turns a skip for a missing binary into a failure, in the Go gates, the statechart test and the client fixtures |
| `SOMEWHERE_GATES_STORES` | Unset | A folder that keeps each harness's store when its test ends |
| `SOMEWHERE_SWD_HARNESS`, `SOMEWHERE_SWD_BINARY`, `SOMEWHERE_DOCKER_BUNDLE`, `SOMEWHERE_GUESTD_STATIC`, `SOMEWHERE_HOSTILE_BUNDLE`, `SOMEWHERE_CLI`, `SOMEWHERE_GUESTD_BINARY` | Unset | Paths of the binaries a gate runs. The `make` targets set them |
| `SOMEWHERE_*_RECORD` | Unset | Where each live gate writes its record. The `make` targets set them under `target/live-*` |
| `SOMEWHERE_TEST_COMMIT_DELAY_MS` | 0 | Delays every Full commit by this many milliseconds in builds with the store's `faults` feature |
| `SOMEWHERE_PROPERTY_CASES` | 48 | Sequences the property test draws |
| `SOMEWHERE_COMMITS`, `SOMEWHERE_COMMIT_GAP_MS`, `SOMEWHERE_COMMIT_DIR` | 250, 150, a temporary folder | The store's commit latency test |
| `SOMEWHERE_SCORECARD` | Unset | The file measurements append to. Unset, nothing is written |
| `SOMEWHERE_SCORECARD_COMMIT` | Empty | The commit each line records |
| `SOMEWHERE_SCORECARD_RUN` | `rust` (or as the test sets) | The run kind a Rust line records |
| `SOMEWHERE_SCORECARD_ATTEMPT` | Empty | The quick run's number, set by `p7-run` |
| `SOMEWHERE_SCORECARD_RUNNER` | Unset | `throttled` declares the CI runner, so its lines are held to `linux/throttled` |
| `SOMEWHERE_SKILLS_REGISTRY` | Unset | The registry JSON the descriptor-count test reads |
| `SOMEWHERE_P7_IDLE_MINUTES` | Unset | Length of the idle measurement in the fleet rig |
| `SOMEWHERE_EVAL_HOOK`, `SOMEWHERE_EVAL_MODEL_KEY` | Unset | A model hook command, and its key, for `eval-quick` |
| `SOMEWHERE_HOOK_SKIP` | Empty | Pre-commit checks to skip, by name |
| `SOMEWHERE_AUDIT_SKIP_GO_CHECKS` | 0 | `1` skips the Go part of the static drift audit (CI sets it) |
| `SOMEWHERE_GUEST_TERMINAL_TEST` | Unset | `1` runs the guest terminal test |
| `SOMEWHERE_SDK_BLESS`, `SOMEWHERE_UPDATE_CATALOGUE` | Unset | Rewrite a test fixture instead of comparing with it |
| `SOMEWHERE_STORE_FIXTURE` | Unset | Set by `rust-store-fixture` to write a cut's store history |
| `TMPDIR` | `/tmp` | Where every harness home goes, and the live lock files. CI sets `/var/tmp`. `p7-run` sets its own |

### Make variables

| Variable | Default | Effect |
| --- | --- | --- |
| `RUST_WORKSPACE_EXCLUDE` | `--exclude sw-guestd` on macOS, empty elsewhere | Keeps the Linux-only guest agent out of the Mac's workspace clippy and tests |
| `RUST_SLOW_COMMIT_MS` | 6 | The delay `rust-test-slow-commits` passes |
| `NEXTEST_VERSION` | 0.9.152 | The cargo-nextest `rust-test` and `rust-sweep` need; older or missing, they fall back to `cargo test` |
| `DEV_LOOP_SUITES`, `DEV_LOOP_SUITE_RUNS` | 1, 2 | Whether `dev-loop-measures` times the test suites, and how many runs it judges each on |
| `MUTANTS_VERSION` | 27.1.0 | The cargo-mutants `mutants-kernel` installs and runs |
| `MUTANTS_JOBS`, `MUTANTS_JOBSERVER_TASKS` | 4, 8 | Mutants built and tested at once, and compile jobs across all of them |
| `MUTANTS_ARGS` | None | Narrows `mutants-kernel` to a trial, such as `--shard 1/40 --sharding round-robin` or `--file core/kernel/src/cursor.rs` |
| `MUTANTS_DIR` | `target/mutants` | The tree copies, their builds and `mutants.out` |
| `RUST_FUZZTIME`, `FUZZTIME`, `FUZZ` | 30 (s), 10s, `^Fuzz` | Fuzz time a target, and the Go target filter |
| `SCORECARD` | `tools/bin/scorecard.jsonl` | The scorecard file |
| `SCORECARD_THRESHOLDS` | `tools/testdata/scorecard/thresholds.json` | The thresholds |
| `P7_STORES` | `~/.cache` | The parent of the P7 daemons' store folder; its path must stay at most 52 bytes |
| `P7_RUNS`, `P7_TIMEOUT`, `P7_KIND`, `P7_FLAG` | 3, 20m, quick (`p7-quick`); 1, 90m, full (`p7`) | Set by the two targets |
| `EVAL_STATE` | `tools/bin/eval-state` | Where evaluation runs keep their records |
| `RUNS` | 3 | Agents for `provider-eval` |
| `CUT` | None | The cut `rust-store-fixture` writes |
| `CARGO_DENY_VERSION` and the tool versions | Pinned at the top of `Makefile` | The hook reads the same pins |
| `SOMEWHERE_CODESIGN_IDENTITY` | Unset | Signs the macOS builds with a stable identity |
| `GATES_STORES`, `DOCKER_KILL_RECORD`, `DOCKER_KILL_PASSES` and the other record paths | Under `target/` | Output locations |
| `BASE`, `PLAN` | The merge base with `origin/main`; unset | For `smoke` and `targeted`: the base the change is measured from (`BASE=HEAD` takes the working tree alone), and `PLAN=1` prints the choice without running it |

Script arguments: `wait-quiet-host.sh [MAX_LOAD] [MAX_WAIT_SECONDS]`, default 5 and 1,200.

### Build profiles

Since 17 November 2026, dev and test builds keep line tables only for the workspace's crates and
no debug information for dependencies (`[profile.dev]` in `Cargo.toml`). A panic and a
backtrace still name the file and line, and `target/debug` after the workspace's tests is
7.3 GB, not 18.9 GB ([Timings](#local-linux)). A debugger that needs variables and types
builds with `cargo build --profile debugger`, full debug information for every crate, into
`target/debugger`.

Since 17 November 2026, Linux x86_64 builds link with mold, and every `dist` build passes
`--config .cargo/dist.toml` to keep GNU ld ([contributor guide](README.md#the-mold-linker)).

## Options for optimising

The ranking is decided by the orchestrator under the owner's delegation of 14 November 2026. It
puts first what saves the most time for the least risk to what the gates prove. The owner can
overturn it.

| Rank | Option | Expected gain | Risk | How to measure |
| --- | --- | --- | --- | --- |
| 1 | Build the test daemons and the Docker bundle with an optimised profile that keeps debug assertions (built as four SHA-256 crates at `opt-level = 3`, `93a83974`) | Measured: a start from about 4.3 s to 0.3 s. Estimated: 40% of the kill gate and less in every harness gate | A bug that only shows in an unoptimised build is missed; build time rises once | Seconds a kill from `record.json`, before and after, per scenario |
| 2 | A resumable kill gate that records each passed scenario and runs only what is left (built, not yet run live) | A failure costs one scenario, not the run. On 14 November the lost reruns were 180 min and 2,792 s | A resumed run mixes commits; the record must name each scenario's commit | Time from a failed run to a full pass |
| 3 | Run kill gate scenarios in parallel, each with its own label and home (built, not yet run live) | Estimated: fork and pool-fill alone set the floor, about 4,300 s against 12,905 s before the restart fix | Engine load raises the restart p95 lines; the global lock and label must split | Wall time and each scenario's restart p95 against the 10 minute budget |
| 4 | Keep the Rust target directory outside the checkout on each self-hosted runner, or check out without cleaning | `make rust` in CI from about 1,600 s towards the 434 to 527 s seen warm; most of the Mac's 1,600 to 2,450 s `build-all` | Stale artefacts; disk on a 95% full volume; two jobs sharing one directory wait on Cargo's lock | CI step times over five runs |
| 5 | Run `mac-app` and `test (macos)` only when Mac code changes (`clients/macos`, `clients/core`, Darwin files, the contract), and nightly otherwise | About 7,800 s of the Mac runner per push; CI wall time from about 2 h 10 min to the Linux runner's hour | A Mac-only failure, such as F165, F175 or F177, is found a day late | Mac failures first seen in the nightly run |
| 6 | Test selection by changed crate: `cargo test` for the changed crates and their reverse dependencies from `cargo metadata` (built as `targeted`) | Iteration in seconds to minutes instead of 434 s and more | A workspace file or feature change escapes; keep `rust` in CI | Time to a green targeted check; defects first found by CI |
| 7 | Split the slowest Go packages, or run the race detector only where code is concurrent | The race step from about 700 s towards the next slowest package on the runners | Fewer races found | `go test -json` elapsed per package |
| 8 | Shard the sweeps: one test per scenario file, run in parallel | Sweep time divided by the cores; the sweep is one test today | More memory; the scorecard line must sum the shards | Time of `rust-sweep` and `rust-power-loss` |
| 9 | Kill the Docker fork and pool-fill at a sample of boundaries per push, at every boundary at a cut, as `SOMEWHERE_FIRECRACKER_TRACKD_FORK_EVERY` does on Firecracker | Up to 8,400 s of the 12,905 s when they are sampled | Coverage at boundaries not sampled; the cut run keeps all | Kills and time per scenario |
| 10 | Target directory hygiene: prune old artefacts, share one target directory between the hook and the checkout | Tens of GB: 49 GB in `target`, 23 GB in the hook's cache | A colder hook | `du`, and free space against the 64 GiB floor |
| 11 | Drop the redundant checks listed below | About 45 s for `client-core`, part of `guestd-rust`, two cargo tests in `contract-check` | None found | CI job times |
| 12 | Done in phase 7 item D: F36 is held as a known failure, and `p7-run` runs every step, so the nightly full run measures the rest | No time; the nightly run gives a signal again | A known failure hidden | The nightly result |
| 13 | Run independent `pre-push` targets in parallel with `make -j` | Some of 2,562 s; Cargo's lock serialises the Rust targets | Load-sensitive tests (F177) and the scorecard lines fail under load | `pre-push` time and its flake rate |

### Checks that repeat each other today

- `client-core` repeats `rust`: `clients/core` is a workspace member, so `rust-fmt`,
  `rust-clippy` and `rust-test` already format, lint and test it. The CI job adds nothing.
- `guestd-rust` repeats `rust` on Linux for format, clippy and tests. Only the musl build and
  `TestExternalAgent` are its own.
- `contract-check`'s two cargo tests are part of `rust-test`, and `TestContractSamples` is part
  of `test-race`. Only the regeneration diff of the Go contract types is its own. CI's `rust` job
  runs it since 15 November 2026.
- The `test` job's "Formatting" step repeats `fmt`, and its `go vet` repeats part of `lint` if
  the lint configuration enables `govet` (not checked).
- The release `verify` job repeats the CI checks on the tagged commit. That is deliberate.
- The hook's per-crate clippy repeats part of `rust-clippy`. That is deliberate: it is earlier.

### Gaps today

- Closed on 15 November 2026: no CI job ran `make contract-check`, and the path filter of Somewhere CI
  named neither the Rust workspace nor its configuration files, so a push that changed only the
  Rust daemon started no CI run. The `rust` job now runs `contract-check`, and the workflow has no
  path filter.
- Closed on 17 November 2026: `pre-push` did not run `statecharts`, `client-core`,
  `guestd-rust`, the static drift audit, `database-rollback` or the scorecard checks.
- The release workflow does not run `rust` or `swd-rust`.

## The owner's policy of 15 November 2026

The owner set this policy on 15 November 2026:

1. Full gates run only at a milestone cut, and only with the owner's explicit permission. The full
   gates are `make pre-push`, the whole `live-docker-kill`, the Mac gate
   (`make rust swd-rust` on the Mac) and the live
   Firecracker gates.
2. Iteration uses small targeted checks: the hook, the static check for the changed language, the
   changed crate's or package's tests, and a live scenario by name
   (`SOMEWHERE_DOCKER_KILL_ONLY=<scenario>`) when the change touches it.
3. A failed full gate is resumed, not restarted. The kill gate does it itself from its pass
   records. Any other gate is resumed by hand: rerun only the targets that did not pass, at the
   same commit, and record each part's commit.

CI is not changed by this policy. Since 17 November 2026 it runs on release tags only, so check a
commit by hand before tagging it.

## Built, not yet run live

These changes were built on 15 November 2026 and folded into the rest of this report. They have
unit tests only. The owner's rule of 15 November 2026 leaves the kill gate to a run they permit.

1. **The dev-profile fix for the restart cost** (`93a83974`). Measured on the harness alone: a
   start from 4,234 to 4,311 ms to 286 to 347 ms. Not yet measured in a kill gate run.
2. **The kill gate's instance per scenario, parallel scenarios, pass records and event log.** Unit
   tests cover the plan, the resume key, the record, the start order and the event log's gap
   rule with a fake stream: a break inside a row with a full history recovers the lost events, a
   break with a truncated history leaves the row not judged, a break outside every row changes
   nothing, the stream's start is a gap, and a decode error is a break.
3. **`make smoke` and `make targeted`**, run and timed (see the inventory), and the
   CLI's black-box check renamed `cli-smoke`.
4. **The agent guidance in three tiers**, in `AGENTS.md` (`CLAUDE.md` links to it).
5. **The CI path fix and `contract-check` in the `rust` job.** Checked with actionlint and zizmor;
   no CI run has used them yet.
6. **The Firecracker gates at once** (16 November 2026): the lock for each machine, a machine for
   each scenario, parallel scenarios, pass records and `live-firecracker-all`. Unit tests cover
   the lock modes on real lock files, the watch for other gates, the runtime's identity, the
   choice of scenarios, each scenario's own machine and lock, a track D row's truth with another
   machine's records beside it, the width, a fork keyed apart and the record. See
   [The live Firecracker gates](#the-live-firecracker-gates) for the first run.

The first permitted run should be
`SOMEWHERE_DOCKER_LIVE=1 SOMEWHERE_DOCKER_KILL_PARALLEL=1 SOMEWHERE_DOCKER_KILL_ONLY=stop make live-docker-kill`,
then the same again, then the whole gate at the default width with `SOMEWHERE_DOCKER_KILL_FRESH=1`.
Watch for these:

- The plan at the start names every scenario "runs now", and the second run of `stop` names it
  "carried over from run ...".
- `docker ps -a --filter label=dev.fairlycertain.somewhere.instance` shows each scenario's containers under
  its own instance and prefix, and none once a scenario ends.
- No row is "not judged". A log line "may have lost events in this row's window" means the stream
  broke in a row and the row was judged from the engine's history; a "not judged" row means that
  history did not reach back to the row's start. Either is the event log's first evidence under
  load, and a run with many of them needs a narrower width.
- No row fails on an engine count, such as "succeeded with 0 start, not 1": that would mean the
  live log missed events outside every gap, which the design holds impossible.
- No scenario fails its setup on a timeout: `launchWait` (60 s), the 3-minute settle and the
  2-minute wait for a death hold under load.
- `/tmp` keeps room: up to four homes of about 160 MB, and every failed scenario's home is kept.
- The settled timings in the record are near 0.3 s a restart, not 4 s, and the record says that
  the scorecard got none from a parallel run.

## Not verified

- The orchestrator's figures of `rust` at 882 s, `swd-rust` at 443 s and the Mac's
  `rust swd-rust` at 2,139 s are in no record found. The records give the figures in the
  tables above.
- The per-scenario times of the kill gate are derived from the creation times encoded in each
  row's Operation ID. They include setup and dry runs and assume the scenarios ran in order with
  no gap. The pool-fill span ends at the scorecard's write time. Delete and delete-running rows
  name no Operation and are not split.
- The share of the kill gate spent on daemon restarts (about 43%) is an estimate from about 4 s a
  start and two starts a kill. It was not measured.
- The kill gate's length after the restart fix (about 1 h 50 min one at a time, 40 to 60 minutes
  four at once) is an estimate. No kill gate has run since the fix.
- The event log's gap rule and the parallel scenarios have not run against the engine.
- The Firecracker gates at once, their parallel scenarios and their pass records have not run
  against the runtime. The 32 GiB of disk a Firecracker scenario is allowed is not measured.
- The savings of the four cuts of 16 November are estimates from the profile of one kill: about
  10 s a kill from the launch history once the runtime is installed again, about 9 s a retire
  row from its seal, 1 to 7 s a row from the reset's observation, and about 150 s from the start
  machine's delete.
- That `actions/checkout` cleans `target/` on every run is read from the workflow's comment on
  `mac-app` and the nightly log, not from the runner's configuration.
- Why `test (macos)` in run 43750563330 waited 6,833 s with no step, and who cancelled that run.
- The cause of the `fork-dry` setup failure (F187 and the orphan harness fit; neither is proven).
- The cause of F153.
- Whether `go vet` in the `test` job repeats `lint`.
- The gains in [Options for optimising](#options-for-optimising) are expectations. None was
  measured.
- Timings of `statecharts`, `dead-code`, `vulncheck`, `test-installer` and the hook were not
  measured apart, except where a CI step recorded them.
- The Mac's figures after `d46381c6`: the full Mac gate was not run after that commit.
