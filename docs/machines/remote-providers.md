# Remote compute providers

Somewhere runs machines across both local providers (`firecracker`, `apple`, `docker`) and remote compute providers (such as `boat` and `@somewhere/provider-sdk` plugins) through the same `swd` Views and Intents.

## 1. Check providers, prices, quotas and benchmarks first

Before creating any remote machine, inspect live economics, capacity caps, base snapshots and benchmark telemetry:

```bash
sw provider list
```

Each row shows:

- **Instance, owner & kind** (`local*` is the primary local provider; enrolled peers appear with their `OWNER` daemon in fleet mode; named profiles such as `boat-small`, `boat-core`, `boat-full` bind a provider kind to a specific tier, TTL and base snapshot).
- **Data locality** (`LOCALITY` reports `region`, `residency` such as `eu`/`us`, and legal `jurisdiction`, which `placement.plan.v1` enforces across local and federated peers).
- **Billing model & tier rate** (`local_free` at `$0.000/h`, `included_pool`, or `payg`, plus the profile's hourly USD rate).
- **Allowance & live quotas** (remaining included pool, wallet balance, running sandboxes, saved snapshots, daily starts).
- **Base snapshot & observed benchmark** (`from <snapshot>` and the latest `sw provider bench` boot, exec RTT and HTTP/2 load timings when available).

Prefer `local_free` over `included_pool` over `payg` unless the user asks for a remote or cloud machine. Pick the smallest profile that fits the workload (for example `4096 MiB` / `8192 MiB` for standard app checks; `16384 MiB` when running extra microservices).

To plan placement with explicit memory, locality or cost requirements across local and federated providers (`sw mcp call` takes the JSON payload as a positional argument):

```bash
sw mcp call placement.plan.v1 '{"memory_mib":8192,"residency":"eu","providers":["boat-small","boat-core","daytona"]}'
```

## 2. Create, wait, and verify readiness

Create a machine on a chosen provider instance through `swd` using `sw machine create --instance`, then wait for its HTTP endpoints with `sw machine wait`:

```bash
sw machine create app-check --instance boat-small
sw machine wait boat-small/app-check --port 30000 --path / --path /api/health --timeout 120
```

Make several at once with `--count`. This makes `render-1` to `render-6`, prints one line per machine as it settles, and exits non-zero naming any that failed (`-o json` gives one document with `machines` and `failed`):

```bash
sw machine create render --count 6 --instance boat-small
```

Some providers limit how many machines may start in a minute, an hour or a day. When a create meets that limit, `sw` says so in one line on stderr, waits and tries again. It keeps trying for up to `--start-wait` (default 5 minutes, `0` fails at once), and a batch shares one wait and then sends its creates a second apart. It fails straight away with `SW_PROVIDER_RATE_LIMITED` when the provider says starts open again later than that. It never pays for extra starts or suggests it. `--no-wait` returns before the provider has answered, so nothing is tried again. Run a batch again with the same `--key` to follow what it already made and try again only the ones the limit refused.

Equivalently, call `machine.create.v1` directly (for example to supply `--key` or `dry_run`):

```bash
sw mcp call machine.create.v1 '{"instance":"boat-small","machine":"boat-small/app-check"}' --key create-app-check
```

Or deploy a declarative stack with a provider-agnostic blueprint:

```bash
SOMEWHERE_PROVIDER=boat-core SOMEWHERE_MACHINE=demo-app sw env up blueprints/starter-vite.env.ts
```

Remote profiles that boot from a sealed golden snapshot start their enabled systemd services automatically on boot (typically 15–45 seconds for core services, or 60–120 seconds for full microservice profiles). `sw machine wait` replaces ad-hoc shell polling loops across all compute providers.

## 3. Open or inspect the machine URL

Use `sw machine url` across any local or remote provider:

```bash
# Print the clean URL (strips preview tokens so credentials never leak into logs)
sw machine url boat-small/app-check

# Straight after a start: hold until the machine has an address
sw machine url boat-small/app-check --wait 1m

# Hold until something answers on that port too
sw machine url boat-small/app-check --port 3000 --wait 2m

# Open directly in your desktop browser (mints a short-lived token when needed without printing it)
sw machine url boat-small/app-check --open

# Print a one-click tokenized preview URL locally (never paste the output into chat or git)
sw machine url boat-small/app-check --token

# Forward a remote guest port (HTTP + WebSockets) onto local loopback with auth handled in memory
sw machine forward boat-small/app-check 30000 --listen-port 18080
```

With `--port`, `--wait` asks the address itself. An HTTP 502, 503 or 504 does not count as an answer, because a provider's edge sends those while nothing listens. It asks from inside the machine for providers whose addresses need auth headers, and there a service that is not HTTP, such as a database, counts as up once it accepts a connection. Use `sw machine wait` instead when a path must answer 2xx or 3xx.

Guest services reached through `sw machine forward` or remote preview URLs must bind `0.0.0.0:<port>` (not `127.0.0.1`); `sw machine wait` warns if a remote service only listens on loopback, and `sw machine forward` prints a bind hint if the edge returns HTTP 502/503.

Every `sw` machine command (`sw machine inspect`, `sw machine url`, `sw machine forward`, `sw machine cp`, `sw machine stop`, `sw machine start`, `sw exec`, `sw fleet sleep`, `sw machine destroy`) accepts bare names (when unique), `kind/name` (such as `boat/app-check`), and `instance/name` (such as `boat-small/app-check`).

## 4. Run commands, copy files, and verify services

Run commands or local scripts inside the guest through `swd` (pass `--timeout <seconds>` for long builds; Boat streams commands beyond 540 seconds detached so builds past 600s never cut off; when launching a background daemon inside the guest, redirect stdio with `</dev/null >/tmp/app.log 2>&1 &` so `sw exec` returns immediately):

```bash
sw exec --timeout 90 boat-small/app-check -- curl -sS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:30000/
sw exec boat-small/app-check --script ./setup.sh

# Copy files in either direction with SHA-256 verification across any provider
# (--resume continues interrupted downloads; --no-network forbids direct/rendezvous network routes)
sw machine cp ./archive.tar.gz boat-small/app-check:/tmp/archive.tar.gz
sw machine cp boat-small/app-check:/tmp/artifact.apk ./artifact.apk --resume
sw machine cp boat-small/builder:/tmp/out.bin apple/runner:/tmp/out.bin

# Sync directories incrementally (push, pull, two-way, or dry-run --plan)
sw fs sync boat-small/app-check ./src src --incremental
sw fs sync boat-small/app-check ./out out --pull --plan
sw fs sync boat-small/app-check ./work work --two-way --conflict=keep_both

# Inspect/resume/cancel tracked transfers and publish/materialize durable Context artifacts
sw transfer ls
sw transfer show <transfer-id>
sw artifacts publish boat-small/builder dist/app.bin
sw artifacts materialize <artifact-id> apple/runner dist/app.bin
```

For multi-service remote sandboxes, a single-port ingress proxy (for example port `30000`) routes frontend and API paths through remote edge HTTPS with HTTP/2 + gzip, avoiding multi-sandbox identity clashes and direct-port firewall blocks.

## 5. Split one job over many machines

`sw fanout` is for work that falls into pieces that do not need each other, such as rendering
a film in parts, running a test suite in shards or processing a list of files. It makes the
machines, hands out the pieces, brings the results back and destroys the machines:

```bash
sw fanout --machines 16 --provider boat --sync . --setup 'npm ci' \
  --jobs 0-33 --collect 'out/{n}.*' --out frames -- node render.js --part '{n}'
```

- **Jobs.** `--jobs` takes numbers, ranges and names: `0-33`, `001-120`, `1,4,intro`. `{n}` stands
  for the job in the command and in `--collect`, and the command also sees it as `$SW_JOB`.
  Write `'{n}'` in quotes: zsh reads a bare `{n}` before a redirection as its own. A command
  given as one argument with a space in it runs in a shell.
- **Machines.** They are made without credentials, never more than there are jobs, and each
  starts on its first job as soon as it is ready. A provider that says too many machines started
  this minute is waited for. One that says so for the hour is not: the run goes on with the
  machines it has. `--memory-mib` asks for larger machines, as in `sw machine create`.
- **The folder.** `--sync` sends what Git would, so `.gitignore` is respected, even outside a
  repository. `--include` adds ignored files, such as a model or a build.
- **Failures.** A job whose machine fails moves to another, and a new machine takes the place of
  the lost one when jobs still wait. A command that fails is run once more (`--retries`). The
  exit status is not zero when any job never succeeded, and each such job is named with the end
  of what it printed.
- **Slow jobs.** Once machines are idle, a job that is a quarter, and at least 2 seconds, over the
  usual time gets a second copy. The first to finish is kept and the other is stopped, at the
  latest when its machine is given another job. Pass
  `--no-copies` when a job must not run twice, for example because it writes to a service.
- **Results.** Files are written under `--out` by their path below the last folder the pattern
  names in full, so `out/{n}.*` gives `frames/3.mp4`. No file of a job appears there until all of
  them have arrived and match their checksum. `--logs` keeps what each job printed. Before each
  job, whatever `--collect` matches on the machine is deleted unless `--sync` sent it, so that an
  earlier job's files are never taken for this one's. Links are followed inside the folder only:
  a job that left one leading out says how many were left out.
- **Cost.** A provider that bills for each machine needs `--allow-payg`. The machines are destroyed
  at the end, after an error and on Ctrl-C. The results are printed as soon as the last job ends,
  and the command then waits for the machines to go. It tries a delete again when the provider is
  busy, and fails and names any machine that is left. `--no-wait` ends the command once `swd` has
  begun every delete. `swd` tries each once, so look at `sw operation list --state failed` afterwards.
  A machine that is left goes on costing money. When `swd` and `sw` are of different builds, the
  command always waits.

While a job is being worked on, run it with `--reuse`. The first run makes the machines and
`--keep` leaves them up. The next sends only the files that changed, and runs the setup command
again only when it or a file did. With `--keep`, machines from before the run are never destroyed,
also not when the setup command fails or on Ctrl-C. Leave `--keep` out of the last run, and the
machines go:

```bash
sw fanout --reuse film --keep --machines 8 --sync . --setup 'npm ci' --jobs 0-33 \
  --collect 'out/{n}.*' --out frames -- node render.js --part '{n}'
```

`-o json` prints each job and machine with its times. The machine times are sums over all the
machines, and `collect` includes the call to the machine as well as the files.

`sw dev fanout` is another command: it runs this repository's own checks on copies of its checkout.

## 6. Stop and delete temporary machines

Always destroy temporary cloud sandboxes before handover so they stop consuming included pool hours or wallet budget. For a running machine with no uncommitted work, `sw machine destroy --yes` scans the guest, stops it cleanly if the provider requires a stopped state, and deletes it in one step:

```bash
sw machine destroy boat-small/app-check --yes
```

If a machine was already stopped (with `sw fleet sleep`), pass `--force` to confirm deletion without a live repository scan:

```bash
sw machine destroy boat-small/app-check --yes --force
```

`swd` refreshes the `providers` View automatically after create, stop, delete, and checkpoint operations; check `sw provider list` (or `--refresh` for an immediate synchronous poll) to confirm `0/... running`.

## 7. Benchmark and seal reusable snapshots

Run repeatable provider benchmarks (parallel boot, exec RTT, ingress waterfall, zero-leak teardown) with rolling 7-day regression checks:

```bash
sw provider bench boat --mode generic
sw provider bench history boat
```

Before capturing a reusable golden snapshot on any remote VM, run your workload's guest seal helper so host-unique Tailscale state and temporary SSH keys are stripped, systemd services are stopped cleanly while staying enabled for fresh boots, and no git remote carries embedded credentials.

## 8. Supported remote compute and network providers

Somewhere ships twelve `@somewhere/provider-sdk` compute bundles under `providers/compute/` (the eight full-lifecycle remote cloud providers below, `fly-machines` for existing Fly apps, and local bundles `podman`, `boxlite`, and `browser-unkernel`), plus two network/VPN gateway bundles under `providers/network/` (`vpn-boat`, `vpn-gcp`) and three ingress bundles under `providers/ingress/`. To author a new provider kind, follow the [TypeScript provider SDK guide](../../sdk/ts/provider-sdk/GUIDE.md) or the [Rust `sw-sdk` guide](../../sdk/rust/GUIDE.md).

| Provider | Bundle | Isolation | Stop / start persistence | Preview URL | Billing model | Reference rate |
| --- | --- | --- | --- | --- | --- | --- |
| Boat.dev | `providers/compute/boat` | MicroVM | Disk persists; RAM cleared | Edge HTTPS (`H2` + gzip, `_token`) | `included_pool` (`box_20`) / `payg` | `small` `$0.018/h`, `default` `$0.036/h`, `large` `$0.072/h` |
| Google Compute Engine | `providers/compute/gcp` | KVM VM | Persistent boot disk retained | Tailscale / forwarded port | `payg` | Zone/machine-type dependent (e.g. `e2-standard-4`) |
| exe.dev | `providers/compute/exe` | Persistent Linux VM | **RAM + disk hibernation** (`pause` / `resume`, `$0` paused CPU/RAM) | Shared HTTPS (`https://<vm>.exe.xyz`) | `included_pool` / `payg` | Plan-included persistent VMs |
| Daytona | `providers/compute/daytona` | Container (`overlay`) | Disk persists; RAM cleared | Proxy HTTPS (`H2`, `X-Daytona-Preview-Token`) | `payg` (`$200` signup credit) | `small` (1 vCPU / 1 GiB) `$0.067/h`, `medium` (2 / 4) `$0.166/h` |
| Vercel Sandbox | `providers/compute/vercel` | Firecracker microVM | Auto-snapshot disk on stop; RAM cleared | Edge HTTPS (`H2` + gzip, public route) | `payg` (active CPU + RAM) | `2vcpu-4gb` `$0.341/h` active (`$0.085/h` idle RAM) |
| E2B | `providers/compute/e2b` | Firecracker microVM | **True RAM + disk hibernation** (`$0/h` paused) | Edge HTTPS (`e2b-traffic-access-token` or public) | `payg` (`$100` Hobby credit) | `base` (2 vCPU / 512 MiB) `$0.109/h` |
| InstaBox | `providers/compute/instabox` | Linux VM | **RAM + disk pause** (`suspend` / `resume`; idle machines pause after 30 minutes) | Edge HTTPS (`Authorization: Bearer` port token, or public) | `included_pool` on Free (one machine in any state, 4 vCPU / 8 GiB, `$0`) / `payg` | `4vcpu-8gb` `$0.034/h` on paid plans |
| Modal | `providers/compute/modal` | gVisor container | Snapshot-on-stop via bridge; RAM cleared | Encrypted tunnel (`*.w.modal.host`, `H1.1`) | `payg` (`$30/mo` Starter credit) | `small` (1 core / 1 GiB) `$0.166/h` |

> **Code-Mode vs POSIX compute:** `Logfire` / `pydantic-monty` executes sandboxed Python with host callbacks (`~34ms` warm round-trip) rather than a POSIX shell, filesystem, or network stack. It belongs in Somewhere's quasi-codemode programme runtime rather than `providers/compute/`.

### Existing Fly Machines

The [Fly Machines bundle](../../providers/compute/fly-machines/README.md) enrols explicit Machine IDs in one Fly app and supports inventory, wake and stop. Use the bundle guide to configure the app-scoped credential and pin machine versions. Live Fly verification is pending.

### Building and installing a provider bundle

Each bundle compiles to a standalone native binary and installs into the bundle store, `~/.local/state/somewhere/bundles/`:

```bash
# Install workspace dependencies once at the repository root
bun install --frozen-lockfile
# Example: build, test, and install Daytona (repeat for boat, gcp, exe, vercel, e2b, instabox, modal)
(cd providers/compute/daytona && bun test && bun run build)
sw provider install providers/compute/daytona
```

`swd` keeps running the generation it has until it restarts, and `install` restarts nothing. It prints the generation installed, the one running now and the command that switches:

```
Installed sw-kind-daytona into ~/.local/state/somewhere/bundles/sw-kind-daytona.
  installed: sha256:22943ae6...
  running:   sha256:d3570b36...
swd keeps running the old one until it restarts. To switch: systemctl --user restart swd.service
```

`sw provider list` and `sw doctor` warn while a provider runs a generation other than the installed one. They also name copies in `~/.config/somewhere/bundles/`, where older releases installed, that the store hides.

Store credentials in `~/.config/somewhere/secrets.env` (`0600`, never committed or printed):

- **Google Compute Engine (`gcp`):** Authenticated via `sw-broker`'s `gcp_bearer` source (`sw admin accounts login gcloud`); set `project` and `zone` in `~/.config/somewhere/config.toml`.
- **exe.dev (`exe`):** `EXE_DEV_API_KEY` (injected by `sw-broker` on `https://exe.dev/exec`).
- **Daytona:** `DAYTONA_API_KEY` (EU accounts route toolbox traffic through `https://proxy.app-eu.daytona.io/toolbox`; snapshot retirement requires the `delete:snapshots` API key scope).
- **Vercel Sandbox:** `VERCEL_TOKEN` (set `team_id` and `project_id` in the instance config in `~/.config/somewhere/config.toml`; non-secret identifiers).
- **E2B:** `E2B_API_KEY` (used by `sw-broker` for both `api.e2b.app` and `sandbox.e2b.app`; per-sandbox `envd` access tokens remain strictly in provider memory and are never written to receipts).
- **InstaBox:** `INSTABOX_API_KEY` (an `ibk_` key, sent as `X-API-Key` by `sw-broker` to `https://api.instabox.sh`). Give the key `machines:write`, `machines:delete` and `images:write`. A Free workspace holds one machine in any state, so `allocate` refuses while one exists; delete it first. Free also allows 3 starts a minute, and a resume counts as a start. Private preview port tokens stay in provider memory.
- **Modal:** Deploy the thin HTTPS REST bridge in `providers/compute/modal/bridge/app.py` once (`modal secret create forge-modal-bridge MODAL_BRIDGE_TOKEN=... && modal deploy providers/compute/modal/bridge/app.py`), configure `[destinations.modal]` with `base = "https://<your-workspace>--forge-modal-bridge-api.modal.run"` in `~/.config/somewhere/config.toml`, and store `MODAL_BRIDGE_TOKEN` in `~/.config/somewhere/secrets.env`. The bridge scales to zero (`$0` idle cost) and lets `sw-broker` mediate all traffic with a single bearer secret while keeping `MODAL_TOKEN_ID`/`MODAL_TOKEN_SECRET` off the bundle process.

### Example `config.toml` instance profiles

```toml
[instances.daytona]
kind = "daytona"
[instances.daytona.config]
size = "small"
region = "eu"
auto_stop_minutes = 15
expose_ports = [30000]
max_memory_mib = 8192

[instances.vercel]
kind = "vercel"
[instances.vercel.config]
team_id = "team_..."
project_id = "prj_..."
runtime = "node24"
vcpus = 2
timeout_seconds = 300
expose_ports = [30000]
max_memory_mib = 8192

[instances.e2b]
kind = "e2b"
[instances.e2b.config]
template = "base"
timeout_seconds = 300
allow_public_traffic = false
expose_ports = [30000]
max_memory_mib = 8192

[instances.instabox]
kind = "instabox"
[instances.instabox.config]
# Free creates from agent-browser (default), android or omarchy only.
expose_ports = [30000]
max_machines = 1

[instances.modal]
kind = "modal"
[instances.modal.config]
size = "small"
timeout_seconds = 300
expose_ports = [30000]
max_memory_mib = 16384
```

### Provider-agnostic benchmarking

`sw provider bench` runs the generic Somewhere CLI benchmark suite against any configured instance and writes results to `~/.local/state/somewhere/benchmarks/<instance>.jsonl` (automatically surfaced by `sw provider list`):

```bash
sw provider bench daytona --mode generic
sw provider bench vercel --mode generic
sw provider bench e2b --mode generic
sw provider bench instabox --mode generic
sw provider bench modal --mode generic
sw provider bench history daytona
```

## 9. Authoring & Conforming a New Compute Provider

Use this end-to-end checklist when building an external Bundle Protocol 2 compute provider or adding a new bundle under `providers/compute/<kind>/`:

1. **Scaffold the package** with `sw provider new`:
   ```bash
   # Out of tree, in a directory of its own:
   sw provider new /path/to/sw-kind-acme --kind acme --lang ts
   # In tree, inside a Somewhere checkout:
   sw provider new providers/compute/acme --kind acme --lang ts --in-tree
   ```
   Pass `--lang ts` for TypeScript/Bun on [`@somewhere/provider-sdk`](../../sdk/ts/provider-sdk/GUIDE.md) (compiled to a standalone binary with `bun build --compile`) or `--lang rust` (the default) on [`sw-sdk`](../../sdk/rust/GUIDE.md).
   A TypeScript scaffold has the in-tree layout either way: the kind in `src/provider.ts`, its entrypoint in `src/index.ts`, a passing `bun test` in `test/provider.test.ts`, a `package.json` with `bin`, `scripts.build` and `scripts.test`, and a `tsconfig.json` covering `src` and `test`.
   Out of tree, it depends on `@somewhere/provider-sdk` by absolute `file:` path and brings its own `@types/bun`.
   `sw provider new` refuses a directory inside a Somewhere checkout unless you pass `--in-tree`.
   `--in-tree` takes TypeScript only and a directory at `providers/<family>/<kind>`.
   The kind then imports the checkout's SDK source by relative path and extends its `tsconfig.json`, as the other in-tree kinds do.
   It uses the checkout's root `bun install --frozen-lockfile` rather than a `node_modules` of its own.
2. **Implement `@somewhere/provider-sdk` verbs, economics, and exec hardening**:
   - Define the provider via `defineComputeProvider` (`verbs`, inline draft 2019-09 `configSchema` without `$ref`, `describe.constraints`, every outbound HTTPS or Unix target in `describe.destinations`, and `economics(cx)` reporting `billing_model`, `hourly_rate_usd`, and live quotas).
   - Send all outbound traffic through `setup.net.http(...)` or `setup.net.createBrokerFetch(...)` (bundles run in a network-isolated sandbox without ambient environment secrets), forward `cx.key` as the upstream idempotency key on every write, and resolve `lookup(cx, attempted)` from upstream state rather than in-process memory.
   - Reuse `@somewhere/provider-sdk`'s exec-hardening primitives (`ExecConcurrencyGuard`, `waitForExecReady`, `stageStdinVerified`, `buildStagedScriptRunCommand`, `runDetachedWithDrain`, and `EventualConsistencyCache`) so `allocate`/`start`/`restore` verify `/bin/true` readiness before reporting `running` and large or long-running `run` commands do not truncate or stall.
   - When the provider serves `"run"`, declare `describe.fileTransfer: true` and wire a `FileTransfer` adapter on the instance (`createBrokerStreamFileTransfer` over `setup.net` streaming when the upstream API exposes binary file endpoints, or `createExecFallbackFileTransfer` for exec-only providers). Never advertise `binary_stream: true` unless bytes actually stream through `sw-broker` (`requestStream` / `downloadInto` / `uploadFrom`), and never call raw `fetch(...)` inside provider source files. Pass the same file endpoint to `wrapCommandWithStdin` as `upload` (`uploadToEndpoint` sends it), so a large stdin, which every `sw machine cp` and `sw fs sync` chunk is, goes in one request and not in 32 KiB execs. An exec call that takes stdin should set `chunksOnStdin`.
3. **Configure `conform.yaml` and pass `sw provider conform`**:
   - Declare `configuration` (plus optional `spec`, `seeded`, `no_partial`, brokered `credentials` environment-variable mappings, and test `roots`) in `conform.yaml`.
   - Run `sw provider conform <dir>`: builds the bundle executable, writes `manifest.json` and `schemas.json`, and runs `sw-conform` (including `Line::FileTransfer` capability truthfulness, unsafe-path refusal, stopped-machine `NotRunning`, and round-trip integrity) with pipe/broker fault injection and process restarts, recording `target/sw-conform/report.json`.
4. **Wire cross-lane CLI registration** (required for in-tree providers under `providers/compute/<kind>/` and enforced in `make smoke` by [`checktier_tests.rs`](../../tools/crates/checks/tests/checktier_tests.rs)):
   - Add `<kind>` to `default_machine_username` in [`clients/cli-compute/src/machine/mod.rs`](../../clients/cli-compute/src/machine/mod.rs) (and to `is_local_compute_provider` when `residency: "local"` and allocatable).
   - An out-of-tree kind needs no CLI change: `sw machine inspect` shows its user as `-`, and `sw` builds no SSH target for it, rather than guess a user.
5. **Install the bundle and register instances**:
   ```bash
   sw provider install <dir> --instance acme-eu --allow-destinations
   # Register additional instances of an installed bundle at any time:
   sw provider add acme --instance acme-us
   sw provider list --refresh
   ```
   `sw provider install --instance <id>` copies the executable, `manifest.json`, `schemas.json`, and matching conformance report digest into `~/.local/state/somewhere/bundles/<bundle>/`, registers the instance in `~/.config/somewhere/config.toml`, and prints the command that restarts `swd` so it serves the provider.
   When the bundle declares destinations, `swd` grants each one at the module's start as its own `access.grant.v1`, and `policy.yaml` beside `config.toml` must allow that grant.
   `--allow-destinations` adds the statement `daemon-grants-<bundle>` to `policy.yaml` when it is absent.
   It creates the file as a `user` layer with mode `0600` when it is missing, and otherwise keeps the file's statements, comments and mode.
   Without the flag, `install` prints the statement to add by hand.
   `--allow-destinations` refuses `--untrusted`: review a third party's destinations and write its statement yourself.
   Each destination's account must still hold its secret.
