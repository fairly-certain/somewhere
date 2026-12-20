# Dogfooding Somewhere on remote sandboxes

Somewhere can develop, compile, lint, and stress-test itself inside isolated local or remote sandboxes (`boat`, `exe`, `daytona`, `e2b`, `modal`, `vercel`, or local `firecracker`), keeping your host quiet while continuously exercising Somewhere's own lifecycle verbs (`machine.*`, `pool.*`, `placement.*`, `env.*`).

## Route a build

Run `sw compute brief` and `sw provider list` to see which remote instances are healthy and have included capacity. Match the build's architecture, memory and toolchain needs. A full-LTO release link can need more memory than the same project's CI build.

- **Existing worktree binding.** Check `sw dev status` and use `sw dev run -- <build command>` to sync your edits and reuse the remote build cache. To make a new binding, pass a configured warm instance to `sw dev up --provider <instance>`. See [worktree bindings](#5-persistent-per-worktree-delta-sync-sandboxes-remote-devsh--sw-dev).
- **Declared workload.** Preview with `sw offload run <workload> --mode remote --dry-run` and run with `--mode remote` when the placement fits. An ephemeral offload needs a self-contained command or a checkout already in the sandbox. Use a worktree binding to sync local source. `REMOTE=auto` can choose the host.
- **Explicit sandbox.** If the workload tags do not match an available profile, or the initial sync is too large, create a fitting sandbox with `sw machine create <name> --instance <instance> --no-credentials`. For a committed revision, stage a Git archive with `sw machine cp`, then unpack and run the project's commands there with `sw fs run`. A Git archive carries tracked files at the selected revision. Use a synced checkout when the build needs working-tree changes or Git metadata. Provision the sandbox with the project's pinned toolchain and native build dependencies before starting the timer.

Keep the same source and Cargo target paths across builds that reuse a compiler cache in the same isolated sandbox. For concurrent builds, give each writer its own build directory. Copy back the logs and required artifacts, then remove temporary sandboxes and verify their removal with `sw provider list --refresh`.

## 1. Provision a dev sandbox with `@somewhere/alchemy`

[blueprints/somewhere-dev.env.ts](../../blueprints/somewhere-dev.env.ts) is a provider-agnostic blueprint that installs the repository's pinned Rust (`1.100.0` + `x86_64-unknown-linux-musl`, `cargo-nextest`, `cargo-deny`, `mr-boxington` / `mbx` `2.4.0` with its `cargo` shim first on `PATH`; set `MBX_DISABLE=1` to bypass it), Go (`1.26.11`, `golangci-lint`), Bun, `ast-grep`, and `typos` into any provider:

```bash
# Preview the plan on boat.dev or exe.dev
SOMEWHERE_PROVIDER=boat sw env diff blueprints/somewhere-dev.env.ts

# Provision a persistent warm dev sandbox on exe.dev ($0/h paused) or boat.dev
SOMEWHERE_PROVIDER=exe  SOMEWHERE_MACHINE=sw-dev-1 sw env up blueprints/somewhere-dev.env.ts
SOMEWHERE_PROVIDER=boat SOMEWHERE_MACHINE=sw-dev-1 sw env up blueprints/somewhere-dev.env.ts
```

To boot new sandboxes in seconds with warm caches, checkpoint a provisioned sandbox into a golden snapshot (for example `sw-dev`) and bind a named instance profile in `~/.config/somewhere/config.toml` (such as `boat-dev` with `from = "sw-dev"`).

### Shared remote `mbx` cache (Cloudflare R2 / S3)

Both Boat dev sandboxes and `tools/scripts/boat-desktop-qa.py` can share compiled Rust artifacts through a Cloudflare R2 or S3 bucket via `mr-boxington` (`mbx`).

**Environment variables:**

- `MBX_REMOTE_URL` — Bucket or prefix URL (for example `s3://somewhere-mbx-cache/rust`). Allows only `s3://`, `https://`, or loopback `http://` (`localhost`, `127.0.0.1`, `[::1]`); rejects embedded userinfo, query strings, and fragments.
- `MBX_REMOTE_NAMESPACE` — Cache namespace. `blueprints/somewhere-dev.env.ts` defaults to `fairly-certain/somewhere`. `boat-desktop-qa.py` defaults per app (`fairly-certain/somewhere-desktop` and `fairly-certain/plugged-in-desktop`) so `--app both` keeps builds separate.
- `MBX_REMOTE_MODE` — `read-only` (default) or `read-write`. `mbx 2.4.0` downgrades local (non-CI) shells to read-only even with `MBX_REMOTE_MODE=read-write` unless `MBX_REMOTE_TRUST_WRITES=true` is explicitly set.
- `MBX_REMOTE_TRUST_WRITES` — Explicit opt-in required alongside `MBX_REMOTE_MODE=read-write` for trusted writers (`trustWrites: true` in `blueprints/somewhere-dev.env.ts`, or `--mbx-remote-trust-writes` / `MBX_REMOTE_TRUST_WRITES=true|1` in `boat-desktop-qa.py`). Rejected when effective mode is `read-only`. Verify effective policy via `mbx doctor`.
- `MBX_REMOTE_S3_ENDPOINT` — S3-compatible endpoint URL (for Cloudflare R2, `https://<account-id>.r2.cloudflarestorage.com`). Allows only `https://` or loopback `http://`; rejects embedded userinfo, query strings, and fragments.
- `MBX_REMOTE_S3_REGION` — S3 region. Defaults to `auto` only for Cloudflare R2 endpoints (`*.r2.cloudflarestorage.com`). AWS S3 and other S3-compatible providers use their real bucket region; set `MBX_REMOTE_S3_REGION` explicitly if needed.
- `AWS_EC2_METADATA_DISABLED=true` — Exported automatically in `/etc/profile.d/forge-dev.sh` and `boat-desktop-qa.py` so off-EC2 Boat sandboxes never stall probing IMDSv2.
- Credentials (host or `0600` file only, never in `/etc/profile.d/`): `boat-desktop-qa.py` does NOT forward host cache credentials by default (matching `--no-credentials`). Pass `--forward-cache-credentials` to opt in: for `s3://`, it forwards explicitly scoped `MBX_REMOTE_S3_ACCESS_KEY_ID`, `MBX_REMOTE_S3_SECRET_ACCESS_KEY`, and optional `MBX_REMOTE_S3_SESSION_TOKEN` as `AWS_*` (ambient host `AWS_*` vars are forwarded only when both `--forward-cache-credentials` and `--mbx-forward-aws-env` are passed and the corresponding `MBX_REMOTE_S3_*` var is unset). For `https://` or loopback `http://`, it forwards only `MBX_REMOTE_TOKEN`.

**Boat dev sandboxes (`blueprints/somewhere-dev.env.ts`):**

Pass non-secret fields via `createForgeDevBlueprint({ mbxRemote: { url, namespace, mode, trustWrites, s3Endpoint, s3Region } })`. The blueprint writes single-quoted `export MBX_REMOTE_*` lines and `AWS_EC2_METADATA_DISABLED="true"` into `/etc/profile.d/forge-dev.sh` (`0644`), validates URLs to reject credentials/queries/fragments, and rejects secret keys. On login or shell startup, `/etc/profile.d/forge-dev.sh` sources `"${XDG_CONFIG_HOME:-$HOME/.config}/mbx/remote.env"` when it is a regular file owned by the current user (with shell tracing disabled during the source). Place bucket credentials there with locked-down permissions:

```bash
install -d -m 700 "${XDG_CONFIG_HOME:-$HOME/.config}/mbx"
umask 077
cat >"${XDG_CONFIG_HOME:-$HOME/.config}/mbx/remote.env" <<'EOF'
export AWS_ACCESS_KEY_ID='...'
export AWS_SECRET_ACCESS_KEY='...'
EOF
chmod 600 "${XDG_CONFIG_HOME:-$HOME/.config}/mbx/remote.env"
```

**Remote desktop QA (`tools/scripts/boat-desktop-qa.py` / `qa-remote`):**

Set the same `MBX_REMOTE_*` env vars on the host (or pass `--mbx-remote-url`, `--mbx-remote-namespace`, `--mbx-remote-mode`, `--mbx-remote-trust-writes`, `--mbx-remote-s3-endpoint`, `--mbx-remote-s3-region`, plus `--forward-cache-credentials` and optionally `--mbx-forward-aws-env` on `up` or `smoke`). When `MBX_REMOTE_URL` is configured, the harness installs pinned `mbx 2.4.0` (SHA-256 verified), ensures `~/.config/mbx` is `0700`, and writes the remote cache config (and credentials only when `--forward-cache-credentials` is passed) to a harness-managed `0600` `${XDG_CONFIG_HOME:-$HOME/.config}/mbx/boat-qa-remote.env` via `sw fs write --mode 0600 --stream` (which streams without persisting stdin in the daemon journal). The build script installs `trap 'rm -f "$qa_remote_env"' EXIT` so credentials are removed on build exit and never overwrite a user-managed `~/.config/mbx/remote.env` or persist for later `run` scripts, login shells, or `up --reuse` calls. Pass `--no-mbx` or set `MBX_DISABLE=1` to bypass `mbx` completely (emitting `export MBX_DISABLE=1` and clearing stale QA cache vars/files on `--reuse`).

**Secret hygiene and bucket lifecycle:**

- Never put credentials (or credential-bearing URLs) in world-readable `/etc/profile.d/forge-dev.sh` (`0644`). Always keep them in `~/.config/mbx/remote.env` (`0600` inside a `0700` directory) for dev sandboxes, or let `boat-desktop-qa.py` manage the ephemeral `boat-qa-remote.env`.
- Issue separate bucket tokens for `read-only` consumers (the default for PR or untrusted QA runs) and `read-write` writers (trusted dev sandboxes or release builders setting both `MBX_REMOTE_MODE=read-write` and `MBX_REMOTE_TRUST_WRITES=true`).
- Configure a bucket lifecycle expiration rule (for example **7–14 days**, and at least 1 day) on the R2/S3 bucket. `mbx` does not delete remote cache objects itself.

## 2. Optional: back it with a warm `sw pool`

Configure a `sw-dev` pool in `pools.yaml` beside `~/.config/somewhere/config.toml`, then fill it once:

```bash
sw pool fill sw-dev
sw pool list
```

Borrowed members are automatically revoked and reverted to their clean checkpoint on `sw pool return`.

## 3. Fan out builds, checks, and 200x stress runs in parallel

[tools/scripts/remote-fanout.sh](../../tools/scripts/remote-fanout.sh) archives the current `HEAD` plus any working-tree diff once, copies it to N sandboxes in parallel (`sw machine cp`), runs each shard via `sw exec`, prints a summary table, and tears down or returns every sandbox on exit (including `SIGINT`/`SIGTERM`):

```bash
# Run custom commands in parallel across 3 ephemeral boat.dev sandboxes
tools/scripts/remote-fanout.sh --provider boat-dev -- \
  'make rust' \
  'make vet lint test' \
  'make shell-syntax shellcheck doc-links spellcheck'

# Built-in sharded presets (smoke | targeted)
tools/scripts/remote-fanout.sh --provider boat-dev --preset targeted

# 200x flake-stress run fanned out across 10 sandboxes (20 iterations each)
tools/scripts/remote-fanout.sh --pool sw-dev --preset stress \
  --runs 200 --shards 10 \
  --cmd 'cargo nextest run -p sw-kernel my_new_test'

# Inspect the plan without creating any machines
tools/scripts/remote-fanout.sh --dry-run --provider boat --preset targeted
```

Always confirm zero leaked cloud sandboxes with `sw provider list` after any manual run with `--keep`.

## 4. Make shortcuts and multi-provider matrix

Use the Make targets in `tools/mk/loop.mk` for common remote dogfooding runs:

```bash
# 200x flake-stress run across 10 boat-dev sandboxes (20 iterations each)
make remote-stress PROVIDER=boat-dev CMD='cargo nextest run -p sw-kernel my_test'

# Sharded targeted checks across 4 boat-dev sandboxes
make remote-targeted PROVIDER=boat-dev

# Parallel generic benchmark (or conformance) across all healthy remote providers
make provider-matrix
make provider-matrix MODE=conform PROVIDERS=boat,daytona,e2b
```

## 5. Persistent per-worktree delta-sync sandboxes (`remote-dev.sh` / `sw dev`)

For iterative authoring loops (edit locally, compile/test remotely with a warm `target/`), bind the current Git worktree to a persistent sandbox with `sw dev` or [tools/scripts/remote-dev.sh](../../tools/scripts/remote-dev.sh):

```bash
# Bind this worktree to a persistent warm-snapshot sandbox (boat-dev or exe-dev)
make remote-dev-up PROVIDER=boat-dev
# or: sw dev up --provider boat-dev

# Delta-sync only changed files and run checks against the warm remote target/
make remote-dev-run CMD='cargo nextest run -p sw-kernel'

# Inspect or tear down when done
make remote-dev-status
make remote-dev-down
```

### Pull a verified branch back from a remote workspace (`sw dev pull-branch`)

When an agent authors, tests, and commits directly inside a remote sandbox without a local worktree, pull its branch back into the local repository with SHA-256 verification and cryptographic tree checks—and optionally prepare a bound lane worktree ready for `make land`:

```bash
# Pull the sandbox's lane branch and prepare .claude/worktrees/core-w1-context-id bound to the sandbox
sw dev pull-branch --target boat-dev/agent-1 --branch lane/core/w1-context-id --prepare-worktree

# Land through the normal merge queue (runs smoke on the already-warm sandbox), then tear down both
make land BRANCH=lane/core/w1-context-id
make worktree-remove NAME=core-w1-context-id
```

`sw dev pull-branch` supports both shared-history sandboxes (`git bundle` + `git bundle verify`) and Somewhere-seeded `fullSync`/`deltaSync`/warm-snapshot sandboxes (`git format-patch` replayed onto the verified tree-matching local base commit with cryptographic tip-tree verification). `--prepare-worktree` delegates to `tools/internal/worktree` (enforcing the 150 GiB disk floor, lane naming, and lane metadata), reconciles guest `.git/sw-remote-base` and local `sw-remote-dev.env` to the shared base commit so `make land` sees the exact `main..HEAD` diff while preserving sibling guest branches, and refuses to overwrite a branch checked out outside its managed worktree path.

Pass `--allow-dirty` to pull committed history when the remote sandbox has uncommitted edits (cannot be combined with `--prepare-worktree`), `--force` together with `--branch <branch>` for non-fast-forward updates on a non-`main` branch, or `--dry-run` to preview without contacting the sandbox.

## 6. Multi-provider strategy, snapshot hygiene, and progressive host updates

- **Provider selection:** prefer `boat-dev` for heavy Rust/Go compiles (~85ms `exec`, warm `mold`/Cargo/Go caches) and `exe` (`$0.000/h`) for long-lived or idle dev sandboxes.
- **Warm snapshot-relative sync & concurrency:** boot from warm snapshot-backed profiles (`boat-dev` or `exe-dev`) so `sw dev up` ships only a small delta instead of a full repository archive. Avoid launching more than 2 concurrent full-repo `sw dev up` archive uploads against the same provider bundle simultaneously.
- **Housekeeping & snapshot refresh:**
  - Run `sw dev gc` to reap orphaned dev sandboxes whose local worktrees were removed or abandoned, and verify `0` leaked temporary cloud sandboxes via `sw provider list --refresh`.
  - Run `sw dev snapshot refresh` periodically (or after major Rust/Go toolchain or dependency bumps) to refresh the warm golden snapshots backing `boat-dev` and `exe-dev`.
- **Progressively updating host `somewhere`/`sw`/`swd`:** when dogfooding newly landed daemon or CLI fixes on your host, rebuild and install with the fast non-LTO `gates` profile rather than a full LTO `dist` build:

```bash
make dev-install DEV_PROFILE=gates
```

## 7. Remote live desktop UI QA on Somewhere sandboxes (`somewhere-desktop` & `plugged-in-desktop`)

To build and stress-test real Rune desktop windows remotely without touching your host display or daemon, use `tools/scripts/boat-desktop-qa.py` (or `make qa-remote` inside either desktop repo). It defaults to `boat` (`included_pool`) and accepts any Debian/Ubuntu Somewhere compute provider via `--instance <provider>` (`daytona` with a 15-minute TTL and `modal` are `payg`, so check `sw provider list` before switching away from `boat`).

**Guest image contract:** the target image must be Debian/Ubuntu with `apt-get`, `sudo`, Mesa `lavapipe` (`mesa-vulkan-drivers` providing `/usr/share/vulkan/icd.d/*lvp*.json`), and Rust (`rustup`/`cargo`). The harness detects the remote user's `$HOME` dynamically (e.g. `/home/user` on Boat), verifies the lavapipe ICD before building, installs pinned `mbx 2.4.0` (pass `--no-mbx` or `MBX_DISABLE=1` to disable; see [Shared remote `mbx` cache](#shared-remote-mbx-cache-cloudflare-r2--s3) for R2/S3 setup), provisions `xvfb`, borderless `openbox`, `xdotool`, `at-spi2-core`, and standalone MIT `cua-driver` (`--no-overlay`, telemetry disabled, no `cua-perception`), installs an in-guest Python helper (`$HOME/cua-qa/cua_qa.py`), and pulls screenshots and `report.json` back via `sw fs sync --pull` (even when a check fails). Pass `--features <list>` on `up`/`smoke` when a build needs optional Cargo features (for example `--features plugged-in-live`).

### One-shot agent-safe smoke run (recommended)

`smoke` requires an unqualified `--machine` name (or generates one automatically), creates a unique temporary output directory when `--out` is omitted, passes a unique `QA_RUN_ID` to the guest, uploads the host's installed `swd` (or pass `--swd-bin <path>` to test an uninstalled local daemon build), records host source metadata (`source_rev`, `dirty`, `run_id`, `run_passed`, `destroyed`) in `meta.json`, verifies `report.json` exists and reports `"passed": true`, and destroys the sandbox in a `finally:` block even on sync/build failure or `SIGTERM`/`SIGHUP` (unless `--keep-on-failure` is set). If required cleanup fails, `smoke` exits non-zero and reports `"destroyed": false`. Cold builds take roughly 3–5 minutes; run `smoke` asynchronously.

```bash
# Run from somewhere-desktop (or plugged-in-desktop) on Boat (included_pool):
make qa-remote

# Override provider only after checking sw provider list (daytona/modal are payg):
QA_INSTANCE=daytona make qa-remote

# Or call the harness directly from somewhere (omit --out for a unique temp dir):
uv run --no-project --python 3.14 tools/scripts/boat-desktop-qa.py smoke \
  --app somewhere-desktop --instance boat \
  --local-src ../somewhere-desktop
```

### Multi-step interactive loop (reuse one warm sandbox across edits)

```bash
# 1. Provision and build from a local checkout (or omit --local-src to clone main)
uv run --no-project --python 3.14 tools/scripts/boat-desktop-qa.py up qa-sw-1 \
  --instance boat --app somewhere-desktop --install-swd --local-src ../somewhere-desktop

# 2. Run a custom QA script (or scripts/boat-qa-smoke.py) and pull screenshots back
uv run --no-project --python 3.14 tools/scripts/boat-desktop-qa.py run qa-sw-1 \
  --instance boat --app somewhere-desktop --script ../somewhere-desktop/scripts/boat-qa-smoke.py \
  --out /tmp/qa-out --with-swd

# 3. Tear down the temporary sandbox when finished
uv run --no-project --python 3.14 tools/scripts/boat-desktop-qa.py down qa-sw-1 --instance boat
```

Remote Linux sandboxes run on software Vulkan (`lavapipe`), so use them for UI layout, navigation, themes, modal/toast behaviour, keyboard shortcuts, resize sweeps, error states, and live `swd` RPC integration; keep physical hardware for GPU zero-copy performance, 120 Hz streaming, Wayland portals, audio hardware, and macOS `Somewhere.app` / `Plugged-In.app`.
