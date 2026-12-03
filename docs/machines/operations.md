# Host operations and resource diagnosis

Read the section matching the operation. Provider-specific limits must be checked against the selected machine.

## Idle machines

Memory is the scarce resource on a laptop, so machines follow an orb-style sleep and wake model. swd's idle sweep, the daemon's own recurring Operation `machine.idle-sweep.v1`, runs every five minutes and stops every running ticket machine that has been idle for longer than `machines.idle_timeout` (30 minutes by default; `0` turns the sweep off; swd reads it when it starts). A machine is idle when no Somewhere command has touched it, no tmux or SSH client is attached, no browser is connected to MIS or the frontend, and the one-minute load average is below 2. A busy machine restarts its timer. `base` is never stopped. The sweep also leaves a machine running while an Operation holds a Lease on it, or when a person or agent run acted on it through swd within the timeout.

Each stop is an ordinary `machine.stop.v1` Operation, the one `sw fleet sleep` submits, under the daemon's principal and keyed `idle-sweep:<machine>:<generation>`. The sweep's own result lists every machine it considered and why it skipped one. `sw fleet` shows each machine's idle time and marks one the sweep will stop as "sleeping soon".

Any `sw machine open`, `sw run`, or `sw machine wake` starts a sleeping machine again before doing its work, so waking is never a separate step. `sw exec` never wakes a stopped machine; start it first with `sw machine start` (or `sw machine wake`).

```sh
sw fleet                            # idle time per machine; "sleeping soon" marks the next stops
sw fleet sleep int-9054             # stop one machine now, as the same Intent
sw machine wake 9054
```

Earlier builds installed a launchd job or a systemd user timer that ran a sleep command this build no longer has. If one is still installed, the readiness checklist of any machine on the host (`sw readiness machine:<provider>/<machine>`) shows a `retired sleep job` step with the exact command that removes it.

## Process hogs

Before putting a whole machine to sleep, see what is eating it. `sw machine top <machine>` (or `--all`) asks the guest for its heaviest processes by resident memory, labelled by their role in the stack (`browser` for headless Chromium left behind by Playwright or agent-browser, plus `postgres`, `memcached`, `agent` and `build`). `sw machine kill <machine> <pid>` sends SIGTERM through the daemon (`--force` for SIGKILL); PID 1 and the tmux server are refused. The dashboard shows each running machine's top three processes with a two-click Kill button, so a stray browser can go without touching running services.

```sh
sw machine top --all
sw machine kill 9054 2222          # a headless_shell that Playwright left running
```

## Memory caps and stuck machines

Each Firecracker machine has its own CPU and memory allocation. Configure `firecracker.cpus` and
`firecracker.memory_mib` for new Linux machines; Apple uses its configured resource profile.
A machine that stays in `starting` or `stopping` for over five minutes is reported by doctor,
fleet and the dashboard. Inspect the selected runtime before attempting recovery.

## Provisioning provenance

Each provisioning run leaves a stamp in the machine at `~/.config/somewhere/provenance.json` with the backend, base image, a content digest of the embedded provisioning bundle, the branch, the Somewhere version, and the non-secret guest settings it applied (ports, toolchain versions, database and network settings). `sw doctor` reports each applied setting whose desired value has since changed (`setting ports.frontend: 30000 applied, 31000 desired`), because writing configuration on the host is not evidence that a machine picked it up. `sw doctor` compares every running machine's stamp with the current build and configuration and adds a `PROVISIONING` column (`current`, `stale`, `unstamped`, or `unknown`), printing each reason and the `sw machine provision` command for stale machines. Firecracker clones retain their immutable source identity and receive their own provisioning stamp.

Machine lists, fleet and doctor tables, machine service results, stack repository and build tables, QA results, and authentication tables use bold headings and names in a terminal. Known states use green, grey, amber, or red. Wide cells end with `…` to fit the terminal. Use `--no-color` or set `NO_COLOR=1` to disable colour. Redirected tables keep full values without styling. QA build and deployment tables switch to labelled records with wrapped values when the terminal cannot fit every column. This keeps namespaces and deployment versions complete.

Use `--output json`, `--output yaml`, or compact command-specific `--output quiet` for automation. Structured data is written to stdout; diagnostics and prompts use stderr.

Open a repository from the Mac with the responsive fuzzy picker, pass its manifest path directly, or open the complete stack. The picker shows branch, working-tree state, repository category, and known service URLs while metadata loads concurrently. The default editor is `code`; the default action is `editor`. Set `editor` and `open_action` in `~/.config/somewhere/config.toml`, export `SOMEWHERE_EDITOR` and `SOMEWHERE_OPEN_ACTION`, or pass flags. Supported editors include VS Code, Zed, Cursor, and the JetBrains IDE suite. See [the repository launcher reference](../cli/open.md) for keys, accessibility, and configuration.

```sh
sw machine open int-9054 --editor zed
sw machine open int-9054 frontends/frontend --editor code
sw machine open int-9054 backends/services/trigger-service --editor idea
sw machine open int-9054 --all --editor webstorm
sw machine open int-9054 frontends/frontend --action terminal
sw machine open int-9054 frontends/frontend --action copy
sw machine open int-9054 --plain
```

## Stack processes

Application stack lifecycle and build helpers are provided by workload packs installed in the guest. Logs live under `~/stack/logs/` and can be streamed from the host with `sw logs <machine> [component...]`.

Builds inside a machine run under memory and timeout limits (`toolchain.build_headroom_mib`, `toolchain.build_timeout`), one build at a time per machine, leaving a structured record with peak memory and outcome class (`ok`, `oom`, `network`, `compile`, `timeout`). `sw doctor` surfaces build records in its `BUILDS` column, and `sw mcp read build-plan` / `sw mcp read build-record` inspect them from the host without waking stopped machines. A machine that runs extra services can be created with `sw machine create --memory-mib`. `sw machine create|provision --resume` skips completed Apple provisioning steps. On Firecracker, normal creation clones the configured immutable base, including its prepared local data.

Additional services remain opt-in. See [local service management](../guest/local-services.md) for local overrides and memory diagnosis.

Open the apps through their [browser links](#browser-links). Use the URLs in `sw machine list`
or `sw machine inspect`.
Run builds, tests, installs, dev servers and searches inside the machine with `sw run` or `sw exec`.

`sw exec <machine> -- <command>` is the backend-neutral escape hatch for commands that are not declared package scripts. It resolves machine and repository paths, requires a running machine (never wakes a stopped machine — start it first with `sw machine start` or `sw machine wake`), forwards only `SOMEWHERE_MACHINE` and `SOMEWHERE_TICKET`, puts the guest's `~/.local/bin` first on `PATH`, and preserves process streams, exact arguments, and exit status. Use `--repo` for a repository path under `~/stack` or `--cwd` for a clean absolute guest path; use `sh -lc` explicitly only when shell behavior is required.
See [the exec reference](../cli/exec.md) for its process, output, and automation contract.

Use [local service management](../guest/local-services.md) for current local setup.

## Browser links

A browser on the machine's own host opens a machine's web apps at
`http://<machine>.sw.localhost:<port>/` (or `http://<machine>.<realm>.sw.localhost:<port>/` when
scoped to a project/org realm), where `<port>` is the port the app listens on in the guest. The
legacy `http://<machine>.localhost:<port>/` form remains accepted as an alias.

`sw machine list`, `sw machine open`, and `sw fleet` print
these links. The links are the same on every provider.

**Why `.sw.localhost`.** Browsers resolve `*.sw.localhost` to loopback and treat it as a secure
context, giving apps `navigator.locks`, `crypto.randomUUID()`, and the other secure-context APIs
over plain HTTP with no certificate authority and no sudo. Unlike bare `*.localhost` (where
`.localhost` behaves as a public suffix so every machine is an unrelated site), `sw.localhost`
provides a single shared parent domain for password managers such as 1Password (save
`http://sw.localhost` once to autofill across all local machines, or `http://<realm>.sw.localhost`
to scope credentials per project). To prevent cross-machine session bleed under the shared parent
domain, `swd` strips any upstream `Set-Cookie` `Domain` attribute broader than the exact machine
host so cookies remain host-only.

**How it works.** `swd` runs the web proxy. It listens on `127.0.0.1` and `::1` only, on each
port that a machine on this host declares, plus a conflict-free loopback mux port (default `7480`,
configurable via `SOMEWHERE_WEB_PROXY_MUX_PORT`, `0` to disable) serving
`http://<service>--<machine>.sw.localhost:<mux>/` and `http://<port>--<machine>.sw.localhost:<mux>/`.
It picks the machine from the `Host` header (returning `421` for unrecognised hosts to block DNS
rebinding). It passes WebSocket upgrades, so hot reload works. It never starts a machine: a stopped
machine answers 503. A port the machine does not declare answers 404.

**The routes file.** A machine declares its ports in `~/.config/somewhere/routes`, one
`<service> <port> [host=localhost]` per line (`#` starts a comment, ports 1024–65535, at most 32
routes). Add the optional `host=localhost` flag when an unmodified dev server (such as Vite,
Rails, Django, or Next.js) strictly rejects non-`localhost` `Host` or `Origin` headers; `swd`
rewrites `Host`/`Origin` to `localhost:<port>` upstream and translates matching `Location`
redirects back while preserving `X-Forwarded-Host`. Provisioning writes the file's managed block,
and `sw machine proxy write-routes <machine>` refreshes it. To expose another dev server, such as
Storybook or
Mailpit, add a line such as `storybook 6006` outside the managed block; a rewrite keeps your lines.
The server must listen on `0.0.0.0` in the guest, not only on guest loopback. `swd` reads a
running machine's file every 10 minutes, and at once when its address changes;
`sw machine proxy status` reads every running machine's file again at once and prints the
ports served, each machine's routes and any problem.

**Ingress status and bare `localhost` pins.** Inspect local endpoints, bound ports, mux port (`7480`),
conflicts, and active pins through `swd`'s ingress family:

```sh
sw ingress status --reread            # live proxy status, conflicts, pins, and viewer-projected URLs
sw ingress list                       # read swd's abstract endpoints View (local + enrolled peers)
sw ingress url <machine> [service]    # resolve a named service (or --mux) from the endpoints View
sw ingress pin <machine> --port 3000  # bind bare http://localhost:3000/ to this machine's Generation
sw ingress unpin --port 3000          # release bare http://localhost:3000/
sw ingress share <machine> [service]  # expose over Tailscale Serve HTTPS with TTL + dev-path guard
sw ingress shares                     # list active shares from swd's shares View
sw ingress revoke <share-id>          # revoke an active share and tear down its route immediately
sw ingress grant <machine> [service] --agent <principal>  # issue a scoped local agent browser grant
sw ingress grants                     # list active agent browser grants from swd's grants View
sw ingress grant-revoke <grant-id>    # revoke an active agent browser grant immediately
sw ingress personas                   # list configured dev SSO personas, active bindings, and OIDC JWKS
sw ingress persona <machine> <name>   # bind a configured dev SSO persona to a machine's Generation
sw ingress persona-clear <machine>    # clear the active dev SSO persona binding on a machine
```

Bare `localhost:<port>` pins are reserved for OAuth redirect URIs or legacy tools that refuse
subdomains. Pins hold an exclusive `ingress:port:<port>` Lease bound to the machine's current
resource Generation; recreating the machine invalidates the pin rather than silently routing bare
`localhost` traffic to a replacement machine.

**Mobile, wildcard HTTPS, and external sharing.** Use `sw ingress share <machine> [service] [--ttl 1h] [--provider tailscale-serve|dns01-wildcard|cloudflare-tunnel]`
to preview a running local machine from a phone, tablet, or colleague over trusted HTTPS without
installing a custom CA:
- `tailscale-serve` (default, `--scope tailnet`): allocates an HTTPS port on your node's `*.ts.net`
  domain with zero DNS-01 credentials.
- `dns01-wildcard` (Bundle Protocol 2 provider under `providers/ingress/dns01-wildcard`): serves
  clean custom-domain wildcard URLs (`https://<machine>.<domain>/` or `https://<service>-<machine>.<domain>/`)
  with automated ACME DNS-01 certificate issuance/renewal and `421` refusal on unknown hosts.
- `cloudflare-tunnel` (Bundle Protocol 2 provider under `providers/ingress/cloudflare-tunnel`,
  `--scope public`): exposes temporary public HTTPS previews via `cloudflared` quick or named tunnels.

Each share runs behind a dedicated `swd` loopback forwarder that enforces the share's TTL (1 minute
to 24 hours, default 1 hour), fences every request against the machine's current resource Generation
(stopping or recreating the machine returns `410 Gone`), strips broad `Set-Cookie` domains, and
blocks dev-introspection paths (`/.env`, `/.git`, `/@vite`, `/actuator`, `/debug/pprof`, etc.)
unless `--allow-dev-paths` is passed. Shares persist across `swd` restarts in
`<state>/ingress-shares.json` and are reaped automatically by `swd`'s background sweep when expired
or stale. Pass `--fork [--fork-name <copy>] [--revoke-access gitlab,aws]` to run the
`ingress.fork-share.v1` composite workflow, cloning the machine into an isolated copy and revoking
named internal brokered `access` grants before sharing.

**Scoped agent browser grants (Playwright / `preview_*`).** Use
`sw ingress grant <machine> [service] --agent <principal> [--methods GET,HEAD] [--paths /] [--ttl 15m]`
to grant a delegated agent browser bounded access to a running local machine's `*.sw.localhost`
service without exposing personal 1Password vaults, host browser cookies, or raw cloud tokens.
The one-time token is returned once and redeemed via `/__sw_grant?token=<tok>` (or `X-Somewhere-Grant`)
for a host-only `HttpOnly; SameSite=Lax` cookie (`__sw_grant`). `swd` stores only the token's
SHA-256 digest in `<state>/ingress-grants.json`, enforces the method and path-prefix allowlists,
TTL (1 minute to 1 hour, default 15 minutes), and live machine Generation on every request, and
strips the grant cookie/header before forwarding to the guest while injecting
`X-Somewhere-Grant-Principal` and `X-Somewhere-Grant-Id`. External shares (`ingress.share.v1` and
`ingress.fork-share.v1`) are denied to `agent:*` principals by the shipped default policy and
require per-operation person approval (`replies: [once, reject]`).

**Dev SSO / persona-switching proxy (`personas.yaml` & `/__sw_oidc`).** Define org-neutral dev
personas in `personas.yaml` beside `~/.config/somewhere/config.toml` (with `sub`, `email`, `name`,
`roles`, optional custom `claims`, and `agent_allowed: true|false`). Bind a persona to a running
local machine with `sw ingress persona <machine> <persona> [--ttl 4h]` (or bind an `agent_allowed`
persona to an agent browser grant via `sw ingress grant ... --persona <persona>`). `swd` ALWAYS
strips client-supplied `X-Somewhere-*` identity headers, serves local OIDC discovery
(`/__sw_oidc/.well-known/openid-configuration`), Ed25519 JWKS (`/__sw_oidc/jwks.json`), and
`/__sw_oidc/userinfo` on every `*.sw.localhost` host, and injects a short-lived (60s) `EdDSA` JWT
(`X-Somewhere-JWT`) plus trusted-proxy headers (`X-Somewhere-Persona`, `X-Somewhere-Subject`,
`X-Somewhere-Email`, `X-Somewhere-Roles`, `X-Somewhere-Acting-Principal`). Acting and tested
identities stay strictly isolated: agent grants without `--persona` never inherit a human's active
machine persona, `agent:*` principals are denied `ingress.persona.set.v1` and
`ingress.persona.clear.v1` by default policy, and recreating the machine immediately invalidates
active persona bindings.

**Port conflicts.** When another process on the host holds a declared port, `swd` serves the
other ports and tries again every 30 seconds. The `web-proxy` step of `sw readiness daemon`
fails and names the port; stop the process that holds it, or reach the service via the conflict-free
mux port (`http://<service>--<machine>.sw.localhost:7480/`).

**A machine provisioned before these links** has no routes file, so its `.localhost` links do not
answer. On the host, `sw machine proxy write-routes <machine>` writes the routes block into the
running machine and serves its links. The frontend's allowed hosts, the gateway's CORS origins and
the links in the guest's `machine.env` still come from the older provisioning, so the frontend
can refuse the new host name. Replace the machine for those: existing machines are not migrated.

**Other ways in.** SSH, `sw exec`, `scp` and clients that are not browsers keep using
`<machine>.sw.test` on Firecracker and `<machine>.sw-apple` on Apple. On Firecracker,
`http://<machine>.sw.test:<port>/` still reaches the guest directly from this host, but it is not
a secure context.

**Another computer & cloud sandboxes.** `swd` replicates abstract `ServiceEndpoint` facts
(authority, provider instance, machine, Generation, service, port, protocol, exposure — never
hardcoded `.localhost` URLs) in the `endpoints` View across enrolled Tailnet peers. Each viewer's
`swd` proxies local VMs (`http://<machine>.sw.localhost:<port>/`), enrolled Tailnet peer VMs
(`http://<machine>.<peer>.sw.localhost:<port>/` or mux `http://<port>--<machine>.<peer>.sw.localhost:7480/`
over `GET /v1/peers/tunnel` with Tailscale `WhoIs`, Generation check, and hop-limit guard), and
cloud sandbox HTTP(S) previews under the same `*.sw.localhost` parent domain with server-side
credential injection, `Set-Cookie` parent-domain stripping, and no server-side redirect following.
Browser `GET` requests to a stopped machine serve a `503` Wake-on-HTTP interstitial and never wake
automatically; clicking **Start** submits a CSRF-verified `POST` (`machine.start.v1`). Un-enrolled
authorities' endpoints remain blanked rather than emitting broken `.localhost` links.

## Secrets

```sh
sw secrets sync
sw secrets check
```

Sync extracts explicitly exported `*KEY*`, `*TOKEN*`, `*SECRET*`, and `*PASSWORD*` assignments from the Mac's zsh startup files without evaluating them. It atomically writes `~/.config/somewhere/secrets.env` with mode `0600`; machines source that file over the Mac mount, so secrets are not copied to machine disks.

## Isolation and resources

Each machine owns its repositories, database, build output, `node_modules`, and service processes. Mac credentials, selected dotfiles, and build caches are shared or seeded deliberately. Verify the boundary with:

```sh
sw machine verify-isolation base int-9054
```

Measured on an M-series Mac (2026-09): fresh provisioning is about eight minutes; cloning and reprovisioning from `base` is about 143 seconds; MIS plus Vite uses roughly 3 GB. A provisioned machine is roughly 12 GB before copy-on-write savings. Firecracker tickets now run only the ticket phase of [guest provisioning](provisioning.md). No Firecracker ticket timing has been recorded since that change.
