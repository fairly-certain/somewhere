# Somewhere fleet and dashboard

`sw fleet` and `sw dashboard` show every development machine across the hosts you work from: the Mac
(Apple container) and any Linux host (Firecracker) whose daemon is enrolled with this one over the tailnet.

## Connect two devices over Tailscale

Start Somewhere with Tailscale signed in on both computers. The installed daemon normally
runs with `--tailnet`. If it cannot serve HTTPS, check `sw readiness daemon` and your
tailnet certificate settings. Seeing a device in Tailscale only proves it is listed there.
To turn off device discovery and setup on this host, set `SOMEWHERE_NETWORK_SETUP=0` in the
daemon environment and restart it. Existing enrolments and manual commands still work.

1. On the computer where you want to see the fleet, run `sw network setup` or open
   **Devices → Connect a device** in Somewhere Desktop. Choose the computer running the
   workspaces. Confirm that you trust it to supply fleet information (the authority role).
2. On the computer running the workspaces, run `sw network setup --allow-catalogue` and select
   the first computer, or choose **Allow fleet access** in Desktop. This lets that computer
   read your fleet. Either role lets the peer request private previews and tunnels subject to
   the host's access checks. Screen viewing and control have separate permissions.
3. Refresh on the first computer. Run `sw network setup --status` and `sw fleet` to see
   whether fleet information has arrived. Test a known private preview separately.
   A successful greeting alone cannot verify access to a service.

Use `sw network setup --peer <node-id>` to select one device. JSON and non-interactive
setup only report current state. `sw doctor` can suggest setup without starting it.
If both computers chose the authority role, check `sw daemon peers` on the sharing computer.
To replace the viewer's role, run `sw daemon enroll --peer <viewer-tailnet-name> --role catalogue`
there after confirming the name. Specify both roles explicitly to keep both directions.
To withdraw trust, use `sw daemon revoke <daemon-id>` on each host that granted it.

If both devices are online and you need an administrator to review network access, run
`sw network setup --peer <node-id> --request-access`. This prints a review request for
one TCP direction. Check addresses, port and existing rules before using the enclosed
`grant` in the tailnet policy. Keep the request private. It contains device identifiers and
addresses. It never writes policy, enables a relay or grants access on the other host.

## Developer workbench

Machine names open feature-specific home screens with service controls, repository/database
metadata, provisioning stages and live logs. Linux setup and owned remote forwards are
covered in [the Linux developer workbench guide](../machines/linux-dev-experience.md). The dashboard is
organized under `clients/cli/internal/dashboard/features/{fleet,machines,logs,setup}`, with
shared HTTP helpers/styles and a small composition facade rather than a monolithic server.

## Data model

- `fleet.Snapshot` holds `Hosts`, this host first, then each enrolled daemon's hosts by name.
- `fleet.Host` carries backend, Somewhere version, gateway mode, collection time, and either `Machines` or
  an `Error`. A failing host never hides the others. `Status` says which kind of read it was -- `ok`,
  `unreachable`, `provider`, `empty` -- and `Hint` is the next thing to try.
- `fleet.Machine` carries state, ticket key and title, address, Somewhere version and drift status, the idle verdict
  from the sleep policy (`idle`, `idle_reason`, `sleep_action`), preview endpoint URLs for running machines, and
  the SSH command that reaches the guest.

## Collection

`sw dashboard` reads no host itself. Its page, `/fragment/fleet` and `/api/fleet` come from `swd`'s
machines and hosts catalogue Views through the CLI's daemon client, grouped into hosts as `sw fleet` groups
them, and `--local` keeps this host's record only. Passing `--demo` serves a deterministic fictional fleet
through the same rendering, issue-derivation, and conditional-GET pipeline without connecting to `swd`, displays
a `DEMO DATA` banner, and rejects mutating requests with `409 Conflict` (`demo_mode`).

Each daemon reads only its own host, through the machine service: one provider list reused by the version,
idle, and health checks, one version-drift pass, and one idle dry run (which never stops anything; a busy
guest refreshes its activity record). Another host's machines reach this daemon only as that host's daemon's
rows, replicated over the tailnet once both daemons are enrolled (`sw daemon enroll`). Each replicated host
shows its owner and when the owner was last seen; while the owner is unreachable its last-known rows stay,
with a warning naming the owner. Nothing reads another host over SSH.

| Status | What happened | The hint |
|---|---|---|
| `unreachable` | The daemon's read of a replicated host is unavailable | Check the owning daemon on that host |
| `provider` | This host's machine provider did not answer | Restart the provider on this host |
| `empty` | The provider answered, with no machines | `sw machine create` on that host |
| `ok` | Machines were returned | -- |

## Commands

`sw fleet`, `sw fleet wake`, `sw fleet sleep` and `sw machine list` go through `swd`, the Somewhere
daemon. The first connection to its socket starts it. `sw fleet` reads the daemon's `machines` catalogue
View, and each host's status comes from that host's coverage in the View. The host header (backend, Somewhere
version, gateway mode and resources) comes from the daemon's `hosts` View, which keeps the newest host row of
each read. `sw fleet --local` reads this host directly through the provider rather than from the daemon. A
machine name resolves to one row across the fleet; a wake or sleep of a machine another daemon owns is refused
naming the owner, and `sw logs <machine>` relays its output from the owner.

A wake or sleep sends a `machine.start.v1` or `machine.stop.v1` Intent. The precondition is the machine's
resource Generation from the View. The input schema digest comes from the daemon's `registry` View, and the CLI
checks the schema document before it sends anything. The command prints the Operation at once and then follows its journal until
the Operation settles. Before sending, the CLI writes the Intent to
`~/.local/state/somewhere/intents/<key>.json`. It removes the file when the daemon answers. If a file is still
there, the answer was lost, and the next command checks that key at the daemon that was sent the Intent. The
CLI never sends that Intent again.

```sh
sw fleet                          # table: one section per host
sw fleet --output json            # the whole snapshot
sw fleet --local --output json    # this host only, read through the provider
sw fleet wake demo-app            # Intent, then follow the Operation to its result
sw fleet wake demo-app --key k1   # run again with the same key to follow, not resubmit
sw fleet sleep demo-api --no-wait -o json
sw dashboard                      # serve on dashboard.listen (127.0.0.1:7070)
sw dashboard --listen 127.0.0.1:8080 --refresh 30s
sw dashboard --check              # bind, print the URL, exit
sw dashboard --demo --no-open     # read-only fictional fleet preview without swd
```

## Stack health

For every running machine except `base`, the collector queries guest stack health inside the
guest through the passive `Probe` path of the machine service. A probe never starts a stopped machine and never
counts as activity, so watching the dashboard does not keep machines awake. On Apple a probe runs with
`container exec` in the machine's one runtime, which fails rather than boots once that runtime has gone, and it
is refused while a start or stop holds the machine's transition lock or its durable marker is live. Health shows service status,
repository branch, and used versus total memory; a guest without a working status probe shows "no
status" with the error in the tooltip. Probes run four at a time with an eight second bound each.

## Stuck machines

For providers that report no timestamps for "stopping" or "starting", Somewhere records the first sighting of a machine in
either state and, after five minutes, marks it stuck: a warning badge on the row, a host-level warning line
with the fix, and no wake or sleep buttons, since the provider will not act on them.
The same verdict appears in `sw doctor` and `sw fleet`.

## Fleet hosts

The fleet is the enrolled daemons. Add a host by enrolling its daemon with this one over the tailnet
(`sw daemon enroll`); `sw daemon peers` lists them and `sw daemon revoke` removes one, whose rows
stay labelled stale until the next pass drops them. The dashboard has no host list of its own.

## Actions

Wake and Sleep buttons post to `/api/hosts/{host}/machines/{machine}/{action}`. Each running machine's stack
cell also lists its three heaviest processes (via the same passive process probe used by `sw machine top`)
with a Kill button; the first click arms the button and a second click within five seconds posts to
`/api/hosts/{host}/machines/{machine}/kill/{pid}`, which sends SIGTERM through the guest `somewhere` companion. PID 1 and the
tmux server are refused by the guest. Wake and Sleep send `swd` the `machine.start.v1` or
`machine.stop.v1` Intent that `sw fleet wake` and `sw fleet sleep` send, for the row the daemon's
machines View names, and the response is the settled Operation's result. Kill still goes through the fleet
service, which calls this host's machine service directly; a Kill of a machine on another host is refused.
Requests must carry the same-origin action header (`X-Sw-Action: 1`), which only same-origin scripts can
set, so another page on the tailnet cannot trigger an action. `base` and `destroy` are refused. A successful
action invalidates the snapshot cache so the next poll shows the new state.

## Dashboard routes

| Route | Content |
|---|---|
| `/` | Full page; polls `/fragment/fleet` every `dashboard.refresh` (10s) with `If-None-Match`, pauses when hidden |
| `/fragment/fleet` | The fleet as an HTML fragment with weak `ETag` (`304 Not Modified` when unchanged) and `X-Fleet-Revision` |
| `/api/fleet` | The snapshot as JSON (`source`, `revision`, `hosts`, deduplicated `issues`); supports `If-None-Match` (`304`) and `?refresh=1` |
| `/static/*` | Embedded CSS and JavaScript; no CDN, no build step |
| `/healthz` | `ok` |
| `POST /api/hosts/{host}/machines/{machine}/wake\|sleep` | Perform an action; requires `X-Sw-Action: 1`; returns `409 demo_mode` under `--demo` |

The full page returns immediately with the last snapshot, or a loading message on a cold start. Page and
fragment reads refresh expired snapshots in the background, sharing one collection across viewers.
While collection is running, the browser checks for the result every second; otherwise it uses the
configured refresh interval. Failed refreshes retain the previous snapshot and show the error.
Collections have a 30 second deadline and background work stops when the dashboard shuts down.
The JSON API and explicit Refresh now requests wait for collection when needed.

## Browser

`sw dashboard` opens the page in the default browser when `dashboard.open` is true (the default) and a
launcher is available: `open` on macOS, `xdg-open` on Linux with a display. Over plain SSH nothing opens.
`--no-open` and `--check` never open; `--open` forces it.

## Exposure

The server binds to loopback by default. Two ways reach it from other devices, both limited to your tailnet:

```sh
sw dashboard --tailnet            # tsnet: joins as sw-dashboard, https://sw-dashboard.<tailnet>.ts.net/
sw dashboard & tailscale serve --bg 7070   # or let the local tailscaled proxy it
```

With `--tailnet`, Somewhere is its own node: the identity lives under
`~/.local/state/somewhere/tsnet/<hostname>/`, the first run prints a login URL (or reads `TS_AUTHKEY`), and
HTTPS uses the MagicDNS certificate when the tailnet has HTTPS enabled, falling back to plain HTTP on the tailnet
otherwise. Tailscale restricts access to tailnet devices, so the dashboard needs no authentication of its own.
Do not bind `0.0.0.0` on a shared network.

## Configuration

```toml
[fleet]
local_name = "mac"        # label for this host; default is the short hostname

[dashboard]
listen = "127.0.0.1:7070"
refresh = "10s"
open = true
tailnet = false
tailnet_hostname = "sw-dashboard"
```

`fleet.hosts` is retired: a file that still sets it loads, and `sw config validate` reports the key as
retired. Environment overrides: `SOMEWHERE_FLEET_LOCAL_NAME`, `SOMEWHERE_DASHBOARD_LISTEN`, `SOMEWHERE_DASHBOARD_REFRESH`, `SOMEWHERE_DASHBOARD_TAILNET_HOSTNAME`.

## Code layout

- `clients/cli/pkg/fleet/fleet.go` types; `local.go` this host's collector; `collect.go` its snapshot;
  `health.go` in-guest stack probes; `actions.go` kill on this host; `clients/cli/pkg/cli/dashboard_actions.go`
  sends wake and sleep to `swd`; `clients/cli/pkg/cli/fleet_view.go` groups the catalogue Views into hosts.
- `clients/cli/internal/tailnet/listener.go` joins the tailnet with tsnet and returns a listener plus URL.
- `clients/cli/pkg/cli/browser.go` opens the default browser when a launcher and display exist.
- `clients/cli/internal/dashboard/features/fleet/server.go` routes; `cache.go` TTL cache with single-flight; `render.go` template helpers;
  `assets/templates/` HTML; `assets/static/` CSS and JavaScript.
- `clients/cli/pkg/cli/fleet.go` and `clients/cli/pkg/cli/dashboard.go` are the Cobra adapters.

## What comes next

Log tails over server-sent events, a per-machine detail page, and the isolated-machine and worktree ideas from
the environment plan.
