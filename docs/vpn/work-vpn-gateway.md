# Work VPN gateway

The gateway is a Debian 12 VM in Google Cloud (or a native local gateway on macOS). Somewhere owns its VM lifecycle and a
separate Linux service owns the work VPN. Clients reach it through Tailscale and keep
their existing work URLs. Approved work hosts use Tailscale subnet routes. Hostname
rules send configured private domains (for example `corp.example`, `internal.example` and their subdomains) through the work VPN
by name, whatever addresses those names have.

Evidence: slice 1 (gateway and routes) and
slice 2 (hostname rules).

## Reference deployment

| Setting | Value |
| --- | --- |
| Project | `<gcp-project-id>` (display name `Somewhere`) |
| Zone and machine | `europe-west2-a`, `e2-micro` |
| Retained boot disk | `sw-work-vpn-boot`, 10 GB, `pd-standard` |
| VM and network | `sw-work-vpn` |
| Tailnet gateway | `sw-work-vpn.<tailnet>.ts.net`, `<gateway-tailnet-ip>` |

The GCP project hosts only this gateway and requires active billing.

## Where the gateway runs

The gateway runs in one placement at a time, set by `vpn.placement` in `~/.config/somewhere/config.toml`:
`remote` (the cloud VM below, the default) or `native` (a process on this Mac, with a
small root helper). The same four commands work for both:

| Task | Command |
| --- | --- |
| Install and start what the placement needs; safe to run again | `sw vpn setup` |
| Connect, starting the gateway if needed, with a fresh code prompt | `sw vpn connect` |
| Switch placement, disconnecting the old one first | `sw vpn use native` or `sw vpn use remote` |
| See the gateway and a checklist with the fix for anything missing | `sw vpn status` |

For native, `setup`:

1. Copies the profile from the cloud gateway into
   `~/.local/state/somewhere/vpn-native/profile`, unless it is already there. The
   cloud gateway must be running for this step.
2. Migrates any legacy gateway directories and service labels to the current names.
3. Installs the root helper, the bundled OpenVPN and the profile into
   `/usr/local/libexec/sw-vpn`, with a LaunchDaemon (`dev.fairlycertain.somewhere.vpn-helper`)
   that starts it at boot. This is the one step that asks for your Mac password, at
   sudo's own prompt. `make install-local` puts `sw-vpn-helper`, and the
   OpenVPN from `make openvpn`, beside `somewhere` for it.
4. Installs the gateway's LaunchAgent (`dev.fairlycertain.somewhere.vpn-native`), which runs
   `sw-vpnd native` (or `sw-machined vpn native run`) at login and logs to `~/Library/Logs/sw-vpn-native.log`.
   The gateway joins the tailnet as the tagged node `sw-gateway` and keeps its state
   in `~/.local/state/somewhere/vpn-native`, beside the profile.
5. Sets `vpn.placement`, points the tailnet's split DNS for the work domains at the
   gateway, and rewrites this Mac's resolver guards. Split DNS needs the OAuth client
   from `sw-machined vpn native oauth`, with DNS write.

For remote, `setup` checks the cloud machine and its service; it never starts the
machine, because that costs money. Start it with `sw vpn up`.

The work VPN allows one session, and a sleep always ends it, so after a wake the native
gateway asks for a fresh code at once. `use` disconnects the old placement before it
points DNS at the new one. Leaving native also stops its gateway, which deletes its
tailnet node; leaving remote leaves the cloud machine running, so stop it with
`sw vpn down`.

Remove native with `sw-machined vpn native agent --uninstall` and
`sudo sw-vpn-helper uninstall`.

### Installing the root helper

Because the root helper requires root privileges, `sw vpn setup` never runs the privileged install automatically; it prints the exact command to run:

```sh
sudo ~/.local/bin/sw-vpn-helper install --from ~/.local/state/somewhere/vpn-native/profile --openvpn ~/.local/bin/sw-openvpn
```

That install loads the helper LaunchDaemon and replaces any earlier helper once the new one answers. It stops
OpenVPN, so run it when the VPN can drop. Old cloud gateway nodes
cannot be deleted from the command line; remove them in the
[Tailscale admin console](https://login.tailscale.com/admin/machines).

## Turn the work VPN off and on

`sw vpn off` and `sw vpn on` turn the work VPN off and on for the computer they run
on, for example to check a public hostname as external users see it. Each runs an Operation in
`swd` (`vpn.off.v1`, `vpn.on.v1`) that asks before it runs, unless you saved an approval.

| Where | `sw vpn off` | `sw vpn on` |
| --- | --- | --- |
| The Mac, where the native gateway runs | Stops the tunnel and keeps the gateway from reconnecting, also after a restart. The gateway answers work names as public DNS does, so they go direct. The resolver guards in `/etc/resolver` stay and still name the gateway. | Starts the tunnel. It asks for a fresh code: enter it with `sw vpn connect`. |
| A computer that only uses the gateway, such as the Linux host | Turns Tailscale DNS off on this computer only, with `tailscale set --accept-dns=false`. Work names, and MagicDNS names, then resolve publicly. The tunnel on the gateway host is unchanged. | Turns Tailscale DNS back on. |

`sw readiness vpn` shows the switch as its `switch` step, which starts with the state:
`off` (you turned it off), `on` (the guards are in place and the tunnel is up),
`needs-code` or `down`. The desktop client's VPN summary shows the gateway's `off` state from
`GET /v1/vpn`. While this computer is off, `sw vpn client check --host NAME` reports a
work name answered publicly as `direct`, not `not-protected`.

## Everyday commands

Run these from the repository root. Build first with `make vpn-build`.

| Task | Command |
| --- | --- |
| Check the VM and VPN | `sw vpn status` |
| Read structured VPN state | `sw vpn control-status` |
| Connect, with a fresh code prompt | `sw vpn connect` |
| Pause the work VPN only | `sw vpn disconnect` |
| Turn the work VPN off or on for this computer | `sw vpn off`, `sw vpn on` |
| Shut down and delete the VM, keeping its disk | `sw vpn down` |
| Start or recreate the VM from the retained disk | `sw vpn up` |
| Open a root shell over Tailscale | `tailscale ssh root@sw-work-vpn.<tailnet>.ts.net` |
| List all configured VPN profiles and live tunnel states | `sw vpn list [--refresh]` |
| Switch active VPN profile | `sw vpn switch <profile>` |
| Inspect or prune synthetic `198.19.0.0/16` hostname addresses | `sw vpn addresses`, `sw vpn addresses prune [--older-than 24h] [--match GLOB]` |
| List hostname rules and exceptions, as `swd` last read them | `sw vpn rules [--refresh]` |
| Check this computer's path to a name, run by `swd` | `sw vpn client check --host NAME` |
| Get notified when a person is needed | `sw vpn watch --install` |
| Pair a phone or browser with the controller page | `sw vpn web pair --name NAME` |
| Turn on phone alerts | `sw vpn web alerts enable` |
| Replace the gateway daemon | `sw vpn upgrade --daemon-binary runtime/bin/sw-vpnd-linux-amd64` |

`status` also prints the gateway's health: service states, the tunnel, unapproved
Tailscale routes, work DNS through the VPN, and proxy counts with recent failures by
host. The gateway's `sw-vpnd health` command produces the same report as JSON.

`watch --install` adds a LaunchAgent, `dev.fairlycertain.somewhere.vpn-watch`, that checks
the gateway every minute. It sends a macOS notification when the VPN needs a fresh
code, rejects a code, drops unexpectedly or becomes unreachable, and again when it
recovers. It logs state changes to `~/Library/Logs/sw-vpn-watch.log` and runs the
binary that installed it. Remove it with `watch --uninstall`.

Run `connect` in a terminal window. It reads the code from the terminal with echo off,
so it cannot prompt through a non-interactive shell. After `up` recreates or cold-starts
the VM, run `connect` again: the gateway needs a fresh code after every OpenVPN start.
`disconnect` followed by `connect` also needs a fresh code.

`upgrade` runs `vpn.gateway.upgrade.v1` in `swd`, which asks before it runs unless you
saved an approval and keeps a running daemon that is the same build or newer.
`--dry-run` compares the binary with the daemon build `swd`'s `vpn` View last read and
changes nothing. `swd` sends the binary through Tailscale SSH stdin, smoke-tests it, replaces it
and rewrites the gateway's units, DNS and firewall from the saved configuration. It
restarts DNS and the hostname proxy, but not OpenVPN, so the current work login stays.
The running VPN service keeps the old code until its next restart.

The previous daemon is kept as `/usr/local/sbin/sw-vpnd.previous`. If reconfiguration
fails, or the DNS or proxy service does not start, `upgrade` restores it and reports
the failure. Restore it by hand with `sw vpn upgrade --rollback`.

## Build and install

From the repository root:

```sh
make vpn-build
clients/cli/bin/somewhere vpn up --project <gcp-project-id>
clients/cli/bin/somewhere vpn status
clients/cli/bin/somewhere vpn connect
```

Wait for `Fresh work VPN code:` before typing a fresh code. The terminal hides
input. The gateway saves the username. The code is never saved or replayed.
The controller must have access to the gateway through Tailscale SSH.

`up` discovers existing labelled resources. It reuses a running VM, starts a
stopped VM, or recreates a missing VM with the retained disk. It refuses a disk
already attached elsewhere, conflicting resource identities and unexpected topology.
It does not replace a missing recorded disk with an empty disk.

The non-secret creation record lives at
`~/.config/somewhere/work-vpn/gcp.json`. It stores resource IDs and the settings
needed for recreation. Commands select the account and project explicitly.
Do not edit the record to bypass an ownership or attachment error.

Infrastructure state and VPN state are separate. `up` returns when cloud creation
finishes. Wait for Tailscale and the service before connecting. `control-status`
returns structured VPN state in the [app contract](../../contract/README.md) form, as do
`connect`, `disconnect` and `status -o json`. `connected` means the tunnel negotiated
successfully; check a real work service separately to prove access.

Apps send a code with `connect --code-stdin`, which reads it from stdin only when the
gateway asks and refuses a terminal. `--attempt ID` makes `connect` refuse if the
gateway has moved to another code request. With `-o json`, a failure prints an error
with a stable code, such as `gateway-unreachable` or `attempt-superseded`.

```sh
sw vpn control-status
sw vpn disconnect
sw vpn down
sw vpn up
sw vpn connect
```

`disconnect` pauses only the VPN and preserves that intent across restarts.
`down` requests a clean guest stop, verifies disk preservation, and deletes only
the VM. The project, network and disk remain. Retained storage still incurs charges.
Recreation restores IP forwarding, the owned network and boot-disk preservation.
Its external IPv4 is ephemeral and can change.

A cold start with connection intent enabled starts OpenVPN and waits for a fresh
code. Certificates and Tailscale state survive on disk. The Google guest-agent setting
`set_host_keys = false` also preserves SSH host keys on this dedicated retained disk.
This first slice does not persist a work VPN session token or promise unattended
authentication after a cold boot.

## Initial installation

The project must be active, billed and labelled `managed-by=somewhere,sw-component=work-vpn`.
The lifecycle commands do not create or delete projects or billing accounts.
The installer currently supports Debian 12 on the reference amd64 host.

```sh
sw vpn install \
  --daemon-binary runtime/bin/sw-vpnd-linux-amd64 \
  --profile-dir /private/path/to/work-profile \
  --username YOUR_USERNAME \
  --route 10.10.1.10/32,10.10.2.20/32,8.8.8.8/32 \
  --dns-server 8.8.8.8 \
  --dns-domain tools.corp.example,internal.example
```

The profile directory must contain `config.conf`, `ca.crt`, `cert.crt`, `key.key`
and `ta.key`. The importer supports the reviewed office profile and rejects executable
hooks and unsupported authentication directives. It replaces broad routes with the
explicit inventory. Review changing DNS answers before extending these initial host routes.

Initial installation uses authenticated Google IAP SSH, with OS Login and a
short-lived firewall allowance from Google's IAP range. Profile data travels through
SSH input. It never enters instance metadata or command arguments. The command closes
the allowance on return, including failure or cancellation. After a hard interruption,
run `sw vpn close-bootstrap` to close its exact owned rule.

Normal administration uses Tailscale. The firewall blocks unsolicited public inbound traffic.
The explicit `--bootstrap-iap` flag provides initial or emergency control:

```sh
sw vpn control-status --bootstrap-iap
sw vpn connect --bootstrap-iap
```

The installer preserves an existing Tailscale login or pending enrolment link.
Complete only the current enrolment request in the intended tailnet. Do not reuse
old login links after restarting an unenrolled machine or requesting another login.

## Routes and DNS

Approve the work host routes advertised by the gateway. It is not an exit node.
The dedicated `8.8.8.8/32` DNS upstream route stays local to the gateway.
This upstream uses OpenVPN rather than becoming a general nameserver for the tailnet.

In Tailscale DNS, use the gateway's tailnet IP as a restricted nameserver for your private domains
(for example `corp.example` and `internal.example`), and for each private cluster endpoint name.
Preserve global nameservers and other existing DNS settings.
Clients must accept DNS and subnet routes. Linux requires explicit route acceptance.
The gateway forwards only these suffixes and listens on the Tailscale interface.

The owned nftables policy restricts forwarded traffic to approved work destinations
through the OpenVPN interface. It also blocks local work traffic from escaping through
the ordinary default route. NAT supplies the gateway's VPN address to work services.
Management and ordinary internet access remain available when the VPN is down.

## Hostname rules

Use a hostname rule when a work name has public, shared or changing addresses, such as
CloudFront or a load balancer. IP routes cannot express that. Each rule covers the name and all its subdomains.

Your organization pack's `vpn/rules.yaml` (passed via `--file`) is the source of truth.
Each entry records why the name needs the work VPN. To change rules:

1. Edit the file and commit it.
2. Run `sw vpn rules sync --dry-run` to see the changes, then
   `sw vpn rules sync` to apply them. Sync compares the file with a fresh
   read of the gateway and submits one `vpn.rule.change.v1` Operation to `swd` per
   difference, removals first. Each change reaches every device at once, so `swd` asks
   you to allow each one unless you saved an approval for `vpn.rule.*` in
   `~/.config/somewhere/saved-approvals.yaml`.
3. Sync lists any rule this computer's Tailscale DNS does not send to the gateway.
   Add each as a restricted nameserver for the gateway IP in the
   [Tailscale DNS settings](https://login.tailscale.com/admin/dns).
4. On each Mac, run `sw vpn client guard` in a terminal window.
5. Run `sw vpn client check --host NAME` for a real name under the rule.

```sh
sw vpn rules                          # list rules, exceptions and routes (swd's rules View)
sw vpn rules sync --dry-run           # compare the gateway with the file
sw vpn rules add example.com          # one-off change; the next sync reverts it
sw vpn rules exclude www.example.com  # keep a name and its subdomains direct
```

Each change rewrites the gateway's DNS and restarts its DNS and proxy, without restarting
OpenVPN. The gateway stores them in `/etc/sw-vpn/gateway.json` as `proxy_domains`,
with exceptions in `direct_domains`.

### How a rule works

1. The client's Tailscale DNS sends the query to the gateway's dnsmasq.
2. dnsmasq passes rule names to `sw-vpnd proxy` on `127.0.0.1:5353`.
3. The responder resolves the name through the work VPN's DNS server, using a socket
   bound to `sw-vpn0`.
4. The client gets the name's own synthetic address from `198.18.0.0/16` (or `198.19.0.0/16` for multi-VPN profiles), for example
   `198.18.34.33` for `app.staging.internal.example`. Names on approved
   work routes, such as `git.tools.corp.example` and `db.staging.internal.example`, get
   one too. Their routes stay advertised, so an IP literal still works.
5. AAAA, HTTPS, SVCB and other record types get no records. Clients therefore get
   no IPv6 address or address hint that could bypass the gateway.
6. The client reaches that address through the gateway's approved Tailscale route.
   nftables redirects every TCP connection to the prefix to the proxy on port 15001.
7. The proxy reads the original address and port, looks up the hostname, resolves it
   again through the VPN and connects through `sw-vpn0` on the same port. It reads
   no client data, so TLS stays end to end and any TCP protocol works.

Each name has its own address, so browsers never reuse one connection for two hosts.
With one shared address, browsers can send requests for one host over another host's
CDN connection when both share a certificate.

Assignments persist in `/var/lib/sw-vpn/hostnames.json`. A hash of the name picks
the first candidate, so addresses stay stable across restarts and usually even if the
file is lost. A removed rule stops working at once, although its address stays assigned.

Missing names return NXDOMAIN. Without the VPN, the responder returns SERVFAIL and
the proxy closes connections. Answers carry a 60-second TTL, so a cached answer can
outlive a VPN drop. Its connections then fail at the proxy.

The prefix needs one route approval for the gateway node in the Tailscale admin
console. New names need no further approval. Without the route, clients cannot reach
synthetic addresses, and `sw vpn client check` reports `not-routed`.

The proxy's upstream sockets are bound to `sw-vpn0` and carry mark `0x46000000`.
nftables drops that mark on any other interface, so a missing tunnel cannot send the
traffic through the public route. Reverse-path filtering is loose on `sw-vpn0` only,
through `/etc/sysctl.d/60-sw-vpn.conf`. systemd applies it each time OpenVPN creates
the interface. The firewall drops new inbound connections on that interface.

The same file selects BBR congestion control. On lossy Tailscale legs, CUBIC throttles downloads,
whereas BBR applies to connections the gateway terminates itself, which is why every
rule name goes through the proxy, including names on approved routes. `sw vpn status`
reports a problem if BBR is not active.

### Exceptions

An exception keeps a name and its subdomains outside the VPN. The gateway resolves it
through `1.1.1.1` and returns the real answer. When a rule covers the work VPN server
name, the gateway excludes it automatically so the gateway's own reconnects and any fallback client
still find the server.

A plain VPN DNS suffix inside a rule (such as `tools.corp.example` inside `corp.example`)
no longer forwards separately; otherwise its longer dnsmasq match would bypass the rule.

### Limits

Hostname rules carry TCP only. UDP to a synthetic address, including QUIC on UDP 443,
is dropped, so browsers fall back to TCP. A UDP service on an approved route needs its
IP address, because its name resolves to a synthetic address.

The rules cannot control:

- applications with their own DNS: DNS over HTTPS, hard-coded resolvers or `/etc/hosts`
  entries
- connections to a literal IP address
- connections opened before the rule took effect
- clients without Tailscale DNS, or without a resolver guard while Tailscale is off

Clients on those paths can reach public work addresses directly.

## Client setup

### Mac (verified)

Tailscale must be connected with **Use Tailscale DNS** enabled. Check this with
`tailscale dns status`, which lists the split DNS routes to the gateway IP.

Run the resolver guard once per Mac, in a terminal window because sudo prompts:

```sh
sw vpn client guard            # install guards for the gateway's rules
sw vpn client guard --remove   # remove them
```

For each rule, the guard writes `/etc/resolver/<suffix>` with `nameserver <gateway-tailnet-ip>`.
For each exception, it writes a file pointing at the public resolver. It then flushes
the DNS cache. With Tailscale off, macOS still sends rule names to the unreachable
gateway, so they fail to resolve instead of resolving publicly. Guarded names include
the apex, so those names are unavailable while Tailscale is off.
The guard changes only files that start with its marker comment.

Chrome's default automatic secure DNS kept using the system resolver in testing. To
rule out DNS over HTTPS completely, set `DnsOverHttpsMode` to `off` through a managed
browser policy. Check Firefox's DNS over HTTPS setting separately.

### Linux, Boat, iOS and Android

Each client needs Tailscale with DNS acceptance, so the split DNS routes reach the
gateway. Linux also needs `sudo tailscale set --accept-dns --accept-routes`. The
rules do not depend on the operating system, but each client still needs:

- **Linux:** confirm that systemd-resolved or the active resolver applies Tailscale's
  split DNS. Add a fail-closed guard, such as a resolved drop-in that keeps
  `~internal.example ~corp.example` on the gateway when Tailscale is down.
- **Boat:** use `sw vpn boat`, described in [Boat sandboxes](#boat-sandboxes).
- **iOS and Android:** the Tailscale app applies split DNS while connected. Neither
  platform offers a guard when Tailscale is off. Phone browsers' private DNS or DNS
  over HTTPS settings can bypass the rules.

Run `client check`, or an equivalent DNS and HTTPS check, from each new client before
relying on it.

### Boat sandboxes

Each Boat sandbox joins the tailnet itself as `tag:forge-boat`, named `boat-` plus its
ID without `bx_`. The tailnet policy gives that tag gateway DNS and the work routes only.

One-time setup: in the Tailscale admin console, under **Settings → OAuth clients**
(**Trust credentials** in newer consoles), create a client with the scopes
**Devices → Core: Write** and **Keys → Auth Keys: Write**, and the tag `tag:forge-boat`.
Then, in your own terminal:

```sh
sw vpn boat oauth          # client ID, then the secret at a hidden prompt
```

Somewhere stores it in the login Keychain as `sw-vpn-boat-oauth`. For each enrolment it
creates a single-use, pre-approved `tag:forge-boat` key that expires after 10 minutes.
Without an OAuth client, `enrol` falls back to a reusable key stored with
`sw vpn boat key`, and Somewhere cannot delete devices.

For each sandbox:

```sh
sw vpn boat enrol bx_example1
sw vpn boat status bx_example1
sw vpn boat remove bx_example1     # before boat delete; deletes the device
sw vpn boat prune --dry-run        # then without --dry-run
```

`enrol` reads the gateway's hostname rules and installs `/usr/local/sbin/sw-boat-vpn`
in the sandbox. That script installs Tailscale from its signed apt repository and then
joins. The key reaches the sandbox on stdin, through a private file in `/run` that is
deleted after login. It never appears in command arguments or in Boat's command history.

The script also installs:

- **A copied-identity check.** Boat forks and sandboxes made from saved snapshots copy
  the disk, including `/var/lib/tailscale`. Boat writes the new sandbox ID to
  `/run/ascii-secrets/env.sh` before it starts the restored units. Before every
  tailscaled start, the check compares that ID with the one recorded at enrolment. On
  a mismatch, it deletes the copied state without logging out, because the key still
  belongs to the source. The fork starts logged out; run `enrol` for it.
- **A DNS guard.** A systemd-networkd dummy link, `sw-guard`, sends the rule suffixes
  to the gateway. While Tailscale is off, those names fail instead of resolving through
  Boat's public resolvers. resolved ignores links without a routable address, so the
  link has `192.0.2.53/32` from the documentation range.
- **Container DNS.** Docker passes the host's upstream resolvers to containers, which
  bypasses split DNS. resolved also listens on the `docker0` address, Docker's
  `daemon.json` points containers at it, and UFW admits DNS from `172.16.0.0/12` to that
  address only. If `daemon.json` changes, Docker restarts, which stops running containers.

Stop and resume keep the identity. `remove` logs out, deletes the sandbox's devices
through the API and leaves the guard in place. It also works after the sandbox is gone.
A re-enrolment deletes the sandbox's earlier device.

`prune`, which `enrol` also runs first, deletes Somewhere Boat devices that are expired, or
offline for over 15 minutes with no sandbox in `boat list --all`. It keeps online devices
unless they are expired, so sandboxes in another Boat organisation are not cut off. Somewhere
deletes only devices tagged exactly `tag:forge-boat` and named `boat-` plus an ID. If
`boat list` reports more pages than it returns, `prune` stops without deleting.

The saved snapshot still holds the source's Tailscale state; the check stops it from
being used. Remove a sandbox from the tailnet before you share its snapshot.

## Controller page and phone alerts

The gateway serves a small page at `https://sw-work-vpn.<tailnet>.ts.net`, published
only inside the tailnet by Tailscale Serve. It shows VPN state and gateway health,
offers **Connect to work**, and takes a fresh code when the server asks for one. Use it
from a phone when your workstation is off.

A gateway reboot or OpenVPN restart always needs a fresh code. After a reboot the page
asks for one after about 90 seconds. A Tailscale restart or a service upgrade does not.

Pair each device once:

1. On the host, run `sw vpn web pair --name phone`.
2. On the device, with Tailscale connected, open `https://sw-work-vpn.<tailnet>.ts.net/pair`
   and enter the code within 10 minutes. Bookmark the page or add it to the home screen.

A request needs all three of: the tailnet policy's port 443 grant, a Tailscale Serve
login from one of the account's own devices, and the device's paired credential. The
credential is a cookie; the gateway stores only its hash, bound to the login. POST
requests also need a custom header, which blocks cross-site requests. Before sending a
code, the page re-reads the current attempt, so an old tab cannot answer a superseded
request. The page loads nothing from outside the gateway, and codes are never stored.

The page uses the [app contract](../../contract/README.md)'s HTTP form: `GET /v1/vpn`,
`GET /v1/gateway`, and `POST /v1/vpn/connect` with or without a code. Other paired
clients can use the same paths.

```sh
sw vpn web devices        # list paired devices
sw vpn web revoke ID      # revoke one device
```

Phone alerts use [ntfy](https://ntfy.sh). `sw vpn web alerts enable` creates a
random topic and prints it; subscribe to it in the ntfy app. The gateway posts when the
VPN needs a fresh code, rejects a code or drops unexpectedly, and again when it
recovers. Messages contain only generic text: no hostnames, usernames or codes. Anyone
who knows the topic can read them, so `alerts enable` again replaces it. `alerts test`
sends a test message and `alerts disable` stops them. The gateway cannot report its
own outage this way; the Somewhere Desktop app, or `sw vpn watch`, covers
an unreachable gateway. Run only one of them, or every alert arrives twice. `sw vpn watch`
reads `swd`'s `vpn` View, which `swd` refreshes from the gateway every minute and
at once after each connect, switch, setup or upgrade through it; `sw vpn placement`
reads the same View.

## Tailnet access policy

The tailnet runs the organization pack's `vpn/tailnet-policy.hujson`.
It limits work access to untagged devices and `tag:forge-boat` VMs.
The gateway is `tag:sw-vpn`. It also gives Somewhere `accept` SSH to the gateway,
because check mode periodically asks for a browser sign-in and would stall `sw vpn watch`.

To change it, edit the file, commit it, and paste it into the JSON editor. To apply it
to a new tailnet, use this order, so control is never lost:

1. Paste the file into the admin console's
   [JSON editor](https://login.tailscale.com/admin/acls/file) and save. The policy's
   tests must pass. The gateway is still untagged, so the existing rules still reach it.
2. Tag the gateway: on the Machines page, open the gateway node, choose
   **Edit ACL tags…** and add `tag:sw-vpn`. Tagging an enrolled device keeps its key
   expiry; try **Disable key expiry** in the machine page's menu.
3. Run `sw vpn status`. If Tailscale SSH fails, remove the tag again.
4. Run `sw vpn client check` for a rule name and check that
   `~/Library/Logs/sw-vpn-watch.log` shows no new `unreachable` line.

## State and renewal

The gateway stores its profile in root-owned `/etc/sw-vpn`, mode `0700`, with
credential files at `0600`. Tailscale state remains in `/var/lib/tailscale`, mode
`0700`, with its state file at `0600`. Do not copy either into reusable images.
The VM has no attached Google service account.

The service owns the OpenVPN management socket. Controllers send a code for one
current authentication request. Stale or duplicate responses fail. Authentication
rejection stops that attempt and requires fresh input. Logs contain no codes or raw
OpenVPN management messages.

Tailscale device keys expire periodically unless disabled, so renewal may require
re-authentication. For a local OpenVPN fallback on macOS, run `sw vpn client guard --remove`,
turn off **Use Tailscale DNS**, and connect a full-tunnel profile.

See the Work VPN architecture upgrade plan for Phase 0–4 as-built architecture and multi-context follow-ups.

## Local Split-Tunnel Gateway (v2 helper & Tailscale OAuth)

Any macOS or Linux host running a managed multi-VPN profile (OpenVPN or WireGuard) can opt into sharing selected work domains across your tailnet without routing unrelated internet traffic through the VPN.

### 1. Install the hardened v2 privileged helper (once per host)

```sh
sudo sw admin vpn multi-helper install
```

On macOS this installs a root LaunchDaemon (`/Library/LaunchDaemons/dev.fairlycertain.somewhere.multi-vpn.plist`) listening on `/var/run/somewhere/vpnd/control.sock` with root-owned state in `/var/db/somewhere/vpnd`. On Linux it installs a systemd unit (`sw-vpnd-multi.service`) listening on `/run/somewhere/vpnd/control.sock` with root-owned state in `/var/lib/somewhere/vpnd` and clears any legacy `cap_net_admin` bit on system `openvpn`.

- **Content-only protocol v2:** the helper accepts only inline `.ovpn` / WireGuard text validated against a strict directive allowlist (rejecting `script-security`, `up`/`down`, `plugin`, external file paths, and `PostUp`/`PreDown` hooks) and enforces caller UID via `LOCAL_PEERCRED` / `SO_PEERCRED`.
- **Pinned OpenVPN binary:** the helper copies `openvpn` into `/usr/local/libexec/sw-vpn/openvpn` and verifies its SHA-256 digest before every spawn (if Homebrew links user-writable libraries on Apple Silicon, pass `--accept-user-writable-openvpn` to acknowledge the trade-off; `sw vpn gateway verify` continues to surface the warning).

### 2. Configure Tailscale ACL tag & OAuth client (once per tailnet)

Add the 2-line ACL snippet in Tailscale Access Controls:

```json
"tagOwners": { "tag:sw-vpn-gw": ["autogroup:admin"] },
"autoApprovers": { "routes": { "198.18.0.0/16": ["tag:sw-vpn-gw"] } }
```

Create one Tailscale OAuth client (`tskey-client-...`) with `dns` (read/write), `auth_keys` (write, tag `tag:sw-vpn-gw`), `devices:core` (read/write, tag `tag:sw-vpn-gw`), and `devices:routes:read` (or write to auto-approve routes via API), then store it directly in your local keyring:

```sh
sw secrets store tailscale-dns-oauth --format tailscale_oauth --policy allow
sw vpn gateway verify
```

### 3. Share work domains and manage the synthetic pool

| Task | Command |
| --- | --- |
| Enable sharing from this host | `sw vpn share on` |
| Convert a legacy user-owned gateway node to `tag:sw-vpn-gw` | `sw vpn share on --reauthenticate-tagged` |
| Withdraw owned Split DNS entries and stop sharing | `sw vpn share off` |
| Verify OAuth scopes, tag, route approval, and helper v2 posture | `sw vpn gateway verify` |
| List, add, or remove work domains (hot-applied without dropping the tunnel) | `sw vpn domains list`, `sw vpn domains add <domain>`, `sw vpn domains rm <domain>` |

Synthetic IPv4 ranges stay partitioned inside RFC 2544 `198.18.0.0/15`:

- Local host Split-Tunnel Gateways (`tag:sw-vpn-gw`): 8 disjoint `/20` slots in `198.18.0.0/17` (`198.18.0.0/20` through `198.18.112.0/20`), allocated automatically from active Tailscale peer routes so multiple hosts can share simultaneously.
- Cloud Work VPN Gateways (`tag:sw-vpn-cw`): `198.18.128.0/17`.
- Host-local non-advertised native profiles: `198.19.0.0/16`.

