# Somewhere runtime network topology

The Linux management service can prepare a dedicated bridge and durable static
IPv4 reservations with persistent TAP devices. It can also prepare an independent
shared DHCP/DNS service and route host `sw.test` queries to it. The
[owned firewall](firewall.md) adds source support for forwarding,
NAT and source guards. Native qualification and guest networking qualification
remain outstanding. Bootstrap canaries can now
attach the reserved NIC explicitly. See [networked canary starts](../canary.md#attach-the-reserved-nic).
These commands do not convert a source machine or establish application parity.

The installed service must advertise `network-topology` and `network-carrier`
for the current applied topology setup. Updating the CLI does
not update the pinned management service. Check `sw-machined host runtime status`.
Use a fresh login session with active `sw-admin` membership. The native driver
requires iproute2 at `/usr/sbin/ip` and procps at `/usr/sbin/sysctl`.
Shared services also require the `network-services` capability, dnsmasq at
`/usr/sbin/dnsmasq` and an active host `systemd-resolved.service` with its
TCP stub listening at `127.0.0.53:53`.
On Ubuntu, `dnsmasq-base` provides the executable without a global dnsmasq service.
The setup does not start or reconfigure an inactive host resolver.

## Review and prepare

```sh
sw-machined host runtime network init
sw-machined host runtime network init --output json
# Optional explicit selection after reviewing the host and VPN ranges:
sw-machined host runtime network init --subnet 172.31.240.0/24 --mtu 1400
sw-machined host runtime network init --apply
sw-machined host runtime network status --output json

sw-machined host runtime prepare-identity "$machine_id"
sw-machined host runtime prepare-network "$machine_id"
sw-machined host runtime network services --output json
sw-machined host runtime network services --apply
sw-machined host runtime network firewall --output json
sw-machined host runtime network firewall --apply
sw-machined host runtime network resolver --output json
sw-machined host runtime network resolver --apply
```

`init` checks IPv4 interface addresses, every host routing table and the local
Docker daemon's network ranges. This includes inactive Docker networks with no
host bridge. It fails if an existing Docker socket cannot provide its inventory.
There is no remote Docker or HTTP proxy fallback. Default and split-default
routes select egress. They do not reserve every private address. More specific
VPN and tailnet routes participate in collision checks.

Automatic selection prefers `172.31.240.0/24` through `172.16.240.0/24`, then
`192.168.240.0/24` through `192.168.255.0/24`. If those ranges overlap existing
resources, select an explicit free private IPv4 `/24`. Automatic MTU is at most
1400 and at most the smallest observed active non-loopback interface MTU.
An explicit larger MTU fails. Run the review with the intended VPN connected.
Later route changes still require qualification and conflict handling.

The first applied request retains an immutable subnet and MTU. Later omitted
options reuse those settings. Conflicting explicit settings fail. It reserves
the network ID before creating `swbr0`, then records the kernel interface
index before configuring its gateway. The bridge's alias and MAC carry the
retained network identity. The driver refuses a foreign bridge occupying that name.
Linux bridge creation does not install the requested alias. The driver records
the new kernel index, then sets the alias before adding an address or enabling
traffic. This follows [Linux link creation and configuration](https://github.com/torvalds/linux/blob/v7.0/net/core/rtnetlink.c).
An interrupted creation can recover an unmarked bridge only within the same
host boot and pending creation stage. Its random MAC and exact MTU must match
the retained intent. It must be down, without addresses, a master or bridge ports.
A recorded index must also match. Completed bridges always require their marker.
Setup also journals an address-free dummy port before creating it. Its name
and MAC derive from the retained network ID. The registry records its kernel
index before setting its ownership alias, disabling IPv6 and attaching it to
the bridge. The dummy port provides carrier while all VMMs are stopped, so
systemd-resolved keeps the bridge's DNS scope active. It has no guest address,
account or lease, and does not consume an address slot.

The phases are `planned`, `bridge-created`, `bridge-ready`, `carrier-created`
and `topology-ready`. A pre-carrier topology upgrades through explicit
`network init --apply`; passive inventory and schema upgrade create no links.
An unmarked dummy can recover only while pending, within the same host boot,
with its exact random-derived name, MAC and MTU, no addresses, no master and
a down interface. A retained index must match. Completed topology checks require
the marked dummy at its recorded index, attached and up, with carrier on both
the dummy and bridge. A missing completed interface is not recreated.

The driver changes IPv6 settings only on its checked bridge, carrier and TAP devices.
It does not change global forwarding, firewall rules or unrelated interfaces.

`prepare-network` requires a defined machine and its checked dedicated host
account. It transactionally reserves an address, guest MAC, TAP name and account
reference before creating the persistent TAP. The gateway uses address `.1`.
Leases use `.2` through `.254`. The allocator never wraps or reuses a reservation.
Somewhere reserves machine names `host` and `gateway` for network services.
The host-side TAP has a distinct MAC from the guest and bridge, avoiding a
bridge local-FDB collision with the guest's address.

## Shared DHCP and DNS

`network services` derives a complete review from retained topology and address
reservations. It changes no service. `--apply` journals the desired configuration
hash before preparing its private cache and independent `sw-net-<id>.service`.
Dnsmasq checks the candidate syntax from stdin before the cache replaces the last
valid configuration. The daemon runs as a systemd dynamic user with only its
required network capabilities. Systemd supplies a read-only credential snapshot
of the private config. The daemon writes no lease file or runtime database.

Dnsmasq serves static MAC/address reservations, including stopped machines.
It ignores unknown clients and client-supplied names. It serves
`<machine>.sw.test`, plus `host.sw.test` and `gateway.sw.test`.
The bridge gateway is its only configured listen address. Dnsmasq excludes loopback.
It publishes IPv4 records, with no guest IPv6 configuration or AAAA records.
Queries outside `sw.test` go to the host resolver at `127.0.0.53`.
The host resolver remains responsible for VPN DNS routing. The explicit host
route below sends only Somewhere queries back to this local service.
The [dnsmasq manual](https://thekelleys.org.uk/dnsmasq/docs/dnsmasq-man.html)
describes static ranges, local records and resolver forwarding.

After explicit service setup, preparing a new lease refreshes the enabled
service automatically. A config change restarts this small shared daemon.
Existing guest processes keep running. An unchanged, responding config avoids
another activation. Manager shutdown does not stop the independent service.
A daemon failure can restart through systemd. There is no new lease allocator
outside SQLite and no script hook into the registry.

Readiness requires a TCP DNS response containing the expected generation marker.
The driver checks the unit file, invocation, process executable, cgroup and host
boot identity around that probe. The driver refuses foreign unit fragments and drop-ins.
A failed acknowledgement retains the desired hash and last verified observation
for retry. The recorded `ready` stage proves this acknowledgement only.
It does not certify a guest DHCP exchange or working outbound traffic.

New bootstrap images request DHCP by MAC and accept the server's hostname,
resolver, routes, search domain and MTU. Existing images require a rebuild.
Converted disks still need their old interface configuration translated.

## Host DNS routing

`network resolver` reviews the route without contacting D-Bus or changing DNS.
`--apply` requires `host-dns-routing`, a checked bridge and responding current
DNS and firewall generations. It journals intent before configuring the bridge's
per-link settings through systemd-resolved. It disables that link's default DNS
route before adding the bridge gateway as its DNS server. It then installs the
routing-only domain `sw.test`. Somewhere disables LLMNR, multicast DNS, DNSSEC
and DNS-over-TLS on this local link. Other links and global DNS settings stay intact.
See the [systemd-resolved D-Bus interface](https://www.freedesktop.org/software/systemd/man/latest/org.freedesktop.resolve1.html).

The driver uses the local system bus at `/run/dbus/system_bus_socket` and
authenticates its unique resolver owner against the host's `systemd-resolve` account. It checks that owner and the
bridge identity around changes. A resolver restart requires a fresh retry.
The driver asks that pinned service owner for the bridge's D-Bus object path.
It accepts an opaque encoded leaf within resolved's link namespace, rather than
constructing a path from the interface index. Setter calls retain the checked
numeric index. Native qualification exposed the original path assumption.
The host must use resolved's `stub` or `static` resolv.conf mode so host queries
reach its routing rules. Somewhere does not rewrite `/etc/resolv.conf` or start an
inactive resolver. Foreign DNS settings on the Somewhere bridge, or another link or
global setting claiming `sw.test` or a more specific name, cause refusal.

After readback, a TCP query through `127.0.0.53:53` must return the current Somewhere
generation marker. A failed acknowledgement retains the desired route and last
verified observation. Retry checks partially applied settings and skips matching
setters. New leases refresh this proof after the shared DNS service updates.
Networked canary review and activation inspect the existing route.
This host stub check does not establish guest connectivity or browser access.

## Ownership and recovery

The registry remains the only writer. Setup phases record intent before effects
and publish observed indices before further configuration. A lost creation reply
can recover the same resource. A ready retry checks existing configuration. It
does not recreate a missing link or silently repair a replaced one. Checks cover
bridge kind, alias, MAC and index, registered bridge ports, TAP mode, persistence,
numeric UID/GID, addresses, parent bridge and configured link state.
An interrupted TAP creation can adopt its unmarked device only when its retained
random name, dedicated numeric owner, mode and persistence agree.

After a host reboot, explicitly repeat `network init --apply`, then
`prepare-network` for each needed machine. The new host boot ID authorises
recreation of ephemeral kernel resources while preserving subnet, address, guest
MAC and account reservations. Repeat `network services --apply`,
`network firewall --apply` and `network resolver --apply` to check and prepare
their current host state. The manager does not yet activate networks or VMs automatically on host boot. Passive `network status` reads retained records without probing
or changing the host. A recorded setup stage is not a current connectivity check.
Errors retain resources and reservations for inspection or retry. There is no
network deletion or address-release operation yet.

Registry schema 9 adds topology and lease records, including foreign keys that
retain machine and host account ownership. Schema 10 adds shared-service intent
and its last acknowledged configuration. Schema 11 adds firewall generations
and checked policy readback. Schema 12 retains each networked boot's lease.
Schema 13 adds host DNS route intent and its last verified observation.
Schema 16 retains the dummy port's kernel index and setup phases. The version
also prevents older services from overwriting this ownership field.
Upgrades create a standalone private
backup before changing the database. See [registry recovery](../artifacts.md#registry-upgrade-and-rollback).

## Verification status

Isolated tests exercise actual SQLite transactions and the protected Unix HTTP
API. They cover interrupted creation, journal failures, allocator rollback,
concurrent retries, address exhaustion, reboot identity preservation and schema
8/9 recovery backups. Native command tests check iproute2 JSON and refuse foreign
or replaced interfaces before mutation. Docker discovery tests use an actual
private Unix HTTP server. These checks do not create host links or boot guests.

Generated dnsmasq and unit files also pass the locally installed native syntax
checkers. Tests prove that rejected configs leave the previous active cache
unchanged. A private TCP DNS peer checks generation acknowledgement.
These checks do not exercise a real DHCP exchange or the privileged service.

Private D-Bus wire tests check per-link argument types, partial-update retries,
service-owner changes and domain conflicts. Registry tests cover intent failure,
route recovery and schema 12 backups. CLI tests check passive review and explicit
application. These tests do not change the host resolver.

Native bridge/TAP creation, shared service startup, VPN coexistence, DHCP/DNS,
host DNS routing, filtering and full browser and application behaviour still need live qualification. The complete required
behaviour remains in the replacement plan.

Native qualification started on 26 October 2026. Artifact imports passed.
The first bridge creation exposed the missing alias described above.
The installed repair recovered that link and completed bridge setup.
The shared daemon acknowledged its configuration, and firewall policy matched
native kernel readback. Guest DHCP exchanges and packet traversal remain untested.
Host DNS routing exposed the object-path assumption described above.
The installed object-path repair passed resolver configuration readback, but the
empty bridge's missing carrier kept its DNS scope inactive. The carrier repair
now passes the actual Go owner and SQLite setup inside an isolated, diskless
QEMU/KVM guest using the host kernel and modules. That test checks native setup,
passive inventory, unchanged ready retries, refusal to repair a down carrier,
and recovery with the same identities. The guest harness then checks DNS scope,
queries through the resolver stub and carrier loss/recovery with fresh names.
It has no host network attachment, disks or shared directories.

The opt-in `TestNativeNetworkCarrierInIsolatedKernel` requires guest root,
`sw_qualify_network=1` in the guest kernel command line and no external
interfaces. Ordinary tests skip it. Never enable this marker on the shared host.
These isolated checks do not qualify the installed management service's current
network, guest DHCP, packet forwarding, VPN coexistence or application access.
See the native evidence record.
No disposable Firecracker guest has booted yet.
