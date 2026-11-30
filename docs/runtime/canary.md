# Somewhere runtime bootstrap canaries

The runtime source now supports journalled bootstrap canary starts, stops and
process reattachment. This exercises the new runtime before ticket conversion.
Canaries start without a NIC by default. The explicit `--network` option attaches
the reserved interface after read-only prerequisite checks. Neither mode
establishes normal Somewhere provisioning, application parity or completed source conversion.

Local amd64 qualification now covers actual KVM boot, owned accounts, ZFS roots, guest networking and manager reattachment. Source tests still simulate privileged effects. Reboot recovery and application parity remain unqualified.

The [cold machine operations](execution/cold-machines.md) can now prepare
per-machine resources and start a networked OS guest in one request. These
canary commands remain available for explicit diagnostic preparation.

## Prepare and start

Use the local Linux host. Start a fresh login or agent session if its active
groups lack `sw-admin`. Do not bypass stale groups or use another host.

The installed pinned service must advertise `bootstrap-canary-lifecycle`.
Updating the CLI alone does not update that service. Review its installer
through `sw host runtime install` and check `sw host runtime status`.

Import the [approved artifacts](artifacts.md), define a machine,
prepare the [owned pool](storage/storage.md) and
[writable root](storage/disks.md), then reserve its
[host account](execution/launch.md).

```sh
sw host runtime prepare-identity "$machine_id"
sw host runtime launch-plan "$machine_id" --output json
sw host runtime canary-start "$machine_id" --request-id "$start_request_id"
sw host runtime launches --output json
```

Keep one 32-character lowercase hexadecimal request ID for this start intent.
The Unix peer supplies the caller identity. Another machine cannot reuse that
caller's request ID. Concurrent retries retain one attempt. A machine can have
only one nonterminal launch reservation.

## Attach the reserved NIC

The installed service must also advertise `networked-canary-lifecycle`.
Prepare its [bridge, lease and DHCP/DNS](network/network.md),
[owned firewall](network/firewall.md) and
[host DNS route](network/network.md#host-dns-routing) first.
The service must also advertise `host-dns-routing`. Then review and start it:

```sh
sw host runtime launch-plan "$machine_id" --network --output json
sw host runtime canary-start "$machine_id" --network --request-id "$start_request_id"
```

The start intent retains its network choice. Replaying the same request with a
different choice fails, including after the old attempt stops.
The launch record references the exact lease through a foreign key.
It retains the checked bridge and TAP indices, address, MAC, dedicated account
and host boot identity. The generated Firecracker configuration contains one
NIC, with the reserved TAP and MAC and the network's MTU.
See the [Firecracker network interface contract](https://github.com/firecracker-microvm/firecracker/blob/v1.17.0/src/firecracker/swagger/firecracker.yaml).

Review and start inspect existing resources. They do not create missing TAPs,
start DNS, repair firewall rules, configure host DNS routing or enable forwarding. The registry checks the
current shared policy before preparation and again before activation.
The native launcher checks it again immediately before starting the owned unit.
A lost prerequisite leaves the prepared attempt available for inspection or retry.
The one-shot activation rule still applies after the record reaches `starting`.

New leases can advance shared DNS and firewall generations while an attempt is
prepared. A retry can use the latest checked generation when its own NIC binding
remains unchanged. It neither retargets the interface nor rebuilds the jail.
The manager takes network, account and storage locks in that order before its
launch lock. A start waiting for resource preparation cannot block a stop.
Readiness waits release those locks and reload retained intent for each probe.

Control readiness proves the guest agent is responding. It does not prove DHCP
completed, the guest owns its expected address, DNS resolves application names
or outbound traffic works. Check those inside the canary, then exercise the
required Docker, VPN and application paths before admitting converted machines.

The runtime records intent before preparing a jail or activating systemd.
Preparation copies and checks the pinned kernel. It writes the boot configuration
and exposes a private block node for the checked root volume. It never mounts
the guest filesystem on the host. It leaves the global zvol owned by root.

Each attempt has a unique jail and systemd unit. The unit runs the pinned jailer,
with its dedicated UID/GID, PID namespace and default seccomp filters. It has no
dependency on the management service and does not restart automatically.
Unit files live under `/run/systemd/system`. Retained jail inputs stay private
under the runtime state directory. New units also retain a bounded
[private boot log](execution/boot-logs.md). Legacy units retain no console
output.

Admission requires KVM API version 12 and unified cgroup v2 CPU and memory
controllers. Guest limits remain unchanged. Host accounting adds 512 MiB per
VMM and preserves 2 GiB of available host RAM. It also reserves each other
active attempt's memory limit beyond its current cgroup charge. Preparation
and the final activation boundary both check admission. These checks neither
evict unrelated workloads nor guarantee future memory availability.

## Readiness and recovery

Readiness requires the owned unit, its invocation and a live process handle.
The runtime checks the API socket's UID, PID and cgroup. It then checks the
Firecracker instance ID, pinned version and running state. The vsock peer must
match the same process before the guest agent can report readiness.

`running` describes the VMM. `process.control_ready` describes the latest
successful agent probe. Guest boot and unit identities survive a probe outage.
A changed identity blocks adoption. Agent readiness does not prove PostgreSQL,
MIS, frontend, learner/photo access or any service profile works.

The service reconciles retained active attempts without issuing another start.
A failed connection keeps the machine's write reservation. Positive unit and
cgroup evidence, or a changed host boot ID, establishes that a process exited.
The `launches` command reads the journal without probing or waking guests.

If activation's reply is lost, inspect the retained attempt. Reusing its request
ID observes the existing result. It never blindly activates that unit again.
An interruption before activation can resume preparation under the same intent.
A host reboot marks old active processes as exited. Automatic boot or saved-state
restoration after a host reboot still needs implementation and qualification.

## Stop and retry

```sh
sw host runtime canary-stop "$machine_id"
# Explicit fallback when graceful guest control is unavailable:
sw host runtime canary-stop "$machine_id" --force
```

A normal stop requests a guest reboot and waits for unit exit. Firecracker
stops when the guest reboots. This follows its
[power-management behaviour](https://github.com/firecracker-microvm/firecracker/blob/v1.17.0/FAQ.md#how-can-i-gracefully-reboot-the-guest-how-can-i-gracefully-poweroff-the-guest).
A forced stop targets only the owned unit and records that choice. It can lose
unflushed guest writes. Neither operation deletes the root volume or source VM.

Stopping a prepared reservation cancels it without sending a guest command.
After an attempt becomes terminal, use a new request ID for a new boot.
Old jail inputs and unit records remain retained for review. Cleanup is separate.

Registry schema 8 adds launch reservations and root-volume references. Schema 12
adds the optional retained network lease reference. Upgrades
create a private standalone backup before changing the schema. Preserve current
state before a rollback. Rolling back the database does not stop running units.

## Verification limits

Tests exercise real SQLite transactions, restart recovery and the Unix API.
Faults cover every publication boundary and lost activation replies. Native file
tests cover partial copies, permissions, links and cancellation. Socket tests use
actual peer credentials and process handles. Memory tests cover existing guest
commitments and exact admission boundaries.

An optional approved-bundle check keeps real artifact verification while
simulating account, ZFS and process effects. Native KVM starts, management restart
with a live guest and host reboot recovery still require separate live evidence.
The [guest execution transport](execution/execution.md) is now implemented
in source. It requires a current guest agent and still needs native qualification.
Networking, suspension, normal Somewhere workflows and all conversion gates remain
outstanding. Incus remains the current Linux provider until those gates pass.
