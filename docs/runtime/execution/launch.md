# Somewhere runtime host identities and launch review

The source now supports durable host account reservations and a checked launch
review. Review creates no VM process. The separate [bootstrap canary lifecycle](../canary.md)
now provides journalled starts and stops. The installed management service can be older
than the CLI. Check `sw-machined host runtime status` for `host-identities` and
`launch-review` before using these commands.

Start a fresh login or agent session if `id -nG` lacks `sw-admin`.
Do not bypass stale session groups. Keep the current provider and source VMs
until the conversion gates pass.

## Reserve the host account

First [define the machine](../../../runtime/internal/machined/README.md#define-a-bootstrap-machine).

```sh
sw-machined host runtime prepare-identity "$machine_id"
sw-machined host runtime identities --output json
```

Preparation creates a locked system account with its own group, no home and
`/usr/sbin/nologin` as its shell. The account name uses the machine ID.
Its full comment identifies that machine. This account belongs to the jailed
host process. It is separate from the caller and the guest's account.

The registry commits intent before `useradd`. After creation, it checks the
account through named and numeric NSS lookups. It rejects aliases, foreign
markers, unexpected group members and supplementary groups. The registry then
commits unique UID/GID values. An interrupted request can adopt only the exact
machine-marked account. Repeated requests preserve the same reservation.

Once recorded, a missing or changed account blocks reuse. Preparation never
recreates it or adopts new numeric IDs. A partial `useradd` that leaves only a
group also requires review. Preserve these resources. Do not delete accounts
to retry a failed preparation. No automatic account cleanup exists yet.

`identities` reads recorded reservations without NSS lookups or account creation.
Its `ready` stage means reserved identity, not guest readiness.

## Review the launch inputs

Prepare the [owned pool](../storage/storage.md) and
[writable root disk](../storage/disks.md) first.

```sh
sw-machined host runtime launch-plan "$machine_id" --output json
```

Review checks the current host account, root volume GUID, immutable origin and
resource limits. It rechecks the selected kernel and VMM bytes, ownership and
permissions. An earlier import receipt cannot replace these checks.

The response contains a proposed jail path, boot configuration and systemd unit.
Every review has a new ephemeral ID and proposes a unit for that generation. It creates no files, devices or units.
It reserves no start operation and grants no permission to retire a source.

The proposed unit starts the pinned jailer with a dedicated PID namespace.
It uses `Type=forking` and the jailer's PID file to identify the Firecracker
child. Systemd owns the cgroup. The jailer uses cgroup v2 without creating a
second hierarchy. The unit has no dependency on the management service.
It neither restarts automatically nor activates at host boot.

The proposal preserves guest CPU and RAM limits. Its host memory ceiling adds
512 MiB for VMM overhead. This ceiling is not a memory admission check.
The pinned Somewhere launcher captures a bounded private boot prefix through an
independent collector in the VM cgroup. The jailer PID file still identifies
Firecracker. See [private boot diagnostics](boot-logs.md).
Default Firecracker seccomp filtering remains enabled.
The device policy allows the jailer to create its KVM and TAP character nodes
before dropping root. It permits creation of the host's userfaultfd node,
which the pinned jailer requires when present, but does not permit opening it.
The prepared root zvol permits reads and writes only. The unit retains a closed
device policy instead of granting access to all character or block devices.
These choices follow the pinned [jailer behaviour](https://github.com/firecracker-microvm/firecracker/blob/v1.17.0/docs/jailer.md)
and [systemd process tracking](https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html#PIDFile=).

## Outstanding work

The bootstrap canary path now journals activation, checks memory and KVM,
prepares private jail inputs and checks guest readiness. Native boot qualification
and owned networking remain outstanding. Suspension and host reboot restoration
still need implementation. Review output lists
these requirements. A review with `--network` also checks and includes the reserved NIC and current shared policy. See [networked canaries](../canary.md#attach-the-reserved-nic).

Account reservations require registry schema 7. Upgrades create a private
standalone backup before changing the schema. Registry rollback does not undo
host accounts. Preserve the current database and account reservations together.

Tests cover SQLite recovery, concurrent requests, publication failures and the
Unix protocol. Native account tests record commands instead of creating users.
An optional test imports real approved bundles and checks systemd unit syntax.
It also refuses corrupted retained kernel and VMM bytes. ZFS and account effects
remain simulated in that test. Live jailed boot and application parity remain
unproven.
