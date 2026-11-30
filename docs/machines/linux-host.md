# Somewhere on a Linux host

Linux hosts can use Firecracker microVMs, with host administration provided by `sw-machined`, or the local Docker provider. Use the [Firecracker guide](somewhere-firecracker-backend.md) for lifecycle, imported machines, immutable bases, SSH and recovery.

## Local Docker

The Linux release installer includes the Docker provider with the daemon. A local instance needs a Docker socket accessible to your login, Bubblewrap permitted to start a sandbox, and a workspace image that contains your project's tools. Obtain the image reference, including its `@sha256:` digest, from your image publisher. For the owner-only Ubuntu amd64 alpha, use the tested image reference and project prerequisites. The release does not supply a multi-stack workspace image.

Set `WORKSPACE_IMAGE` to the full image reference, then check the prerequisites as the same user that runs Somewhere.

```sh
docker info
bwrap --ro-bind / / --dev /dev --proc /proc --unshare-pid --unshare-net --die-with-parent --clearenv -- /usr/bin/true
docker pull "$WORKSPACE_IMAGE"
```

The Bubblewrap check covers the PID and network namespaces that Somewhere requires for a provider. An error setting up the UID map or loopback interface means the host cannot start the provider sandbox. On Ubuntu 26.04.1 LTS, the distribution's Bubblewrap package and its packaged AppArmor profile passed this check from a normal login with Ubuntu's user namespace restrictions enabled. On the tested stock Ubuntu 24.04.5 LTS image, the check failed under the default policy. Use a host with a supported Bubblewrap profile that passes the check.

On a fresh host, add the following to `~/.config/somewhere/config.toml`. Replace the image placeholder with the same complete reference. Set `socket` to the engine socket if it differs from `/var/run/docker.sock`.

```toml
[[instances]]
id = "local-docker"
kind = "docker"

[instances.configuration]
image = "<pinned workspace image>"
command = ["sleep", "infinity"]
```

Restart the user service after editing the configuration, then check the instance before starting a project:

```sh
systemctl --user restart swd.service
sw provider list --refresh
```

### Rancher Desktop in Moby mode

Select Moby (`dockerd`) as the container engine in Rancher Desktop. Without administrative access, Rancher Desktop listens at `$HOME/.rd/docker.sock`. `sw init --runtime docker` checks that socket after the other Docker sockets. To select Rancher Desktop when another engine is available, set `socket` in the Docker instance configuration above to the absolute path of `.rd/docker.sock` in your home directory. The daemon uses the configured socket for the instance. [Rancher Desktop socket setup](https://docs.rancherdesktop.io/how-to-guides/using-testcontainers/)

Before creating a workspace, run `docker --context rancher-desktop version` and confirm the server API is at least `1.44`. Then check the instance with `sw provider list --refresh`. Verify published ports on the Rancher Desktop host separately, since routing depends on its VM networking.

## Host setup

Install the CLI with the [normal installer](../../README.md), then inspect the host:

```sh
SOMEWHERE_ROLE=host sw-machined host runtime prerequisites --check
SOMEWHERE_ROLE=host sw-machined host runtime prerequisites
SOMEWHERE_ROLE=host sw-machined host runtime prerequisites --apply
SOMEWHERE_ROLE=host sw-machined host runtime install
SOMEWHERE_ROLE=host sw-machined host runtime install --apply
```

Package preparation and the pinned management-service installation are separate.
The installer establishes the host role marker. Start a fresh login if this process
lacks its configured `sw-admin` membership. See [prerequisites](../runtime/prerequisites.md)
and [host role](../runtime/host-role.md) for the installation contract.

The runtime also needs working KVM, TUN, compatible ZFS tools and kernel module,
owned storage, artifacts and network configuration. Installing the service alone
does not create a usable application base. Follow the [runtime capability map](../runtime/README.md)
and [base publication](../runtime/bases/application-publication.md) for those owners.

```sh
sw-machined host runtime status --output json
sw-machined host runtime network status --output json
sw host setup
sw doctor
```

Set `firecracker.host_address` to the gateway reported by the owned runtime network.
New VMs default to eight CPUs and 12288 MiB; `firecracker.cpus` and
`firecracker.memory_mib` control new allocations. Existing imported machines keep
their concrete limits. See the [configuration reference](../cli/config.md).

## Bases and converted machines

`base` is an immutable source alias. A published application base takes precedence.
An explicitly configured clean imported seed generation supplies the alias when no
application base has been published. Retained older generations preserve seed
history. They are disk captures, not running seed guests.

Converted development machines enter normal inventory through their exact IDs in
`firecracker.imported_machine_ids`. Imported seed captures use
`firecracker.imported_base_generations`, with the current generation first.
See [imported machines and generations](somewhere-firecracker-backend.md#imported-development-machines).
Normal creation clones the prepared local database; it does not replace it from QA.

## Daily use

```sh
sw machine create int-9054 --branch INT-9054 --resource-profile standard
sw machine list
sw machine wake int-9054
sw exec int-9054 -- sw stack repos -o json
sw machine open int-9054 --editor zed
sw machine ssh-config --write
ssh dev@int-9054.sw.test
sw fleet sleep int-9054
sw machine destroy int-9054
```

The list identifies the Firecracker provider. Reads do not wake stopped machines.
Sleep captures paired disk and RAM state; cold stop and saved-state recovery have
separate runtime operations. Follow the backend guide before operating retained
saved generations. Refresh the reusable base through its explicit workflow;
`--refresh-db` authorises replacing shared prepared data.

Application-specific guest stack and database commands are provided by the installed
workload pack. Provisioning writes the private machine environment under
`~/.config/somewhere/`. Keep Git changes, credentials and private configuration
inside their intended guest rather than a reusable base.

## Networking and access

`sw gateway status` checks the company route. Direct mode uses the host's VPN;
forward mode uses the configured SSH gateway. Set the host address from the
Firecracker network observation so guests reach the correct gateway listener.
See [gateway operations](../vpn/work-vpn-gateway.md).

Editors use SSH into the guest. The managed `*.sw.test` block obtains host keys
through the runtime's checked guest channel. Regenerate it after changing the host
CLI path or import configuration. A remote editor also needs a reviewed jump-host
route; guest addresses are not automatically reachable from another computer.
See [the developer workbench](linux-dev-experience.md) for remote access and logs.

## Reporting and idle policy

```sh
sw host resources --output json
sw fleet --local --output json
sw machine detail int-9054 --output json
```

Reporting separates configured limits, observed runtime memory, host capacity,
retained snapshots and owned pool usage. Missing observations remain unknown.
swd's idle sweep applies `machines.idle_timeout` every five minutes and stops
idle machines with ordinary `machine.stop.v1` Operations; see
[idle machines](operations.md#idle-machines). Restart swd after changing the
timeout.

Incus is retired from current Linux provisioning and machine workflows. Historical
conversion records and [backup-copy recovery](somewhere-conversion-backup-copies.md)
remain readable without an installed Incus provider.
