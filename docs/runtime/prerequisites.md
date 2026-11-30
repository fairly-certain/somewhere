# Linux runtime prerequisites and release inspection

Somewhere includes a separate package-preparation step for Ubuntu 24.04 on amd64 and
arm64. It uses the host's configured APT repositories. Other distributions need
manual review.

On a clean Linux host without an explicit role, prefix the first
commands with `SOMEWHERE_ROLE=host`. The management-service installer establishes
the [explicit host marker](host-role.md) for later invocations.

```sh
sw-machined host runtime prerequisites --check
sw-machined host runtime prerequisites
sw-machined host runtime prerequisites --apply
```

`--check` reads installed package status without resolving or installing packages.
It returns a failure when required packages are missing. The default command
reviews missing packages and their APT transaction. It does not refresh package
indexes or request sudo. `--apply` repeats that review before installation.
Review updated output if repository candidates changed since an earlier run.

The package catalogue contains the ZFS userspace tools, networking and firewall
tools, dnsmasq base binaries, filesystem tools, process/device/module utilities,
SSH client, Git and certificate authorities. It excludes Incus, QEMU, Docker and
service-level network reconfiguration. Existing installed versions remain in place.

The transaction owner freezes explicit versions for every new package and its
selected dependencies. A second simulation must produce the same selection.
It refuses upgrades, downgrades, removals, unrelated package configuration and
protected kernel, module-build, systemd, provider or network-manager packages.
APT verifies downloaded packages through its configured repository trust.
These operations follow the [Ubuntu APT command contract](https://manpages.ubuntu.com/manpages/noble/man8/apt-get.8.html).

Only an accepted apply transaction requests administrative access. The owner
checks the selection again after authentication and verifies installed versions
after APT returns. If indexes or system state change, inspect the error before
retrying. A broken or partially configured package database can require manual
APT recovery. This command does not repair it by changing existing software.

Host setup exposes the same owner:

```sh
sw --backend firecracker host setup
sw --backend firecracker host setup --step prerequisites --apply --yes
sw --backend firecracker host setup --step bootstrap --apply --yes
```

Package preparation and management-service installation are separate actions.
Bootstrap still installs the pinned service without changing VM providers.
It checks the role marker before host effects and publishes a host declaration
before service activation, preserving existing host markers and refusing guests.
Initial package preparation can precede group setup. A configured administration
group absent from the current login still requires a fresh session.

Package readiness does not certify `/dev/kvm`, TUN, loaded kernel modules, ZFS
module/userspace compatibility, host forwarding, storage capacity or live guests.
Check these before native runtime qualification. Package preparation does not
load or unload modules, change sysctls, stop workloads or repair the recorded ZFS
version mismatch. Preserve the reviewed runtime and reboot fixtures until coordinated recovery passes.

## Inspect the candidate before installing it

```sh
sw-machined host runtime release-info --output json
sw-machined host runtime install
sw-machined host runtime status --output json
```

`release-info` reads this executable's build identity, runtime protocol, registry
schema and declared capabilities. It also reports SHA-256 identities for its
embedded service and prerequisite scripts. It does not read host configuration,
connect to the installed service or open a registry. These declarations describe
the candidate, not native qualification.

The management installer prints this descriptor from its copied, verified
candidate before administrative effects. `status` separately queries the installed
manager. A newer CLI can therefore describe its candidate contract while an older
manager remains pinned for recovery.

Linux release verification executes the packaged CLI, including arm64 through
the existing native container runner. It checks build identity, the runtime
contract and embedded script hashes against checked source before packaging.
The existing CLI and guest-agent archives keep their names and checksum rules.
The host service remains the pinned copy of the verified CLI executable.

Source tests execute the embedded preparation script with declared APT/dpkg
components. They cover review without privilege, accepted installation, selection
drift and rejected changes. Installer and CLI tests check descriptor delivery.
Actual package installation on a disposable clean host, released-download
installation and full guest/application recovery remain separate gates.
