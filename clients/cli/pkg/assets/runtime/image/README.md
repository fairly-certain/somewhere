# Linux bootstrap image

`sw-machined host runtime build-image` builds an Ubuntu 24.04 ext4 filesystem with
systemd, the Linux `sw-machined` companion and the separate vsock control agent. This is an
artifact producer. It does not install a host runtime, allocate VM storage,
start a VM or change the selected provider.

```sh
sw-machined host runtime build-image \
  --forge ./dist/linux-amd64/sw-machined \
  --agent ./dist/linux-amd64/sw-guestd \
  --guest-user developer --arch amd64 \
  --directory ./private-bootstrap-image
sw-machined host runtime verify-image ./private-bootstrap-image --output json
```

Use a native Linux Docker builder for the requested architecture and Python
3.11 or newer. The output directory must be new. Allow space for two 8 GiB
filesystem files during packing, in addition to Docker's build cache. Files
are private. The builder exposes only its newly created output directory to
the packer. It exposes no host devices, host root, Docker socket or existing VM.
The packer runs without container privilege.

## Inputs

`pins.json` owns the immutable Ubuntu multi-architecture image digest, dated
Ubuntu package archive and source epoch. Both stages use that archive with
normal Ubuntu package signature verification. A separate SHA-256 pin covers
the archive's architecture-independent certificate package, which bootstraps
HTTPS before apt is available. TLS verification stays enabled. The package
pin came from the snapshot's `noble-updates/main` package index. The producer
checks its digest before adding it to the closed build context.

The checked-in Containerfile is a template. The producer renders its base
image default from the canonical pin. Only the recipe's explicit files, the
canonical guest control unit and the selected two binaries enter the context.
The producer excludes repository `.env` files, home directories and Docker
proxy build arguments. Builds require access to Docker Hub and Ubuntu's
snapshot service. Offline verification requires neither.

Refresh the image digest, archive timestamp, epoch and certificate pin
together. Check [Ubuntu's snapshot documentation](https://snapshot.ubuntu.com/)
and the archive package index. Build and boot the new set through the runtime's
canary and recovery gates before admitting it. Historical package snapshots
do not receive new security fixes automatically.

Application JDK, Node and service toolchain versions still belong to Forge's
existing configuration and provisioning bundle. This image contains the OS,
PostgreSQL packages, container tools, the Compose plugin, the developer
packages and Playwright's Chromium system libraries. The base phase of guest
provisioning only checks that those packages are present, so a base build
downloads no apt packages. It contains no repositories,
initialised database, SSH host keys, machine identity or user credentials.
On boot it grows ext4 through the mounted filesystem interface while the kernel
keeps raw mounted-device writes disabled. It then creates an empty
PostgreSQL cluster from the installed major. PostgreSQL, Docker, Podman,
memcached and SSH services are not started by the image recipe. Docker stays
disabled because a builder's container stores must stay empty for the seal;
the ticket phase enables it in each clone. Existing
Forge service and credential workflows remain responsible for configuration.
The guest network client identifies itself by MAC and accepts the Forge DHCP
server's reserved hostname, DNS, search domain, routes and MTU. IPv6 RA and
link-local addressing remain disabled. The host runtime still needs its owned
TAP, shared DHCP/DNS, forwarding rules and VMM interface wiring before this
configuration establishes connectivity.

The producer checks the Linux `sw-machined` executable selected by `--forge`
before contacting Docker or downloading packages. The image installs this
binary at `/usr/local/bin/somewhere` for the hidden file and directory
receivers, which [checked runtime uploads](../../../../../../docs/runtime/execution/files.md)
invoke as the ordinary guest user. Rebuild older images before qualifying uploads.

## Verification limits

The packer runs `e2fsck -fn`, extracts the embedded CLI and control agent with
`debugfs` and compares their bytes. It packs twice from the same prepared
container and requires identical raw filesystem hashes. This demonstrates
repeatable packing, not independent whole-build reproducibility.

`image.json` records the inputs, recipe hashes, package inventory, filesystem
UUID and every artifact's size and SHA-256. The read-only Go verifier checks
those bytes, the filesystem header, the executable roles and architecture,
and agreement with the producer's inspection receipt. It never mounts a
filesystem or runs a guest executable. Its local temporary copies let it
inspect exactly the executable bytes it hashed.

The manifest is not a signature or evidence of a trusted publisher. Select
an approved digest from trusted build or release evidence. Import with
`sw-machined host runtime import-image DIRECTORY --sha256 DIGEST` to copy and check
the bytes in private runtime storage. See the
[artifact storage runbook](../../../../../../docs/runtime/artifacts.md).
Receipt claims alone do not prove filesystem contents or boot behaviour.
Both producer and verifier report `boot_tested: false`. The runtime must
record real KVM boot, vsock, application and recovery evidence separately.
There is no production image admission or kernel selection in this producer.
