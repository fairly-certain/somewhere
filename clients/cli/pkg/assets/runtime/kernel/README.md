# Guest kernel artifacts

This producer builds a guest kernel from a pinned Amazon Linux source commit.
It starts with Firecracker 1.17.0's configuration and resolves Forge's required
features through the source tree's own Kconfig. It does not install or boot a
kernel, access KVM or alter an existing VM.

```sh
sw-machined host runtime build-kernel --arch amd64 --directory ./private-guest-kernel
sw-machined host runtime verify-kernel ./private-guest-kernel --output json
```

The CLI stages this recipe and the canonical OS pins from its embedded bundle.
The standalone producer also accepts `--os-pins FILE` and `--output DIRECTORY`.

Use Python 3.11 or newer and a native Linux Docker builder. The output
directory must be new. `--source-archive FILE` reuses an already downloaded
source archive after checking its complete SHA-256. Allow space for Docker's
compiler, source and build layers as well as the exported source archive.
Compilation uses four jobs. No host devices or VM storage enter the builder.
The final export container has no capabilities or network access. It writes
only the newly created output directory as the invoking user.

## Source and configuration

`pins.json` owns the vendor commit, archive digest and upstream configuration
digests. The compiler consumes the bootstrap image's canonical OS pins.
Both producers use the same Ubuntu digest, dated signed package archive and
checked certificate bootstrap. Proxy build arguments remain empty.

The selected source tag is Amazon Linux
[`kernel6.18-6.18.56-125.164.amzn2023`](https://github.com/amazonlinux/linux/tree/kernel6.18-6.18.56-125.164.amzn2023).
The latest tag named specifically for microVMs was several months older at
selection time. Firecracker's configuration describes vendor kernel 6.18.39.
The producer uses the newer vendor source and checks the resolved features.
This combination still needs live KVM and application checks. It does not
claim to reproduce an upstream CI kernel or certify this host's kernel.
Read [Firecracker's kernel policy](https://github.com/firecracker-microvm/firecracker/blob/v1.17.0/docs/kernel-policy.md)
before changing the source or configuration.

`features.json` owns Forge's required built-in features. It covers the virtio
devices, ext4 and ACLs, container namespaces, cgroups, packet filtering and
Ubuntu's AppArmor support. ARM64 requires 4 KiB pages and 48-bit virtual
addresses. The build disables modules because Firecracker normally boots
with module loading disabled. It also disables the optional BPF preload
helper. The resolved configuration must satisfy every requirement before
compilation starts. A missing or modular required feature fails the build.

Container networking also requires the built-in xtables comment, multiport and
mark matches and MARK target. A native Podman start exposed the missing comment
matcher. The [CNI portmap rules](https://github.com/containernetworking/plugins/blob/v1.1.1/plugins/meta/portmap/portmap.go)
also use multiport and both mark operations for published ports. Checking these
features at build time does not replace native container and port-access tests.

Toolchain versions come from the shared dated archive. The build records
compiler package versions and uses a fixed build user, host and timestamp.
These choices reduce variable build inputs. Independent whole-build
reproducibility remains unproven.

## Output and limits

The private output contains the kernel, resolved configuration, feature
requirements, compiler package list and reported kernel release. It also
contains `COPYING` and the complete checked source archive, including the
kernel's `LICENSES` directory. Keep those source and configuration artifacts
with distributed kernels so recipients can rebuild them.

`kernel.json` records every artifact's SHA-256 and size, plus the input
digests. The producer checks the compiled release against its source pin.
The read-only verifier checks all hashes and the resolved feature set. It
also checks the executable architecture, physical ELF entry point on amd64,
and embedded Linux version banner. It uses no Docker, network or build scripts.
Both commands report `boot_tested: false`. A manifest cannot establish
publisher trust or application compatibility. Use
`sw-machined host runtime import-kernel DIRECTORY --sha256 DIGEST` with an approved
digest to copy and check the bytes in private runtime storage. Read the
[artifact storage runbook](../../../../../../docs/runtime/artifacts.md).
Live boot evidence remains outstanding.

On x86-64, the [ELF loader](https://github.com/rust-vmm/linux-loader/blob/main/src/loader/elf/mod.rs)
uses physical load addresses and a physical entry point. Linux init text can
enter through an ELF segment marked writable rather than executable.

The native amd64 producer compiled the candidate kernel. The ARM64 recipe
requires its own native compile and KVM checks before Forge can claim runtime
support there. Release packaging remains outstanding.
