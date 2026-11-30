# Approved Firecracker host executables

Forge stores Firecracker and jailer as a matched upstream release. The embedded
`releases.json` catalog owns their archive and file hashes for Linux amd64 and
arm64. It also retains the upstream licence, notice and checksum files.
The current selection is 1.17.0.

```sh
sw-machined host runtime prepare-vmm --arch amd64 --directory ./private-vmm
sw-machined host runtime verify-vmm ./private-vmm --output json
sw-machined host runtime import-vmm ./private-vmm --sha256 "$approved_vmm_manifest_sha"
sw-machined host runtime vmm-status
```

`prepare-vmm` downloads the selected public upstream archive. Use `--archive FILE`
to reuse a local copy. The producer checks the complete compressed archive
before reading its members. It publishes a new private directory containing
only the selected files, the complete archive and a canonical `vmm.json`.
No upstream program runs during preparation or verification.

The static checks require the pinned bytes, the requested Linux architecture
and a self-contained ELF executable. They accept upstream's static PIE files
without allowing a dynamic interpreter or shared-library dependency. The
[jailer documentation](https://github.com/firecracker-microvm/firecracker/blob/v1.17.0/docs/jailer.md)
requires a matched static Firecracker/jailer pair.

## Runtime installation and trust

`import-vmm` uses the existing private
[artifact store](../../../docs/runtime/artifacts.md). The service must
advertise `trusted-vmm`. Its own embedded catalog must approve the complete
manifest. Changing a manifest, supplying another executable or approving a
different SHA-256 locally cannot widen the service's host executable catalog.
The receiver also checks every stored file against the approved hashes.

Only Firecracker and jailer receive host execution permission. Their files use
mode `0555`. Provenance files use `0400`. The enclosing object uses `0500` under
the service's private state directory. Archive modes and ownership have no
effect on this policy. The service completes verification before publishing
an executable object and its receipt.

`vmm-status` checks the current native release's stored bytes and permissions.
It reports a missing or damaged installation without starting a program or
opening KVM. Its `boot_tested: false` field remains explicit. Jailed VM starts,
host qualification and application checks remain outstanding.

Preparing both architectures checks their distributions and executable formats.
Native amd64 version probes passed. ARM64 execution and KVM validation still
require native hardware before Forge can claim that runtime support.

## Updates and recovery

The catalog retains approved versions separately from its `current` selection.
Append a qualified release when updating it. Keep older entries while a machine
or saved state still references them. A CLI update neither replaces retained
executables nor changes an existing machine's selected release.

Review archive hashes and member hashes against the official
[release](https://github.com/firecracker-microvm/firecracker/releases/tag/v1.17.0).
Account for the [host recommendations](https://github.com/firecracker-microvm/firecracker/blob/v1.17.0/docs/prod-host-setup.md)
and the guest kernel policy. Test updates through a disposable canary,
snapshot recovery and full application checks before changing operational pins.
The embedded toolchain drift audit includes these sources and constraints.

Host executable semantics require registry schema 3 or later. The
[registry runbook](../../../docs/runtime/artifacts.md) covers current
upgrades and private backups. An older runtime refuses a newer schema. Existing image and kernel receipts retain
their identity and non-executable host modes.
