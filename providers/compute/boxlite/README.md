# BoxLite compute provider

BoxLite runs persistent BusyBox microVMs on a Linux x86-64 host with KVM. The bundle exposes inventory, allocation, start, stop, exact deletion and batch exec. It reports `local_free` economics and local data residency.

The host bridge embeds [BoxLite 0.15.0](https://github.com/boxlite-ai/boxlite/releases/tag/v0.15.0) and serves a private Unix socket. The Somewhere provider reaches it through `deps.http`. Each socket has a dedicated runtime directory and one configured instance. Guests have the BoxLite jailer and seccomp enabled, with no network or host volumes. The bridge picks a pinned OCI image and accepts no image, mount, device or privilege overrides from callers.

## Verify on Linux

You need Bun, `sw` with its `sw-conform` companion, system Bubblewrap with working user namespaces, and read and write access to `/dev/kvm`. The bridge runs as the same unprivileged user as `swd`. The first boot pulls the pinned public BusyBox image from Docker Hub. The published Node package includes the BoxLite runtime.

From the repository root:

```sh
bun install --frozen-lockfile
(cd providers/compute/boxlite/bridge && bun install --frozen-lockfile --ignore-scripts)
TMPDIR=/tmp bun providers/compute/boxlite/test/conform.ts
```

The runner uses a disposable runtime. It checks instance scope and crashes the bridge before looking up a completed allocation, then runs `sw provider conform` with the source bundle. It also checks disk persistence across stop and start. Conformance covers a lost reply, duplicate attempts, provider restarts, recreated identities, exact deletion, non-zero command exits and binary stdin. A successful run checks for leftover native boxes, saves the report to `target/sw-conform/report.json` inside the provider directory, and removes its scratch state.

## Configure an instance

1. Install the bundle from source with `sw provider install providers/compute/boxlite`.
2. Create a persistent private directory for the bridge. Start it with the same instance ID that the daemon will use.

   ```sh
   install -d -m 700 ~/.local/state/sw-boxlite
   bun providers/compute/boxlite/bridge/main.ts ~/.local/state/sw-boxlite boxlite-local
   ```

3. Add the instance to the existing `instances` array in the host's `config.toml`. Use the real absolute socket path.

   ```toml
   [[instances]]
   id = "boxlite-local"
   kind = "boxlite"

   [instances.configuration]
   socket = "/home/your-user/.local/state/sw-boxlite/boxlite.sock"
   ```

   The bundle loads when `swd` restarts, with the command `sw provider install` printed. Check the provider and request it explicitly for offline workloads.

   ```sh
   sw provider list --refresh
   sw machine create boxlite-probe --instance boxlite-local --memory-mib 256
   sw machine wake boxlite-local/boxlite-probe
   sw exec boxlite-local/boxlite-probe --timeout 30 -- uname -s
   sw machine stop boxlite-local/boxlite-probe
   sw machine destroy boxlite-local/boxlite-probe
   ```

Use explicit instance selection for offline work. Leave placement capacity unset in mixed fleets, where a general placement request may need networking or guest provisioning.

The bridge persists the attempt journal and guest disks in the same directory. Keep both when restarting it. Allocation replay uses BoxLite's unique native name and the recorded attempt. A change in observed state advances the generation. Exact deletion requires the current resource ID and generation, and a stopped or broken box. When an interrupted transition cannot be confirmed, lookup reports unknown. A command with an uncertain result never runs again under the same attempt key.

## Limits

- Bundles installed as untrusted prebuilt packages cannot declare Unix sockets. This integration uses Somewhere's trusted source installation.
- Each instance allows eight boxes, each with 1 or 2 vCPUs, 128 to 1,024 MiB of memory and a 1 GiB disk.
- Commands use batch input and output, with a 100 ms to 60 s timeout, up to 512 KiB of input and 16 KiB per output stream. Set an explicit `sw exec --timeout 30` from the CLI. BoxLite's output API decodes UTF-8. Output that may have lost bytes is flagged as truncated.
- The guest image supports offline command execution. This provider omits managed guest provisioning, guest credentials, published ports, snapshots, terminals and automatic TTL.
