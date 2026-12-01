# Podman compute provider

The Podman provider runs persistent, offline BusyBox containers on x86-64 Linux. It uses Podman 5.7's native Libpod API. It exposes inventory, allocation, start, stop, exact deletion and batch exec. Economics are `local_free` with local data residency.

The Somewhere bundle talks to a private bridge through `deps.http`. The bridge owns a SQLite journal and connects to an exclusive rootless Podman service. Keep the journal and the native store together across restarts. Each bridge directory serves one instance, and each instance needs its own native service and store. Route lifecycle writes through the bridge so the generation check and the corresponding native write share the same lock.

The bridge records each allocation before calling Podman. Recovery checks the deterministic native name, ownership labels and allocation settings before adopting a container. Once recorded, the full native ID identifies the resource. Stop and start update the generation using Podman's state and timestamps. Exact deletion takes the current generation of a stopped container and uses non-force removal by full ID. The bridge keeps ambiguous transitions pending and refuses later writes to that container until it can confirm the result. A command with an uncertain result is never re-executed under the same attempt key.

## Run the qualification

Use Bun, `sw` with `sw-conform`, working Bubblewrap, and rootless Podman 5.7 with subordinate UID and GID ranges and delegated cgroup v2 CPU, memory and PID controllers. The test pulls a digest-pinned public image into disposable storage. You can point `PODMAN_BIN` at a privately extracted Podman executable or wrapper, and set `PODMAN_SIGNATURE_POLICY` to an absolute path when its policy lives outside the default locations.

```sh
bun install --frozen-lockfile
TMPDIR=/tmp bun providers/compute/podman/test/conform.ts
```

The runner holds a real native create reply while killing the bridge, then restarts both processes to recover and replay the same allocation. It checks ownership with a second container carrying copied labels, checks byte-exact and bounded exec, and confirms that a disk marker survives stop and wake. It runs `sw provider conform`, deletes the seed by full ID and current generation, and checks for remaining containers. The report goes to `target/sw-conform/report.json` inside the provider directory.

## Configure an instance

Install the bundle as trusted source with `sw provider install providers/compute/podman`. Start the service and bridge as the same unprivileged user as the Somewhere daemon. The example uses separate private directories for the Podman store and the bridge journal. Keep the socket paths short enough for Unix sockets.

```sh
umask 077
podman_state="$HOME/.local/state/sw-podman"
bridge_state="$HOME/.local/state/sw-podman-bridge"
install -d -m 700 "$podman_state" "$podman_state/xdg" "$bridge_state"
printf '[engine]\nexit_command_delay = 5\n' >"$podman_state/containers.conf"
export XDG_RUNTIME_DIR="$podman_state/xdg"
export CONTAINERS_CONF_OVERRIDE="$podman_state/containers.conf"
podman --remote=false --root "$podman_state/graph" --runroot "$podman_state/run" \
  --tmpdir "$podman_state/tmp" --storage-driver=vfs --cgroup-manager=cgroupfs \
  pull docker.io/library/busybox@sha256:f6a95d611e0a8780fabdb2aec43e31275b2720dfefa3e41b16835bfc42454478
podman --remote=false --root "$podman_state/graph" --runroot "$podman_state/run" \
  --tmpdir "$podman_state/tmp" --storage-driver=vfs --cgroup-manager=cgroupfs \
  system service --time 0 "unix://$podman_state/podman.sock"
```

The service retains exec exit metadata for five seconds before starting its fallback cleanup. In a separate shell, start the bridge with the same instance ID that the daemon will use.

```sh
bun providers/compute/podman/bridge/main.ts \
  "$HOME/.local/state/sw-podman-bridge" podman-local \
  "$HOME/.local/state/sw-podman/podman.sock"
```

Add the instance to the existing `instances` array in the host's configuration. Use the actual absolute bridge socket path.

```toml
[[instances]]
id = "podman-local"
kind = "podman"

[instances.configuration]
socket = "/home/your-user/.local/state/sw-podman-bridge/podman-bridge.sock"
```

Select this instance explicitly for offline workloads. Leave placement capacity unset in mixed fleets where a general placement request may need networking or guest provisioning. The bridge checks for rootless seccomp, private Podman storage and the pinned image before reporting readiness or allocating.

## Limits

- This provider runs trusted local commands under container isolation. Each container runs as UID 65534 with a private network namespace, no added mounts, no capabilities, seccomp and no new privileges. Keep the native socket private to the service owner.
- Each instance allows eight containers, with 1 or 2 vCPUs, 128 to 1,024 MiB of memory and a 256 PID limit per container. Set aside sufficient space for writable layers.
- Batch exec uses the persistent guest directory `/tmp`. It accepts up to 512 KiB of input and returns up to 16 KiB per output stream. Specify a timeout from 100 ms to 60 s. The guest timeout terminates the requested foreground program. Stopping the container also terminates guest processes that a command left in the background.
- Managed guest provisioning, credentials, networking, checkpoints, terminals and automatic TTL are outside this scope.
