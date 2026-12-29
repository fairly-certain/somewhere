# Android emulator pools and Cuttlefish fork spike plan

This guide covers RAM-gated multi-slot Quick Boot Android emulator pools on Linux KVM hosts and the bounded spike plan for evaluating Cuttlefish (`crosvm` + `qcow2` + `userfaultfd`) as a faster-forking backend.

## Guest runtime: `sw-android-emu.sh`

Default single-emulator behaviour is unchanged (`SW_ANDROID_SLOT=0`, serial `emulator-5554`, console port `5554`, ADB port `5555`, bridge port `27183`, state directory `~/.local/state/sw-android`).

### Multi-slot isolation

Set `SW_ANDROID_SLOT` to an integer in `0..63` to run isolated emulator instances inside one Linux KVM host:

| Slot range | Console ports | ADB ports | Bridge ports | State directory |
| --- | --- | --- | --- | --- |
| `0` | `5554` | `5555` | `27183` | `~/.local/state/sw-android` |
| `1..15` | `5556..5584` (even) | `5557..5585` (odd) | `27184..27198` | `~/.local/state/sw-android/slot-<slot>` |
| `16..63` | `5586..5680` (even) | `5587..5681` (odd) | `27199..27246` | `~/.local/state/sw-android/slot-<slot>` |

Each slot isolates:

- `lock`, `pid`, `emulator.log`
- `routes.json` (ADB reverse route ownership)
- `control-fence.json` (human/agent control fence)
- `bridge.pid`, `bridge.ready`, `bridge.log`, `bridge.ctrl.sock`

Slot `0` keeps the legacy `sw-emu-bridge` launch flags and single-row state file (`/run/somewhere/emulators.json`, or `${XDG_RUNTIME_DIR:-/tmp}/somewhere-emulators.json`). Slots `1..63` pass `--serial "$serial" --dir "$dir" --listen "0.0.0.0:$bridge_port" --state-file "$dir/emulators.json" --ready-file "$dir/bridge.ready" --control-socket "$dir/bridge.ctrl.sock"` so every bridge sees a single-row JSON array matching `sw-emu-bridge` and `decodeMobile()`, and never collides on control sockets or state files.

An aggregate pool inventory is maintained separately at `~/.local/state/sw-android/pool-inventory.json` (updated under `~/.local/state/sw-android/emulators.lock`, sorted by `adb_port`) and can be inspected read-only with `sw-android-emu.sh pool-status`. If `pool-inventory.json` or a slot's `emulators.json` exists and is unreadable or malformed JSON, commands fail loudly instead of overwriting other slots' state.

### Isolation and non-inheritance invariants

- **Fresh, distinct `boot_id`:** Quick Boot `-read-only` clones restored from the same `ram.img` can report the same guest kernel `sys.boot_id`. On `slot > 0` or `SW_ANDROID_DISPOSABLE=1` launches, `sw-android-emu.sh` generates a fresh per-launch nonce (`$dir/launch-nonce`, removed on `stop`) and binds `boot_id` as `${raw_boot_id}.s${slot}-${nonce}`. Slot `0` non-disposable runs keep the raw `sys.boot_id`. Active-slot collisions in `pool-inventory.json` fail loudly.
- **No inherited routes or fences:** `routes.json` and `control-fence.json` live inside the per-slot directory. `restore_app()` reads only the slot's single-row `emulators.json` and matches both `.id` and `.boot_id`, so a slot never inherits another slot's app package, APK digest, or JS revision.
- **No inherited credentials:** mobile sandboxes are created with `no_credentials: true` and sealed AVD images contain no developer SSH keys, tokens, or ADB keys (`sw-android-provision.sh`).

### Host RAM admission gate and `capacity`

Before launching an emulator (`start`, when that slot is not already running), `sw-android-emu.sh` takes `~/.local/state/sw-android/admission.lock`, prunes stale reservations for dead/zombie PIDs under `~/.local/state/sw-android/reservations/`, sums pending reservations for other live slots, reads `MemAvailable:` from `/proc/meminfo` (override for tests via `SW_ANDROID_MEMINFO_FILE`), and requires:

```text
MemAvailable - pending_reserved_mib >= emu_ram_mib + SW_ANDROID_RESERVE_MIB
```

When `SW_ANDROID_EMU_RAM_MIB` is unset, `emu_ram_mib` is parsed from the AVD's `config.ini` `hw.ramSize` (supporting bare MiB, `M`/`MB`, and `G`/`GB`), defaulting to `1024` if absent or unreadable. `SW_ANDROID_RESERVE_MIB` defaults to `768`. Both RAM and reserve values are bounded to `1..1048576` MiB in both Bash and Go. `start` writes a per-slot reservation file bound to its own PID before launching `emulator` and releases it on `ready` or exit via `EXIT` trap, preventing concurrent `start` calls from passing admission before QEMU faults in its memory.

If effective RAM is insufficient, `start` fails before checking `/dev/kvm` or invoking `emulator`:

```text
sw-android-emu: insufficient host RAM: available X MiB (pending reserved P MiB, effective E MiB) < required Y MiB (guest Z MiB + reserve R MiB)
```

Set `SW_ANDROID_SKIP_RAM_CHECK=1` only when intentionally bypassing the gate for diagnostics.

To inspect capacity without touching `/dev/kvm`, creating locks, or booting an emulator:

```bash
sw-android-emu.sh capacity --count 4 --ram-mib 1024 --reserve-mib 768
```

Output JSON includes `available_mib`, `pending_reserved_mib`, `reserve_mib`, `per_emu_mib`, `requested`, `max_fit`, `fits`, `quick_boot_file_backed`, `slot`, `serial`, `port`, `adb_port`, and `bridge_port`. `max_fit` and `fits` subtract live `pending_reserved_mib` from `available_mib`.

### Disposable Quick Boot shared RAM

`sw-android-emu.sh` reports `quick_boot_file_backed: true|false` in both `capacity` and slot `emulators.json` entries by checking for a **non-empty** file at:

```text
${ANDROID_AVD_HOME:-$HOME/.android/avd}/sw-android-15.avd/snapshots/default_boot/ram.img
```

This only reports presence of a non-empty snapshot file on disk; actual Quick Boot restore behaviour and shared-page RAM savings still require live KVM verification.

Pass `SW_ANDROID_DISPOSABLE=1` on `start` to launch `emulator` with `-read-only`. `-memory "$emu_ram_mib"` is passed whenever `SW_ANDROID_DISPOSABLE=1`, `slot > 0`, or `SW_ANDROID_EMU_RAM_MIB` is explicitly set so the guest cannot exceed the admitted RAM budget. Default single-emulator runs omit `-read-only` (and `-memory` when unset) so writable template creation and updates remain unchanged.

## CLI pool planner: `sw mobile pool plan`

Use `sw mobile pool plan` to compute admission math, slot assignments, and launch batching before creating a pool:

```bash
sw mobile pool plan --count 10 --available-mib 16384 --ram-mib 1024 --reserve-mib 768 --disposable
sw mobile pool plan --count 4 --available-mib 8192 --disposable -o json
```

Flags:

- `--count N` (`1..64`): number of slots to plan.
- `--start-slot S` (`0..63`): first slot index (`start-slot + count <= 64`).
- `--available-mib M`: host `MemAvailable` in MiB (defaults to reading local `/proc/meminfo` on Linux).
- `--ram-mib R`: per-emulator memory budget in MiB (`1..1048576`, default `1024`).
- `--reserve-mib K`: host reserve in MiB (`1..1048576`, default `768`).
- `--disposable`: plan read-only Quick Boot clones (`-read-only`).
- `--parallel-launches P` (`1..8`, or `0` for auto): explicit cap on concurrent launches.

### Launch-storm throttling

Starting many Linux Android emulators simultaneously saturates CPU and disk I/O during boot animation and package scanning. `EffectiveLaunchParallelism` applies:

- `1..8` emulators: default parallelism `min(count, 4)`.
- `> 8` emulators: automatically throttled to `2` concurrent launches.
- Explicit override (`1..8`): honoured, capped at `count`.

`remaining_after_mib` equals `available_mib - (requested * per_emu_mib + reserve_mib)`, so negative values indicate the exact shortfall. `sw mobile pool plan` exits `0` with `admission.fits_group: false` and a warning when RAM is insufficient, while invalid arguments fail with `SW_USAGE`.

`sw mobile up` drives slot `0` per sandbox today and accepts `--reserve-mib <MiB>` and `--disposable` on Android runs to forward `SW_ANDROID_RESERVE_MIB` and `SW_ANDROID_DISPOSABLE=1` to `sw-android-emu.sh start`. Multi-slot guest pools are driven via `SW_ANDROID_SLOT` and decoded with `decodeMobileSlot`.

## Cuttlefish (`crosvm` + `qcow2` + `userfaultfd`) fork spike plan

Quick Boot `ram.img` pooling reduces memory duplication across clones inside one host, but it still boots through the QEMU-based Android emulator with a single shared AVD directory contract and coarse snapshot semantics. Cuttlefish running on `crosvm` with `qcow2` disk overlays and `userfaultfd`-backed lazy memory restore offers a plausible next step if fork latency or copy-on-write density becomes the bottleneck.

### Target environment and constraints

- **Host:** Boat `x86_64` KVM instance (Linux, accessible `/dev/kvm`, nested virtualisation enabled).
- **Graphics constraint:** headless Boat guests lack hardware GPU passthrough, so run with `guest_swiftshader` software rendering. Treat frame-rate, UI-jank, and cold-render CPU overhead under `guest_swiftshader` as measured facts rather than assuming parity with GPU-backed hosts.
- **Filesystem constraint:** pass `--enable_virtiofs=false` during the spike so guest-host sharing does not introduce unmeasured virtiofs daemon memory overhead or escape paths between disposable clones.
- **Security constraint:** every forked instance must receive fresh `boot_id`, fresh adb keys/transport identity, isolated `routes.json`, and isolated `control-fence.json`. No credentials or routes may cross a fork boundary.

### Alignment with `somewhere` and `same-again`

- **Somewhere `Generation` snapshots:** map each sealed Cuttlefish base (`qcow2` backing image + `userfaultfd` memory snapshot) to an immutable provider capture pinned by `machine.checkpoint.v1` and resource `Generation`. Cloning creates private writable `qcow2` overlays bound to a new `Generation`, preserving the same fail-closed binding checks used by `sw mobile`.
- **`same-again` (`sa shrink`):** benchmark whether Cuttlefish disposable forks can support fast deterministic UI repros and failure-minimisation sweeps (`sa shrink`) where many short-lived Android states branch from one sealed pre-test checkpoint without repeating full Gradle/APK boot cycles.

### Spike phases

1. **Base build (bounded, single Boat instance):** install Cuttlefish host tools (`cvd` / `launch_cvd`) and Android 15 `x86_64` image on one disposable Boat KVM machine. Launch with `--gpu_mode=guest_swiftshader --enable_virtiofs=false`, verify ADB readiness and screenshot capture, and record baseline boot time, RSS, and disk footprint.
2. **Snapshot and `userfaultfd` fork test:** take one clean post-boot snapshot, then spawn 2, 4, and 8 concurrent disposable forks using private `qcow2` overlays and `userfaultfd` lazy page faulting. Measure time-to-`sys.boot_completed=1`, time-to-first-app-frame, per-fork `Pss` after idle and after app launch, and host `MemAvailable` drift.
3. **Isolation verification:** confirm each fork exposes a distinct ADB port/serial, distinct `sys.boot_id`, zero shared reverse routes, and clean overlay teardown leaving the backing snapshot untouched (SHA-256 unchanged).
4. **Head-to-head comparison vs Quick Boot `ram.img`:** run the exact same app launch and short `sa shrink`-style restart loop on both Cuttlefish and `sw-android-emu.sh` (`SW_ANDROID_DISPOSABLE=1`, `quick_boot_file_backed: true`) on identical Boat instance sizing.

### Go / no-go metrics

Proceed past the spike only if Cuttlefish beats disposable Quick Boot `ram.img` on at least one primary bottleneck without regressing isolation or stability:

| Metric | Go target vs Quick Boot `ram.img` | No-go trigger |
| --- | --- | --- |
| Fork-to-app-interactive latency (p50) | `>= 2x` faster than Quick Boot restore | Same or slower, or high `userfaultfd` stall spikes |
| Incremental memory per idle clone (`Pss`) | `<= 60%` of Quick Boot `-read-only` clone `Pss` | Higher memory footprint or early OOM at `<= 8` clones |
| `guest_swiftshader` stability | `100%` pass across 20 consecutive fork/render/teardown cycles | Flaky compositor hangs or crashed `crosvm` workers |
| Backing-snapshot integrity | Immutable SHA-256 across all 20 cycles; zero cross-fork state leakage | Any mutation of backing image or leaked route/boot identity |
| Operational complexity | Reproducible single-script install compatible with `sw mobile snapshot` | Fragile host kernel/module requirements absent from Boat base images |

Record results beside the spike experiment and destroy all temporary Boat machines after verification.
