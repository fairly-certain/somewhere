//! Zero-preinstalled-binary POSIX `sh` guest service actuator (GWR-1).
//!
//! Works over `Executor::run` on every compute provider (Firecracker, Docker, Apple, Boat,
//! Exe, Daytona) with zero guest agent binaries:
//! - Persists slot state (`state.json`, `run.sh`, `env.sh`, `<slot_key>.log`) under
//!   `$HOME/.local/state/forge-services/<slot_key>/` (`0700` dir) so systemd user units and
//!   ownership state survive guest reboots.
//! - Selects `systemd --user` when available, writing an explicit POSIX wrapper `run.sh`
//!   (`0700`) and `env.sh` (`0600`) with single-quote escaping so `%`, `$`, spaces, quotes,
//!   and newlines pass verbatim, plus optional `MemoryMax` (`offline_boot: true`,
//!   `memory_ceiling: true`, `auto_restart: true`).
//! - Falls back to `setsid` background process-group launcher (recording `group_owned: true`
//!   only when `setsid` actually created an owned process group `pgid == pid > 1`, and
//!   `pgid: 0, group_owned: false` when `setsid` is unavailable so the caller's process group
//!   is never signaled).
//! - Uses `/proc/<pid>/stat` field 22 (`starttime`) and `/proc/sys/kernel/random/boot_id` so
//!   PID reuse after crash or reboot can never spoof ownership.
//! - Never sends `SIGKILL` to foreign port listeners; emits structured `port_conflict` with
//!   the foreign PID instead.

/// Self-contained POSIX `sh` script invoked as `sh -c "$SERVICE_ACTUATOR_SCRIPT" sw-svc [<argv...>]`.
pub const SERVICE_ACTUATOR_SCRIPT: &str = include_str!("actuator.sh.inc");
