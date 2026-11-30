# Somewhere private boot diagnostics

The runtime source now captures a bounded prefix of each new boot's combined
jailer, Firecracker and guest serial output. Read it explicitly through the
administration socket. Normal observations and lifecycle errors contain no
console payload. An older installed service can lack this feature.

```sh
sw-machined host runtime status
sw-machined host runtime launches --output json
sw-machined host runtime boot-log "$attempt_id"
sw-machined host runtime boot-log "$attempt_id" --output json
```

The service must advertise `private-boot-log`. Use the boot attempt ID from
`launches`, rather than the machine ID. This selects one retained generation,
including a failed or stopped generation. Reading never starts, resumes,
repairs or probes a guest. Keep exported output in private local state because
guest boot logs can contain application configuration or credentials.

Text output escapes terminal controls while preserving line breaks and tabs.
JSON output encodes `data` as base64, preserving arbitrary bytes.
There is no public TCP endpoint or browser-facing log route.

## Capture ownership

New launch reviews reference the installed, root-owned Somewhere executable by its
SHA-256 installation path. The runtime checks its directories, file ownership,
mode and bytes before activation. Changing the ordinary Somewhere CLI symlink does
not change a retained machine unit or its collector.

Preparation writes a private, immutable invocation outside the guest's jail.
It binds the machine, attempt, host boot, approved VMM digest and numeric host
identity. It contains no caller command or environment. The supervisor checks its
systemd cgroup and host boot before deriving the pinned jailer arguments.

The launcher starts a collector with inherited pipe and file descriptors.
Only after the collector acknowledges those descriptors does it run the jailer.
The jailer's PID file still identifies Firecracker as the unit's main process.
Existing supervised API/vsock peer checks remain unchanged. The collector stays
in that VM's cgroup and shares its CPU and memory ceiling, including the reserved
VMM overhead. It needs no separate unit or dependency on the management service.

The collector retains the first 1 MiB plus one byte that establishes truncation.
The API returns at most 1 MiB. A separate one-byte status records completion or
an I/O error. Files have mode 0600 and live in a service-owned directory outside
the guest-writable jail. The VM receives only the output pipe, not the log files.
Symlinks, hard links, changed ownership, unsafe modes and oversized files fail
inspection. Capture creation is exclusive and never overwrites an earlier file.

After the prefix fills, the collector drains excess output without retaining it.
A failed file write also switches to draining. This avoids a file-size signal or
broken output pipe caused by a full prefix or failed disk write. Arbitrary
collector process death and uninterruptible host I/O are separate failure cases.
The collector exits after stream EOF. Unit shutdown can interrupt capture.

`capture_state` is one of:

| State | Meaning |
| --- | --- |
| `unavailable` | No capture exists, including legacy boot units or activation that has not begun |
| `open-or-interrupted` | Capture has no completion acknowledgement. It may still run or have been interrupted |
| `finished` | The collector reached EOF and acknowledged its result |
| `io-error` | Capture or stream I/O failed. The retained prefix can be incomplete |

`truncated` means output exceeded the returned prefix. It does not describe
loss caused by an I/O error or interrupted capture. These states do not imply
guest readiness, successful shutdown or application consistency.

## Compatibility and verification

Protocol 1 adds a typed, read-only boot-log route. Registry schema 16 stays
unchanged because no durable record field changes. Retained unit text preserves
its executable pin. Existing legacy units keep their previous behaviour and
report unavailable diagnostics. The service reports unavailable historical output.

Source checks cover exact binary prefixes, truncation boundaries, overflow
consumption, failed writes, safe file inspection, the protected Unix route and
terminal-control escaping. Reads leave lifecycle records unchanged. The pinned
jailer invocation retains its existing process and device contract.

The local amd64 service now runs `7bf6b3c`. Native checks passed managed boot,
1,458,000 serial bytes from the guest, the exact file/API limits, same-cgroup
process accounting, manager restart and retained reads after stop. Legacy
units correctly returned unavailable diagnostics. Separate disposable units
captured a jailer permission failure and a Firecracker configuration failure
before guest boot. Those probes used no guest disk or TAP.

The native record
separates those checks from source tests. Failed-disk draining remains source
test evidence. Collector death, interrupted capture, host reboot recovery,
application-base cloning and conversion remain separate gates.
