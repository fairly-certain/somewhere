# Firecracker host diagnostics

Select Firecracker explicitly while Linux still defaults to Incus:

```sh
sw --backend firecracker doctor
sw --backend firecracker doctor --output json
```

Doctor retains available host checks when machine inventory cannot be read.
JSON and YAML include `inventory_error` when inventory is incomplete. An empty
machine list with this field does not establish that the host has no machines.
Mixed-provider reporting keeps each provider's host evidence and warnings;
check `inventory_error` even when that aggregate command completes successfully.
Direct inventory errors retain their failure exit status.

## What the host checks establish

| Check | Evidence |
| --- | --- |
| Session | The calling process has active `sw-admin` membership. A stale session requires a fresh login. |
| Runtime | The selected socket reports a compatible protocol and the capabilities needed by the application workflow. Registry versions can differ when capabilities remain compatible. |
| Storage | A current pool observation matches the ready owned store's GUID and reports `ONLINE`. This does not calculate conversion peak capacity. |
| Artifacts | The explicitly configured image, kernel and VMM digests match imported receipts for the provider's architecture. Receipts do not establish current native bytes or a successful boot. |
| Network | Retained bridge, DHCP/DNS, firewall and resolver setup agree with the calling host's current boot and configured gateway. Current service ownership, DNS and packet forwarding need their own checks. |
| Publication | The runtime reports an application-base publication. Actual SQL contents, application behavior and recovery still require qualification. |

`ok` applies to the evidence in that row. `fail` identifies a known missing or
incompatible configuration. `unknown` means the observation was unavailable;
it does not establish that the component is absent or healthy. Older services
can still supply supported host facts. Doctor does not query an optional
endpoint when the service lacks its advertised capability.

The host checks use the selected host runner and runtime socket. They perform
no repair, module loading, privilege escalation, guest execution or lifecycle
operation. A missing active administration group or incompatible runtime stops
the subsequent machine inventory read. Storage or configuration failures leave
independent diagnostics available.

After inventory succeeds, the existing doctor workflow can probe versions and
provisioning state in running guests and inspect configured AWS status. An
incomplete inventory skips AWS checks. Stopped or suspended guests are not
started to complete the report.

## Act on the evidence

Review the provider-aware setup checklist for missing configuration. It shares
the artifact, pool and retained-network checks with doctor:

```sh
sw --backend firecracker host setup --output json
```

Review a service update before applying it. A CLI update alone does not change
the pinned management service. Preserve any pending recovery experiment and its
retained generations before changing that service.

For native qualification, follow the
replacement plan and retain
evidence from actual guests and applications. A published base or completed
database marker alone does not establish application login, database isolation or recovery.

Use [runtime observations](execution/observations.md) for memory and
lifecycle measurements. Configured RAM, reservations and measured usage remain
different quantities; an unavailable measurement must remain unavailable.
