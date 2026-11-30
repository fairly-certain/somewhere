# Somewhere runtime cold machine lifecycle

The runtime source now provides create, start and stop operations above the
existing resource and boot journals. Create selects an explicit retained OS
image. It prepares the machine's dedicated account, writable root and network
lease, then starts one supervised boot generation. This is runtime integration.
Normal ticket provisioning, base cloning, suspension, destruction, fleet and
dashboard integration remain outstanding. Native KVM and application checks
still require live qualification.

Check `sw-machined host runtime status` for `cold-machine-lifecycle`. Updating the CLI
does not update the pinned management service. Use a fresh login or agent session
when its active groups lack `sw-admin`.

## Prepare shared host services

Import the [approved artifacts](../artifacts.md), initialise the
[owned pool](../storage/storage.md) and configure the
[shared network](../network/network.md). Explicitly enable its DHCP/DNS,
[firewall](../network/firewall.md) and host DNS route first. Cold create does
not select a new pool, change global forwarding or configure an unrelated bridge.
It can finish a journalled shared-service refresh while preparing its lease.

## Create and start

```sh
sw-machined host runtime create cold-example \
  --request-id "$creation_request_id" \
  --cpus 8 --memory-mib 12288 --disk-gib 50 \
  --image-sha256 "$approved_image_sha" \
  --kernel-sha256 "$approved_kernel_sha" \
  --vmm-sha256 "$approved_vmm_manifest_sha"

sw-machined host runtime start "$machine_id" --request-id "$boot_request_id"
sw-machined host runtime stop "$machine_id"
# Explicit fallback if graceful guest shutdown cannot finish:
sw-machined host runtime stop "$machine_id" --force
```

Use the actual preserved resource limits. Both request IDs must be 32-character
lowercase hexadecimal values. Retain the creation request while retrying create.
Use a fresh boot request for an intentional later cold start.

The definition fixes the name, guest identity, artifact pins and limits before
preparation. A failed create can leave that definition and partial resources.
Inspect `machines`, `launches`, `identities`, `disks` and `network status`.
Retry resumes retained IDs. It does not allocate another definition or root.
A completed request never resurrects its stopped generation. Start with a new
request for that later boot. A wake of an existing running generation only
observes it. It does not prepare resources or restart shared services.

The boot journal reserves a `preparing` generation before account, disk or TAP
effects. Admission reserves its guest RAM plus VMM overhead before preparation.
Other starts account for this commitment without looking for a nonexistent unit.
A final admission check still applies before activation. Limits remain unchanged.

The worker copies the image without holding the global lifecycle lock. Another
machine can stop while that copy runs. Readiness waits also release lifecycle
and resource locks. Each probe reloads retained intent, so force-stop can
interrupt an unready boot without a stale observer restoring running desire. Stop records its desired state before
cancelling a preparation and waiting for it to finish. An incomplete drain
retains the reservation and returns an error. Manager recovery can finish a
recorded pre-start stop when no preparation worker remains. It never starts a
preparation automatically.

After preparation, the same boot record acquires its checked root and network
references. Unit preparation and activation use the existing one-shot boundary.
A lost activation reply only permits observation or stop. The runtime never
repeats activation for that request. Graceful stop uses the guest control path.
Force targets only the checked owned unit.

A successful start proves control readiness. It does not prove guest DHCP,
application DNS, company routes, database health or browser access. Check those
inside the disposable guest before admitting converted machines. Neither create
nor start copies or cuts over an Incus source.

A pending [root checkpoint](../recovery/checkpoints.md) also blocks starts.
Finish its original request before starting that machine again. A published
checkpoint releases this exclusion. It does not make a saved RAM state.

## Compatibility and evidence

Registry schema 14 admits normal machine generations and preparation without a
root reference. It attaches that reference before unit preparation. The upgrade
preserves older canary boots and creates a standalone private backup first.
Older runtimes refuse the new schema. Follow
[registry recovery](../artifacts.md#registry-upgrade-and-rollback)
before attempting a binary rollback. Canary commands remain diagnostic operations.
They cannot stop a normal machine generation.

Tests exercise real SQLite journals and the protected Unix API. They cover
intent failure, resource recovery across registry reopen, lost activation,
preparation cancellation and independent stop progress. Admission tests check
pending RAM commitments. CLI wire tests check resource values and typed requests.
Privileged resource and process effects remain simulated. Passing these checks
does not establish a native boot, full lifecycle or completed conversion.
