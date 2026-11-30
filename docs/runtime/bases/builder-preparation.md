# Bound builder guest preparation

Guest preparation runs a fixed Linux recipe for one held sealing reservation.
It stops declared writers and clears clone identity. Its acknowledgement binds
the original boot and root. It does not publish a base or certify final disk
cleanliness or prepared application data.

Builders with completed application data use
`prepare-application-builder-seal` with approved sealing inputs instead.
That operation requires `application-builder-preparation` and registry schema 25.
It retains current local data verification and clean PostgreSQL stop evidence.
The application finalisation record
describes its command, retry rules and actual host qualification.
The bootstrap operation below refuses application data metadata without that approval.

Install a CLI and service advertising `builder-guest-preparation` first.
The preparation journal requires registry schema 19 or later. Sealing reservations retain their
schema-18 encoding. The upgrade adds a separate preparation journal and writes
a private standalone backup before changing the schema.

```sh
sw-machined host runtime reserve-builder-seal "$builder_id" --request-id "$request_id" --output json
sw-machined host runtime prepare-builder-seal "$reservation_id" --output json
sw-machined host runtime builder-preparations --output json
```

The preparation request accepts only its reservation ID and an empty body.
Callers cannot choose a command, guest path, recipe, boot or claimed result.
The manager checks retained machine/root identity, live boot binding and native
root lineage before contacting the guest. The guest agent checks the expected
kernel boot ID before execution.

## Recipe and declared checks

The pinned recipe requires the bootstrap guest role, UID 1000 at the declared
home, an ext4 root on `/dev/vda` and a temporary `/run` filesystem.
Unexpected persistent mounts or additional login homes cause refusal.
These checks prevent an incomplete volume set from silently becoming a base.

Before stopping services, the recipe rejects declared credential stores in the
login user's home and `/root`. Shared policy owns the known synchronised files
and coding-agent stores. Additional base checks cover AWS caches/configuration,
private SSH key names, package and Git credentials, Docker/container auth,
Kubernetes configuration and PostgreSQL password files.
An empty non-secret OMP database keeps its existing inspection policy.
These checks inspect declared stores. They do not scan arbitrary private
files. Controlled provisioning inputs remain a separate publication requirement.
Existing Incus and Apple credential-copy deletion keeps its original file set.

Preparation and clone identity activation now derive their declared units from
one embedded service policy. It includes the generated `sw-stack.service`
and Mailpit's installed `sw-mailpit.service` name. The supplied
`mailpit.service` name retains its existing coverage. The guest control agent stays outside that set.
A source contract checks the Linux provisioning artifacts against this policy.

Preparation stops the known application and SSH units and login processes.
It stops every configured PostgreSQL cluster, including manually started ones.
It stops local Docker containers and the known container units.
Runtime unit conditions inhibit restarts while persistent application/database
units stay disabled. The guest control agent remains available for shutdown.

The recipe stops random-seed writeback before removing the seed file.
It clears default SSH host keys, the machine environment file and user lingering.
It empties `/etc/machine-id`, restores the D-Bus machine-ID alias and resets the
stored hostname. Preparation retains PostgreSQL data and container storage.
All declared cleanup conditions must pass before acknowledgement.

## Journal and retry behaviour

The manager commits `planned` intent before guest work. The recipe fingerprint
covers its embedded program and credential-check inputs. The receipt binds the
reservation, machine, root GUID, boot attempt, host/guest boots and invocation.
It includes configured PostgreSQL cluster identifiers, with no data or secrets.

The guest retains a private immutable intent and receipt under its reservation.
Atomic no-replacement publication syncs the file and directory.
A pending retry checks the same binding and recipe. If the guest receipt already
exists, the recipe rechecks the cleaned state before returning that receipt.
Conflicting or mutable receipts fail inspection.

Only a matching acknowledgement and successful guest exit publish `prepared`.
A lost command result or failed host journal update leaves `planned` intent and
the sealing exclusion. A retry can recover the same guest acknowledgement.
An already published host receipt replays unchanged without guest work.
It records the completed preparation, not continuous guest health.

Failures retain only fixed phase codes. Raw guest stderr, credential paths and
command output do not enter the journal. Inspect the preparation record for
`preflight`, `writers`, `database`, `containers`, `identity`, `verify` or `receipt`.
Native waits retain no lifecycle lock, so another machine can still stop.

If a refused input needs correction, stop the builder and abandon the incomplete
reservation through its checked operation. Start a fresh boot and update only
the intended temporary inputs. Then reserve a new sealing intent.
These operations retain exclusion until checked inactivity.

## Native qualification

The `32b9b7c` service passed the disposable builder checks.
A synthetic credential file caused refusal before identity cleanup.
After a fresh boot removed that fixture, preparation completed in the guest.
A failed host receipt update retained planned intent. Retry after management
restart recovered the same guest receipt and published its bound acknowledgement.
Published replay stayed identical while running and after graceful stop.

A later boot generated a different machine ID. The random seed reappeared.
Explicit SSH key generation produced different host keys. Machine configuration
stayed absent.
The retained PostgreSQL cluster still contained its synthetic test row.
All four disposable guests ended stopped, with no held sealing reservation.
The Incus configuration and lifecycle projection matched baseline.
See the native record
for failed attempts, schema upgrade evidence and workload limits.

## Remaining publication requirements

Preparation keeps the sealing reservation held. It performs no shutdown or
snapshot. Continue with [checked capture](builder-capture.md)
after normal shutdown. Capture requires the matching non-forced exit receipt,
positive native inactivity and supported clean ext4 shutdown metadata.
An abrupt guest reset already proved that exit zero can accompany an unclean
disk. Current capture covers the declared single root. Prepared application
generations and verified independent clones remain required by the
base design.


The installed `7a5eda2` service also passed declared-service ordering checks.
Harmless stack and Mailpit stand-ins stopped before identity cleanup and stayed
disabled after another boot. The older recipe's missing coverage was reproduced
on the same builder. Exact fixtures were removed without capture. The
service-policy record
separates that evidence from the remaining full application-base requirements.

The actual 29 October application build exposed an installed-name gap.
Mailpit's installer renames its supplied unit to `sw-mailpit.service`.
The earlier guard inspected the supplied filename and the main Linux script,
so it missed the helper's destination. The strengthened guard follows provided
shell references from the Linux entry point and checks literal installed paths.
It failed on that destination before the policy included it.
Service `b7b621c` now carries the repaired policy with schema 22 unchanged.
A fresh disposable named-unit fixture reproduced the old manager's late stop.
The repaired manager stopped it before clearing identity. It stayed disabled
and inactive after another boot, and the owned fixtures were removed.
This qualifies installed-name ordering. The complete application-base workload
and clone checks remain open. The build recipe independently disables Mailpit;
that alone does not qualify manager sealing or clone identity.
