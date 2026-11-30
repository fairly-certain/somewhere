# Base candidates and verification clones

A candidate registers one checked builder capture as an immutable source.
It does not publish a base or allow ordinary ticket machines to consume it.
The current consumer is a protected verification clone.

The service and CLI must advertise `application-base-candidates`.
Registry schema 21 added generation records and nullable foreign keys on machines
and roots. Schema 22 adds private per-boot identity activation and stable instance
identity records. Existing bootstrap records and embedded receipts keep their encoding.
Upgrades retain a standalone backup. Older writers must refuse schema 22.

```sh
sw-machined host runtime prepare-base-generation "$capture_id" --request-id "$request_id" --output json
sw-machined host runtime base-generations --output json
sw-machined host runtime create-verification-clone "$generation_id" \
  --request-id "$clone_request_id" --name fc-base-verification-one \
  --cpus 2 --memory-mib 2048 --disk-gib 14 --output json
sw-machined host runtime start "$machine_id" --request-id "$boot_request_id" --output json
```

Select concrete resource limits. Disk capacity must cover the complete captured
root. Test limits do not authorise reducing existing fleet allocations.

## Candidate provenance

Registration requires a completed checked capture, its permanent builder fence,
matching preparation and the canonical ready checkpoint. The native driver
checks the snapshot's ownership and exact GUID. An ordinary stopped checkpoint
cannot substitute for this provenance.

The generation retains capture and checkpoint foreign keys. Its request ID
belongs to the calling administrator. Retry retains the same generation.
Retargeting the request or using another request for the same capture conflicts.
Passive listing reads retained metadata. It never recreates a missing source.

## Clone ownership

Clone requests select a generation, name and concrete resource limits.
They cannot override the source's image, kernel or VMM artifacts.
The new definition receives its own machine ID, MAC and vsock CID.
It has `base-verification` purpose, separate from the source builder's purpose.
Protected credential delivery rejects both purposes before guest contact.

Machine intent commits before root allocation. Root intent commits before native
clone effects. Failed effects or publication retain those identities.
Retry inspects the same root and immediate snapshot origin. It cannot allocate
a replacement machine or silently fall back to bootstrap bytes.

The root retains its ultimate bootstrap template ancestry and a separate
generation reference. The generation selects the immediate checkpoint origin.
The shared resolver checks that distinction during preparation, launch review
and pending checkpoint capture. Native clone, growth and inspection use the
same resolved origin. Snapshot paths remain private to the native driver.
The destination carries its own generation marker and writable-volume identity.

Native cloning preserves the ZFS creation mitigation: the writable destination
parent supplies read-only state. Creation never combines an explicit `readonly`
assignment with `volmode`. Readback still rejects a read-only destination.

Foreign keys retain generations while definitions or roots reference them.
The capture and checkpoint retain their own sources. No best-effort reference
counter substitutes for those database relationships.

## Automatic identity activation

New verification clones receive identity policy 1 in their immutable definition.
Start records a boot-bound activation intent before running a fixed guest recipe.
The recipe checks the kernel's machine, root and volume GUID binding. It requires
an initially quiescent guest, assigns its hostname, creates SSH host keys and
retains a private immutable receipt. Systemd's existing machine ID is preserved.
Only public-key digests enter the host registry.

One shared declared-service policy supplies sealing and identity activation.
It includes the stack wrapper and Mailpit supplied by Linux provisioning.
Declared SSH, application, PostgreSQL and container services receive persistent
systemd checks. SSH checks run before its configuration test and replace the old
automatic key-generation precheck. The fixed identity precheck runs as root,
including in guest-user application units. The application retains its configured
user and the unit retains its other restrictions. Missing or changed identity files refuse
service startup. A stopped or failed activation cannot publish readiness.

Public guest commands and live readiness reporting wait for the matching
acknowledgement. Each cold boot records a new acknowledgement of the same stable
identity. Passive listing never runs guest activation. A lost reply or failed
publication can be retried with `start` and the original boot request ID; retain
the guest while inspecting `sw-machined host runtime identity-activations --output json`.
The receipt must agree with both database ownership keys and launch identity.
Another registered machine cannot reuse its machine ID or Ed25519 key digest.

Existing definitions retain policy 0 and their previous behaviour. Replaying an
old clone request does not opt it in. There is no caller-selected recipe, rekey
flag or automatic repair of conflicting identity files. Candidate sealing clears
private activation state after quiescing writers, so it cannot become a cloned
instance's identity. These checks protect the declared service paths; they do not
establish that arbitrary application code or root startup hooks are quiescent.
Controlled source preparation remains a publication requirement.

## Verification and remaining publication work

Use independent clones to check inherited databases, file isolation, distinct
guest identities and filesystem growth. A clone operation alone proves none
of those guest behaviours. Check automatic identity activation before enabling access.
Use synthetic data and keep real credentials out of candidates.

This version records no verified or published state and moves no base head.
[Controlled repository inputs](base-inputs.md), prepared MIS/frontend data, durable verification
evidence and atomic head publication remain required. Ordinary ticket cloning
must wait for those gates. The
application-base design
retains the complete publication boundary.

## Qualification status

Two clones of the real prepared application candidate also passed inherited-data,
SQL/Git isolation, offline build, browser login, stable identity and filesystem
growth checks. Initial host-name access refused HTTP 403 until explicit
[instance configuration](../execution/instance-configuration.md) supplied their
public addresses. The
workload report
retains the successful checks and remaining workflow gates. These native results
do not add a verified database state or publish a head.

The schema 25 service also passed candidate registration and two independent
clones from an application preparation receipt. The synthetic fixture used one
real local PostgreSQL table and declared build metadata. Both clones retained
separate database writes and stable identities across cold restart.
PostgreSQL required an explicit service start after identity activation.
The application finalisation record
retains that scope and the earlier failed harness. This does not qualify normal
service startup, actual MIS/frontend workflows or application publication.

Commit `d3b392d` passed the full source gate, including race tests, installers,
lint, secret scanning and cross-compilation. Owner tests cover source intent,
lost clone replies, registry restart, independent roots and retained references.
Five removed-guard controls fail their intended assertions. Native command
contracts check immediate snapshot selection and the destination generation marker.

The earlier candidate qualification installed `d3b392d` with schema 21. Its
upgrade preserved
existing receipt bytes and retained a matching standalone backup. The older
writer refused schema 21 before creating a socket.

Two actual clones inherited the synthetic PostgreSQL row and retained independent
database and file writes. Their filesystems grew to 14 and 16 GiB.
Distinct machine IDs, MAC addresses and vsock CIDs passed inspection.
Qualification explicitly generated different SSH keys and assigned hostnames.
Those identities persisted after restart. Automatic activation was qualified in the subsequent identity checks below.
Both running clones rejected protected credential delivery.

The first checker used an invalid relative credential target. Its forced cleanup
also exposed an unsynced synthetic file becoming empty. The committed database
row survived. Continuation retained the same clone, corrected the target and
proved a synced file survived forced stop. Original failures remain in evidence.
A running clone retained its PID and guest boot across management restart.
Clone checkpoint lineage and immutable retry also passed.

All six disposable guests ended stopped, with zero active memory reservations.
The original captured builder stays permanently fenced. Source Incus states
and configuration matched baseline, and the pool reported `ONLINE`.
The native record
retains the schema proof, checker corrections and limits. This still does not
publish a verified application base or qualify complete MIS/frontend workloads.


The automatic activation source checks cover intent ordering, foreign and lost
acknowledgements, atomic publication, manager restart, public command and
observation fencing, stable identity uniqueness and a stop during guest work.
The installed `b5f4e7a` service passed the full source gate and native policy-1
qualification on schema 22. Two new clones activated hostname and SSH identity
automatically. Four successful boots retained stable identities. SSH startup
refused a temporarily absent key without regenerating it. Running manager
reattachment, inherited PostgreSQL data and credential refusal also passed.
Two earlier failed activation intents remain retained. The existing six test
guests and all source VM records stayed unchanged. All eight test guests ended
stopped with zero active memory reservations. The
identity qualification
records the initial mode and unloaded-unit corrections and the final proof.


The later `7a5eda2` service shares sealing and identity unit policy. Native checks
proved service stop ordering, persistent disablement and a successful root-only
precheck in a UID 1000 application with `NoNewPrivileges=yes`. An existing clone
retained its identity and keys while upgrading to the composed checker. The
service-policy qualification
retains the older failures and scope. All nine test guests are stopped.
