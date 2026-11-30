# Linux host runtime

`sw-machined` owns the private SQLite registry and the administration socket.
Its current capabilities include conversion discovery, checked artifact storage,
cold lifecycle, application verification and single-root portable recovery.
Normal provider integration and the full replacement gates remain incomplete.

## Platform boundary

Protocol types, clients and metadata validation are shared across release platforms.
Runtime HTTP handlers and native-only helpers belong in Linux files, even when their code uses only portable Go packages.
Keep their test fixtures in Linux test files too. Non-Linux mutation entry points refuse before touching storage and retain input ownership rules.
The registry wraps shared metadata with platform-specific state. Its artifact-import mutex belongs to the Linux owner.

The ordinary-user [backup copy stage](../../../docs/machines/somewhere-conversion-backup-copies.md)
retains approved generic Incus VM exports and independent raw root/history copies.
It never advances the runtime migration ledger or grants application membership.
Guest adaptation, native data/application verification and source fencing remain required.

[Disk-generation retirement](../../../docs/runtime/recovery/generation-retirement.md)
retains capture history while fencing new consumers and removing exact unused
snapshots. Base and suspension ownership remain protected. Source/native command
contracts are separate from actual host deletion and recovery qualification.

Conversion inventory format 2 includes custom-volume snapshots across local
projects and pools. The `volume-snapshot-inventory` capability advertises ledger
support for this format. Format 1 remains historical evidence and needs a fresh
capture before conversion or retirement. Older services reject format 2.
Configured snapshot sizes remain limits, not measured export requirements.
See source inventory
for the discovery checks and their limits.

The [host doctor](../../../docs/runtime/doctor.md) retains partial evidence
and distinguishes configuration, current pool observations and unavailable reads.
Native guest, application and recovery qualification remain separate gates.

The [owned ZFS setup](../../../docs/runtime/storage/storage.md)
now has a durable journal and native driver. [Bootstrap roots](../../../docs/runtime/storage/disks.md)
also support copy checks and clone preparation. The [bootstrap canary lifecycle](../../../docs/runtime/canary.md)
now journals starts, stops and process recovery. Local amd64 qualification now covers actual KVM/ZFS boot, guest networking and manager reattachment. Reboot recovery and application parity remain outstanding. [Network topology](../../../docs/runtime/network/network.md) now journals bridge setup, stable address/TAP reservations and an independent shared DHCP/DNS service.
The [owned firewall](../../../docs/runtime/network/firewall.md) adds checked policy
preparation for NAT, source guards and scoped IPv4 hooks. Host DNS routing now
journals per-link `forge.test` setup and checks its generation through the host
stub. Positive packet forwarding passed locally. Negative policy cases and VPN
qualification remain outstanding. [Networked canary starts](../../../docs/runtime/canary.md#attach-the-reserved-nic) can now retain and check a reserved NIC before activation. [Guest execution](../../../docs/runtime/execution/execution.md)
now streams through the protected API with a guest-side boot check.
[File delivery](../../../docs/runtime/execution/files.md) uses that stream for atomic
file and directory uploads checked by the guest companion. [Host account reservations and launch review](../../../docs/runtime/execution/launch.md)
now check the identities and pinned inputs needed by that supervisor.

[Cold machine operations](../../../docs/runtime/execution/cold-machines.md) now own
create, start and stop orchestration, including preparation cancellation and
early RAM admission. They do not yet implement normal ticket provisioning,
cloning, suspension or destruction.

[Base builder definitions](../../../docs/runtime/bases/builders.md) now reserve
an immutable builder purpose. Protected credential streams reject that purpose
before guest contact. Ordinary administrative streams remain available for
explicit provisioning. Controlled sealing, base publication and normal Forge
credential integration remain outstanding.

[Passive observations](../../../docs/runtime/execution/observations.md) now separate
definitions, retained lifecycle intent and bounded live process probes. They
report configured RAM, journal reservations and available cgroup measurements
separately. Unknown measurements remain explicit. Normal backend and dashboard
integration remain outstanding. A retired machine's launches are not read, and
the supervisor reads only unfinished launches. `machine-observation-filter` adds
`GET /v1/observations?machine=ID`, the observation of one machine, without a
schema or protocol change. `Client.ObserveMachine` uses it, and filters the
whole read on a runtime that does not list it.

[Root checkpoints](../../../docs/runtime/recovery/checkpoints.md) now journal
immutable snapshots of stopped disks and retain writer exclusion across failed
capture or publication. They expose pending operations through observations.
Native capture and immutable retries passed on disposable roots. Independent
verification clones and portable root restoration also have native evidence.
Interrupted capture and paired RAM/disk recovery retain their separate gates.

[Private boot diagnostics](../../../docs/runtime/execution/boot-logs.md) now retain a
bounded console prefix through a pinned launcher and collector in each new VM
cgroup. Retrieval is explicit and observational. Existing units report
unavailable diagnostics. Local amd64 capture, overflow, startup-failure and
manager-restart checks passed. Broader failure and reboot recovery remain pending.

[Private exit receipts](../../../docs/runtime/execution/exit-status.md) now retain
the process outcome through a pinned stop hook in each new VM unit. Explicit
reads preserve the distinction between exit zero, signal termination and
missing evidence after the live unit state disappears. This is a prerequisite
for sealing, not an application or filesystem consistency certificate.

Application clone inspection
now retains a selected fixed recipe before guest contact. It binds the original
source approval to a separate verification clone and boot. Initial inspection
checks repositories, inherited SQL, tools, credential absence and instance
identity. The host commits the checked guest receipt while keeping the boot
reserved. Combined SQL/Git write and cold-persistence probes now have durable
records and checked releases. Their installed qualification
passed on independent application clones, including manager death during a probe.
Publication and complete recovery evidence remain separate requirements.

The system service runs from a pinned Forge binary. Updating the CLI does not
update that service. Check its capabilities with `sw-machined host runtime status`.
The service uses Unix peer credentials and the `sw-admin` group. Start a
fresh login session when that group is absent from the process's active groups.

The root entry point requires PID 1's mount namespace. The management unit sets
`PrivateTmp=no` and `PrivateMounts=no`. Its future ZFS mounts must remain visible
to independent VM units and survive management restarts. Other systemd settings
can also create mount namespaces. The entry point checks actual namespace identity
before opening the registry, so another unit override cannot silently change this.
Scratch artifacts retain private directories and restrictive file modes.
See [systemd's mount namespace behaviour](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html#PrivateMounts=).

## Define a bootstrap machine

Import the [checked artifacts](../../../docs/runtime/artifacts.md) first.
The definition selects their manifest hashes and explicit resource limits.
No definition field accepts a host path or executable.

```sh
sw-machined host runtime define canary \
  --request-id "$creation_request_id" \
  --cpus 8 --memory-mib 12288 --disk-gib 50 \
  --image-sha256 "$approved_image_sha" \
  --kernel-sha256 "$approved_kernel_sha" \
  --vmm-sha256 "$approved_vmm_manifest_sha"
sw-machined host runtime machines
sw-machined host runtime machines "$machine_id" --output json
```

Keep one 32-character lowercase hexadecimal request ID for each creation intent.
Replaying it with the same specification returns the same machine and identity.
Changing the specification under that ID fails. Another request cannot take an
existing machine name. The socket peer supplies the owner identity.

The registry reserves a random machine ID and a unique vsock CID transactionally.
A durable counter prevents identity reuse after later machine removal.
The CID determines a unique, locally administered unicast MAC address. Resource
limits, artifact pins and identities survive abrupt service death. Foreign keys
prevent deletion of an artifact that a machine references.

The definition checks retained manifest identities and the native architecture.
It also checks the kernel's minimum Firecracker version and guest control
protocol. It neither reallocates resources nor reduces an existing limit.
Bootstrap definitions currently accept 1–32 CPUs, 128–1048576 MiB RAM and
8–65536 GiB disk. These bounds do not certify that a host can allocate them.
The storage allocator and launcher must check capacity before mutation.

A machine starts in `defined` state. This means the runtime recorded its intent.
It does not mean that disks, TAP devices, host identities or processes exist.
Reads never wake a guest. The runtime must check retained bytes again before starting a guest.
No command here marks an Incus source as converted or permits its retirement.
Source conversion still needs independently checked disk generations and all
the conversion gates.

## Protocol and recovery

A launch record is kept for the life of the registry: no statement deletes one, and a schema
upgrade copies every row. A history page's `through` position is not kept across an upgrade
that rebuilds the table. Schema 72 adds the registry's identity, which `/v1/status` reports as
`registry_id`: a client that pins it knows a later read is from the same registry.

The local protocol remains version 1 and advertises `machine-definitions`.
It exposes typed `POST /v1/machines`, list and machine-ID read operations.
Requests reject unknown fields, extra JSON documents and oversized bodies.
Each definition commits its name, resources, artifact references and identity
in one transaction. The service has one database owner. Concurrent retries
cannot allocate duplicate identities or partially commit a machine.

Machine definitions require registry schema 4 or later. The storage journal
requires schema 5 or later. Root disks require schema 6 or later. Host identities require schema 7 or later. Canary launch records require schema 8 or later. Network topology and leases require schema 9 or later. Shared DHCP/DNS service records require schema 10 or later. Firewall generations require schema 11 or later. Network lease references on boot records require schema 12 or later. Host DNS route records require schema 13 or later. Normal machine generations and preparation intents require schema 14 or later. Root checkpoints require schema 15. Schema 16 adds the retained network carrier index and setup phases. Schema 17 fences writers that do not understand immutable builder purpose. Schema 18 retains builder sealing reservations and fences older command/boot writers. Schema 19 retains bound guest preparation without rewriting those reservations. Schema 20 adds atomic builder capture and checkpoint publication with permanent builder exclusion. Schema 21 adds immutable base candidates and generation foreign keys on machine definitions and roots. Schema 22 adds boot-bound guest identity activation and stable instance identities for new verification clones. Schema 23 fences older management writers that lack the workspace lease check for temporary QA workers. Schema 24 adds stopped-root restoration and fences older boot writers while copying remains pending. Existing bootstrap and embedded receipts keep their original encoding.

Schema 72 is now both the current version and the floor. On 18 November 2026
every real store was at schema 72, so the upgrade chain was removed: a new
registry is created from `registry_schema.sql` at schema 72, and a registry at
any other version is refused with an error that names its version. The schema
notes above are history.

Tests exercise the real Unix service and SQLite transactions. They cover
concurrent retries, name conflicts, process death and failed requests. Selection
tests use retained manifest fixtures and do not certify executable bytes.
They start no VM and do not establish application parity.

[Builder sealing reservations](../../../docs/runtime/bases/builder-seals.md)
exclude commands and new boots while retaining incomplete intent. Guest sealing
and application-base publication remain pending.

[Bound guest preparation](../../../docs/runtime/bases/builder-preparation.md)
journals a fixed cleanup recipe and its boot/root acknowledgement. Final
shutdown, filesystem validation and immutable base capture remain pending.

[Checked builder capture](../../../docs/runtime/bases/builder-capture.md) binds
prepared guest acknowledgement and non-forced exit to clean ext4 shutdown metadata
and one immutable checkpoint. Application-base verification remains separate.

[Base candidates and verification clones](../../../docs/runtime/bases/base-candidates.md)
retain checked capture provenance and independent writable roots. Candidates
are not published bases and ordinary machine definitions cannot consume them.


[Controlled code inputs](../../../docs/runtime/bases/base-inputs.md) capture
pinned default-branch Git histories and the embedded provisioning bundle under
the ordinary host account. Their verifier checks self-contained object graphs
and private copies of exact approved bytes. These commands use no management
API or guest. Materialisation, prepared application databases and durable
application-verification evidence remain separate publication requirements.

Protected data preparation
uses a frozen completed-build approval and a separate checked companion. Its
application acknowledgement gates temporary QA password resolution and delivery.
The management service advertises `base-data-writer-fence` only when its root
preparation recipe also checks the workspace lease. This requires a service
update to registry schema 23, with a standalone schema-22 backup. Ordinary credential streams still
refuse protected builders. Actual QA preparation and application verification
remain separate qualification gates.

Stopped-root restoration
retains the current disk in another checkpoint before restoring a selected
checkpoint into the same registered root. Copying and cleanup retain writer
exclusion across manager restart. Review and inventory allocate no resources.
Native qualification
passed interrupted copying, preserved local database recovery and completion
replay. Application-builder recovery and application verification remain separate.

Memory admission refusals use `launch-memory-unavailable`. They retain the
existing 2 GiB host reserve and all uncommitted VM reservations. An unavailable
memory or unit observation still requires inspection. A refusal before boot
intent creates no launch attempt. Admission lost after preparation retains the
existing prepared generation for checked retry or stop.

Application preparation now has a separate bound input operation under the
existing sealing reservation. Its source uses the runtime-selected pinned binary
for metadata review, guest delivery and the parent recipe. Registry schema 25
fences older writers. A durable clean-stop record precedes identity cleanup.
The finalisation contract
records the transport, receipt and retry boundaries. Source and isolated guest
parent evidence exist. Installed host API, management-service interruption and capture qualification
remain open. The isolated guest parent passed a kill after partial identity
cleanup and retained its original clean-stop data proof on retry. The default provider remains unchanged.

Application verification
now has a durable combined SQL/Git probe journal and checked inactive release.
Registry schema 28 retains one runtime-generated challenge per plan, selected
executable and fixed probe spec per boot, and write/cold predecessor links.
The host records selection before guest contact and commits the checked reply
separately. Replay keeps the original executable and source approval.
A missing selected executable refuses before guest contact.

A checked probe keeps the boot fence. Release requires a terminal matching
attempt, positive native inactivity, unchanged owned root and no active stream.
One transaction retains the release proof and changes the boot to `released`.
Deferred foreign keys retain that exact proof. Initial inspection cannot release
a successful boot. Abandonment remains unsuccessful. Writer admission checks
retained release history too. Guest waits hold no global lifecycle/storage lock.

Schema upgrades rebuild boot states and their inspection dependency together.
They retain earlier record bytes and a standalone backup. Historical schema
fixtures rebuild the earlier table definition before testing upgrades.
Older runtime writers refuse schema 28. The installed schema-29 service passed
the native combined campaign. That retained evidence remains historical after
the later schema-31 update.
Publication also requires complete volume/recovery evidence and head comparison.

[Portable checkpoint exports](../../../docs/runtime/recovery/portable-exports.md)
now journal block accounting, original artifact copies, a checked raw snapshot
copy and an independent archive before acknowledging completion. Schema 29
retains source and artifact references. Partial work resumes the same selection.
Download and ready replay require no native source-pool access. The installed
runtime now also supports portable import and single-root restoration.
Data-volume management and full recovery remain incomplete.

The complete storage layout design
defines the remaining ownership and publication boundaries. Machine reads now
reject unknown fields in both retained representations before cold preparation.
This prevents an unsupported volume declaration from becoming a root-only boot.
Source tests cover refusal without launch intent, native effects or record changes.
This source change does not enable additional disks or update the installed reboot fixtures.

Schema 44 adds [owned data-volume staging](../../../docs/runtime/storage/data-volumes.md).
It commits allocation identities before creation and recovers lost replies.
Destruction includes unpublished allocations and preserves their historical receipts.
Unselected or incomplete staged volumes exclude guest boot. Root-only portable accounting
remains excluded for these machines. Source owner and native command-contract tests pass.
Actual additional-volume allocation and guest lifecycle qualification remain pending.
The installed reboot experiment stays pinned to its recorded schema-43 build.

Schema 45 adds [complete storage layout publication](../../../docs/runtime/storage/storage-layouts.md).
An immutable ordered selection and its members share one transaction with the
expected-head update. Historical replay retains its original selection and does
not reset a newer head. Native inspection checks all related devices across the
pool and verifies registered checkpoint readers separately from guest disks.
Schema 47 connects guest attachment and complete saved state in source; native qualification
and complete portable recovery remain unfinished.

The `storage-layout-review` capability now renders every selected drive, proposed jailed path
and device permission through read-only launch review. It rechecks the current complete
allocation set and native identities, without creating devices or an execution reservation.
Schema 47 consumes that same renderer for durable launches and native execution.
Its complete saved-state ownership remains subject to native additional-volume qualification.

Retained launch readers bind each payload to its SQL machine, root, actor,
request, stage and network lease before lifecycle decisions or private reads.
The embedded plan and root must name that same machine. History, boot logs and
the observation join use this shared decoder. Storage accounting refuses
inconsistent rows instead of dropping a generation while filtering by machine.
Source regressions prove refusal before unit probes, activation or evidence rewrites.
This adds no schema change or native multi-volume support. Installed relational checks and schema-43 lifecycle qualification passed on disposable guests.


## Machine captures

Schema 72 adds [machine captures](../../../docs/runtime/recovery/machine-captures.md), the
`machine-captures` capability. A capture is a named, sealed disk generation of one stopped
machine. Its record is written before any effect and never deleted, so a request ID that no
capture names was never captured in this registry. A machine with no selected layout first
publishes its current root and data volumes as one. A restore in place rolls each volume back
to its capture snapshot with ZFS's own rollback, so nothing is copied; the storage rolls back
only to a volume's newest snapshot, and an older capture is refused before any effect. A
retire is generation retirement, refused while a machine cloned from the capture stands. A
clone of a capture is an ordinary generation clone. Schema 72 also writes the registry's
identity once, and `/v1/status` reports it as `registry_id`.

## Retained portable imports

The [portable import owner](../../../docs/runtime/recovery/portable-imports.md)
retains actor-bound archive bytes before restoration. Schema 30 records intent
before file effects and shares storage reservations with checkpoint exports.
Partial uploads and lost acknowledgements resume the same request.
A ready import does not create a VM or authorise an embedded executable.
The separate restore owner performs artifact admission, independent disk copying
and isolated identity preparation before releasing ordinary access.


## Portable restore destinations

The [restore owner](../../../docs/runtime/recovery/portable-restores.md) retains
schema-31 destination provenance and ordinary writer fences. It checks complete
raw copy/readback before isolated identity preparation and a separate cold boot.
A positive stop follows fresh identity activation before ordinary access opens.
The current layout accepts one root and refuses unsupported volumes explicitly.
The native qualification
passed an interrupted physical copy, same-destination retry, fresh identities
and normal networked boot with private fixture data preserved.
Source tests and native checks retain their distinct scope. A separate 50 GiB
application restore also passed SQL/repository comparison, offline build commands,
TypeScript, browser login, learner access and a photo GET.
Complete service profiles, normal workflows, volumes and host-reboot recovery
remain separate acceptance gates.

Destruction ownership
now has a schema-32 prerequisite: one active name table shared by definitions
and portable restore reservations. Historical receipts retain their original bytes.
An upgrade checks all foreign-key references before exposing the rebuilt tables.
This does not implement destruction or authorise manual reservation removal.
The installed qualification preserved earlier recovery rows and checked old-client
replay. An actual schema-31 writer refused the private schema-32 copy.
Pool identity and configuration stayed unchanged apart from its refresh time.

Schema 33 adds durable destruction reservations and excludes new writers before cleanup.
Reservations preserve journal identities and survive restart. Administrative stop remains available.
Observations show a held reservation alongside the guest's physical state.
Abandonment releases preparation exclusion while retaining names, resources and history.
Native deletion, resource release and complete destruction remain unimplemented.
The installed reservation check
passed upgrade preservation, manager restart and earlier-client exclusion.
It used one definition without VM resources. No guest boot or deletion was tested.

Schema 34 adds irreversible process retirement before resource cleanup.
It records intent before native stops and permanently prevents abandonment.
It checks current units and cgroups even for earlier host boots.
Observations show destruction intent and the physical state separately.
Files, mounts, networking, accounts, storage and names remain reserved.
The installed process check
passed two disposable boots and independent kernel inactivity checks.
Restart retained permanent exclusion and the original proofs.
The native graph remains retained for later resource cleanup.

Schema 35 adds checked unit and jail cleanup after process retirement.
It records native identities before deletion and resumes interrupted removal.
It refuses unknown paths, links, mounts and replacements.
Private diagnostics remain retained. Disks, accounts, networking and names await release.
The installed cleanup check
passed bind-mount refusal and interrupted native deletion recovery.
Both units and jail roots are absent. Boot diagnostics remain readable.
Network, account, storage and final reservation cleanup remain outstanding.


Schema 36 adds network cleanup.
It separates retained lease receipts from active allocations and desired policy.
A durable retiring allocation stays excluded across restart and reconciliation.
Checked TAP removal precedes atomic address release and cleanup acknowledgement.
Ready retries check absence and refuse replacement interfaces.
Released IPs can be reused with fresh machine identities; historical receipts stay retained.
Observations expose progress and omit released addresses from current allocation.
Storage, account cleanup and final machine retirement remain outstanding.

The installed network check
passed ownership refusal, manager interruption recovery and native TAP removal.
A new stopped definition reused the released IP with a fresh identity.
Original receipts and unrelated network configuration passed comparison.
No guest was booted or storage volume created during this network check.


Schema 37 adds storage cleanup.
It journals the original root/checkpoint graph and checked native identities before removal.
Unknown volumes, snapshots, bookmarks, holds, clone consumers and deferred origins block it.
Native removal preserves shared origins, rollback retention and portable archives.
Completed retries only check absence; original root and checkpoint records remain retained.
Extra-volume layouts, retention release, accounts and final retirement remain outstanding.

The installed storage check
passed busy-volume refusal, manager death after checkpoint removal and resumed root deletion.
Two disposable roots and one checkpoint are absent; shared storage and retained receipts passed checking.
Accounts and names remain reserved. No guest or application workflow was run in this phase.


Schema 38 adds account cleanup and terminal retirement.
Current numeric allocations are separate from retained identity history.
New creation reserves explicit UID/GID values before native group and user creation.
Checked account deletion retains those reservations until terminal retirement.
The terminal transaction releases the exact name and numeric pair while preserving history.
Old requests remain bound to the old identity after reuse. Observations distinguish destroyed history.
Normal provider integration, additional volume layouts and full migration gates remain open.

The installed account and retirement check
passed native file and supplementary-group refusal, manager death recovery and name/UID/GID reuse.
Old requests preserved the replacement account and original receipt bytes.
Other passwd/group records, the ZFS graph and Incus states stayed unchanged. Both old machines now report destroyed.
No guest was booted, and real application workflows and host reboot were not tested in this phase.


The additive resumable destruction operation
composes these owners through `sw-machined host runtime destroy ID --request-id ID [--force]`.
It shares the destruction lock with direct phase calls, resumes their journals and returns terminal
replays before native checks against reused IDs. Stop policy remains bound to the original request.
The capability is `machine-destruction`; registry schema remains 38.
The installed destruction check
passed the empty-resource chain and a running guest with three boot generations, a root and checkpoint.
Original requests recovered from manager death and replayed after name/UID/GID reuse.
Other storage, active leases, foreign firewall configuration and Incus states passed comparison.
Normal provider integration and the full lifecycle and migration gates remain open.

Schema 39 adds paired suspension capture.
An admitted operation reserves its source before pausing, retains uncertain private files,
and publishes a generation only after full RAM/device state and a stopped disk checkpoint verify.
Snapshot memory debt participates in start admission and remains separate from saved-state storage.
An early failed capture can resume only its original source through explicit abandonment.
The native capture check
passed on a disposable guest, including recovery of the same capture after manager death.
The later restore qualification below covers actual RAM loading. Saved-memory retention/release
and the full lifecycle gates remain open.


Schema 40 adds paired restoration.
A saved generation owns one fresh launch and one durable CPU execution authority.
Lost replies reattach that process; they cannot execute the same RAM in another VMM.
Private mapping copies stay immutable, and final publication releases machine exclusion atomically.
Retained originals and mapping copies remain visible in saved-storage totals after resume.
The schema 41 campaign below qualifies disposable single-root restoration. Saved-memory release
and the remaining lifecycle gates stay open.


Schema 41 adds restored clock verification.
New restoration publishes ready only after correcting and verifying guest wall time.
The owner retains machine exclusion on an uncertain clock reply and retries in the same VMM.
Historical schema 40 completions keep their original bytes and have no invented clock receipt.
The runtime advertises `resume-clock-sync`. Native qualification
passed process continuity, both manager-death boundaries, clock checks and host DNS/TCP access.
Additional volumes, saved-memory release, host reboot and full application workflows remain open.


Schema 42 adds saved-memory cleanup
inside the checked destruction chain. Completed consumed generations and abandoned
capture candidates require whole-graph review, persisted removal intent and positive
consumer inactivity. Both normal destruction and direct jail cleanup use that owner.
Historical capture and resume receipts remain unchanged. Passive saved-storage totals
release only after cleanup publishes ready. Read progress with
`sw-machined host runtime memory-cleanups`. Installed qualification
passed manager death after a large RAM unlink, complete resource cleanup and identity reuse.
Held captures, incomplete restoration and unconsumed saved generations remain protected.


[Bounded launch history](../../../docs/runtime/execution/launch-history.md) adds the
`paged-launch-history` capability without changing schema 42 or protocol 1.
`sw-machined host runtime launches` and existing client callers collect bounded pages
in stable ID order. A captured upper boundary excludes later launches. Passive
reads do not contact guests. Legacy clients receive an upgrade error for oversized
history. Source checks and [installed qualification](../../../docs/runtime/execution/launch-history.md#installed-qualification-30-october-2026)
passed all 182 records across three bounded pages, unchanged history after manager
restart and mixed-version error handling.
`machine-launch-history` adds `GET /v1/launches/page?machine=ID`, the same pages
for one machine's records, without a schema or protocol change. `forge host
runtime launches --machine ID` and `Client.MachineLaunches` use it, and filter the
whole history on a runtime that does not list it.


Saved-state ownership
serialises capture, restore and abandonment per machine. Waiting requests honour
cancellation without changing the current owner's durable recovery records.
Source race tests cover independent machines and cancelled waiters. Installed qualification demonstrated overlapping captures on two independent guests. Native waiter-cancellation cases remain separate.


Schema 43 adds retained-state destruction.
Destruction waits for its machine's saved-state owner, then commits execution
revocation and exact record bindings. Process retirement settles that transfer
only after native consumer checks. Inactivity and RAM-allocation release commit
together. Failed restoration keeps its recovery data until explicit destruction.
Partial mappings with no acknowledged manifest use their closed producer layout.
Historical records and execution grants remain unchanged. Source Unix, filesystem
and schema-42 backup checks pass. Installed qualification passed unconsumed-state destruction, manager death after RAM unlink, executed pending-restore destruction, unchanged history and safe identity reuse. The follow-up passed active-capture cancellation, an unacknowledged checkpoint and a partial mapping copy. Native waiter cancellation, host reboot and full replacement gates remain open.


Resume network recovery
adds `resume-network-recovery` without changing protocol 1 or schema 43.
After explicit shared-topology recovery, a new unclaimed resume can recover its
own registered TAP for a later host boot. Captured topology and static lease
identity remain bound. Generic preparation stays fenced. Same-boot damage and
already-claimed generations refuse preparation. Source Unix and lost-reply
checks pass. Coordinated native reboot qualification remains open.

Schema 46 adds [complete stopped disk generations](../../../docs/runtime/storage/disk-generations.md).
The owner reserves every snapshot identity before effects, retains per-member progress and publishes
only a checked complete set. Pending generations exclude new writers and layout changes.
Destruction freezes and removes partial or complete sets through the checked native resource graph.
Source and native command-contract tests use doubled effects. Schema 47 consumes these generations
for RAM pairing and resume; actual multi-disk ZFS/KVM qualification remains required.
The installed service stays on schema 43.

Schema 47 adds [complete disk/RAM lifecycle](../../../docs/runtime/storage/multi-disk-lifecycle.md)
with `multi-disk-lifecycle`. Launches bind a complete immutable layout and digest before execution.
The same mapper supplies drive order, jail nodes and device permissions. Suspension owns every disk
snapshot and atomically publishes the complete set with format-2 RAM. Resume verifies every unchanged
volume before preparation, load and execution; failed checks retain recovery data. Destruction handles
partial producers and consumers. Legacy receipts preserve their original bytes and format.
Source Unix, native command-contract and private block-node filesystem checks pass. Actual multi-disk
guest and host-reboot qualification, cloning and complete portable recovery remain open.

Schema 48 fences writers that lack [portable attachment layouts](../../../docs/runtime/recovery/portable-layouts.md).
The `portable-storage-layouts` capability accepts archive schema 2, with source layout and generation
IDs, ordered attachments, logical keys and each snapshot identity. Archive member order remains separate.
Filesystem packing/extraction and Unix retained-import checks pass, including partial transfer and
restart. Earlier schema-1 receipts and archive bytes remain unchanged. Runtime complete-generation export,
all-disk restoration and cloning still require implementation. The installed service remains schema 43.

Schema 49 adds [complete generation export](../../../docs/runtime/recovery/generation-exports.md)
with `portable-disk-generation-exports`. The existing owner journals all readers before effects, binds
per-member GUID/copy/cleanup progress and publishes a schema-2 archive containing every disk.
Root and data readers select their own immutable snapshots. Ready replay and download need no native
source access. Paired RAM sources and unclean roots remain protected from cold disk-only export.
Source Unix/SQLite, filesystem and native command-contract checks use doubled physical effects.
Native complete export, all-disk restoration, cloning and fleet conversion remain open.
The installed reboot fixtures stay pinned to schema 43.

Schema 50 extends the existing [portable restore owner](../../../docs/runtime/recovery/complete-restores.md)
with `portable-complete-restores`. Complete destinations retain source-to-target mappings before effects,
acknowledge every independent allocation and copy, and publish only the copied complete storage layout.
Both identity boots attach the whole layout without networking. The second boot checks device capacities
and declared local mounts before graceful stop and ready publication. Restored machines can then create
new complete generations. Legacy restore receipts retain their original bytes. Source Unix/filesystem,
guest-recipe and native command-contract checks use doubled execution and physical effects.
Native complete recovery, application acceptance, interrupted-restore cancellation, cloning and every
fleet gate remain open. The installed service and reboot fixtures remain on schema 43.

Schema 51 adds [portable restore cancellation](../../../docs/runtime/recovery/restore-cancellation.md)
with `portable-restore-cancellation`. The operation interrupts its own restore, freezes its original receipt
and verifies the retained backup before transferring the destination to the existing destruction owners.
Only that cancellation request may consume the transfer. A separate file owner removes checked extraction
artifacts, including partial output, while retaining the original import and artifact store.
Names follow active claims rather than historical restore receipts. Source Unix, interruption, filesystem
and compatibility checks use doubled VM and native effects. Actual multi-disk native qualification,
complete clones/bases, workflows, conversion and retirement remain open. Installed reboot fixtures stay on schema 43.

Schema 52 adds [complete-generation cloning](../../../docs/runtime/recovery/generation-clones.md)
with `complete-generation-clones` and `complete-single-root-layouts`. Explicit complete layouts now
cover a single root or a root with data volumes. One transaction defines independent destination identities and
ordered snapshot origins. Existing root/data owners create and inspect writable clones. Shared isolated
identity preparation, a later boot, mount checks and graceful stop precede normal use. Source snapshots
remain protected until every dependent destination retires, including partial allocations. Ordinary
storage changes preserve historical provenance. Source Unix/SQLite and native command-contract checks
use doubled VM and physical effects. Native cloning, complete application bases, workflows, conversion,
reboot and retirement remain open. Installed reboot fixtures remain schema 43.

Schema 53 adds [guest disk identity checks](../../../docs/runtime/storage/storage-identities.md)
with `guest-storage-device-identities`. New clone and complete restore checks bind each guest disk
to its checked native jail node, refuse ambiguous serials and recheck native identities after the guest result.
Historical receipts retain their weaker capacity/mount evidence and original bytes.
Source checks do not qualify actual KVM/ZFS mapping. The complete builder design
covers the remaining allocation, formatting, writer exclusion and publication owners.

Schema 54 implements [fresh builder storage](../../../docs/runtime/bases/builder-storage.md)
with `builder-storage-preparation`. One transaction reserves all disk/filesystem identities before allocation.
An exclusive NIC-free boot formats only checked blank data disks. A distinct cold boot checks persistent mounts.
Guest intents preserve uncertain format results, while explicit destruction cancels its own worker and waits for acknowledgement.
Normal application boots omit preparation masks. The root-only sealing path refuses builders with data disks.
Source Unix/SQLite and private ext4 tests pass with VM, mount and systemd effects doubled.
Actual native qualification and complete application preparation, sealing, verification and publication remain open.


Schema 55 adds `complete-builder-preparation` and [complete preparation](../../../docs/runtime/bases/complete-campaigns.md#prepare-the-builder).
An explicit expected layout freezes the fresh builder and filesystem plan with the held seal.
The fixed generic/application recipe checks current device serials, ext4 UUIDs and all persistent mounts,
then repeats its contract after writer exclusion. The selected application verifier binds the full contract into its recipe.
Prepared replay is observational across upgrades. Complete reservations cannot enter the legacy root-only capture path.
Complete immutable capture, candidate verification and publication remain unfinished; native KVM/ZFS preparation is unqualified.


Schema 56 adds `complete-builder-capture` and [complete immutable capture](../../../docs/runtime/bases/complete-campaigns.md#capture-the-stopped-layout).
A typed capture retains the prepared layout, exact stopped boot and clean ext4 metadata on every disk.
One transaction reserves its seal-owned DiskGeneration, all snapshot members and the capture relation.
The existing per-GUID snapshot owner preserves partial progress; lost final publication reuses the ready generation.
Source/content checks precede acknowledgement. Standalone clone/export and root-only candidates refuse seal-owned generations.
Passive readers validate the retained graph without native effects. Native complete capture and application qualification remain pending,
as do complete candidates, verification, publication and all remaining migration gates.


Schema 57 adds `complete-base-candidates` and [complete candidates/protected clones](../../../docs/runtime/bases/complete-campaigns.md#register-a-candidate-and-create-verification-clones).
Candidates bind the whole captured disk generation and immutable digests. Typed cloning reuses the full allocation/identity owner,
retains separate candidate and snapshot ancestry, checks every filesystem before boot and preserves independent guest/disk identities.
Standalone requests cannot replay candidate authority, and ready verification clones remain excluded from ordinary use.
Destruction cancels its own worker and waits for final acknowledgement. Complete application verification and publication remain open;
source tests do not qualify real KVM/ZFS/application behavior, conversion or provider retirement.

Schema 58 adds [complete-layout application verification](../../../docs/runtime/bases/complete-campaigns.md#verify-the-candidate) in source.
Plans retain both actual clone disk sets; isolated initial and persistence boots keep ordinary admission excluded.
Boot storage fingerprints and current native serials bind the fixed selected-verifier mount/UUID checks and application receipts.
Guest policy tests, Unix/SQLite recovery and declared component inputs do not qualify native KVM/ZFS or actual SQL/Git independence.
Complete campaign/data independence, reusable-content policy, publication and every original workflow/conversion/retirement/Apple gate remain required.
The installed schema-43 runtime and reboot fixtures remain pinned.

Schema 59 adds [complete-volume probes and campaign certification](../../../docs/runtime/bases/complete-campaigns.md) in source.
Fixed guest markers exercise every declared filesystem and remain stable across cold native serial changes.
Certificates resolve both clones' checked writes, distinct cold proofs and inactive releases, freezing actual component record bytes.
Initial acknowledgement checks current source storage and inactive native boots; completed replay and passive reads remain observational.
Private filesystem tests and Unix/SQLite component fixtures do not qualify actual KVM/ZFS, SQL/Git or application independence.
Reusable-content policy, application-head publication and every original native/workflow/conversion/fleet/retirement/Apple gate remain required.
Installed schema 43 and protected reboot fixtures remain pinned.

Schema 60 adds the first [reusable container-content rule](../../../docs/runtime/bases/reusable-container-policy.md) in source.
New complete application preparations bind the selected empty-system-container-stores-v1 policy through guest acknowledgement and immutable capture.
The fixed recipe refuses retained system container content and preserves it for inspection. Historical records retain empty policy and unchanged bytes.
Private filesystem/control-flow and passive graph tests do not qualify native guests, actual container services or complete credential absence.
Homes, ignored files, rootless stores, private configuration and trusted input policy remain required before expected-head publication.
All original native/workflow/conversion/fleet/retirement/Apple gates remain open. Installed schema 43 and protected reboot fixtures stay pinned.

The [public build work review](../../../docs/runtime/bases/public-build-work.md) now selects exact producer documents and captured files without host paths or guest effects.
The selected companion checks its own identity, and the typed execution result retains the exact persisted build-result digest.
Actual captured Git fixtures and JSON/data-plan byte contracts are source checks only. This review grants no publication authority
and changes no installed runtime or existing machine.
All original native/application/workflow/conversion/retirement/Apple gates remain required.

Schema 61 adds the restricted reusable-builder profile and [fixed public build owner](../../../docs/runtime/bases/public-build-work.md) in source.
Fresh builders exclude unrestricted streams from birth. The owner freezes public files, pins its companion and retains checked transfer/execution boots.
Cold restart can recover a lost build acknowledgement. Destruction cancels the input worker before cleanup and preserves historical proof.
Unix/SQLite and private-filesystem checks do not qualify native guests or real application builds.
Dedicated data work, complete reusable-content provenance and expected-head publication remain required.
Installed schema 43, protected reboot fixtures and all original migration/retirement/Apple gates remain unchanged.

Schema 62 retains [exact public build receipts](../../../docs/runtime/bases/public-build-work.md) in source.
The actual publisher or retained execution supplies bytes while the workspace lock is held. Data approval consumes the stored receipt through passive reads.
Historical records without those bytes remain inspectable and cannot authorise data preparation. Older writers refuse the new registry meaning.
Publisher/data-plan and Unix/SQLite tests do not qualify native execution or SQL data. Dedicated data execution and all original gates remain open.


Schema 63 adds [dedicated reusable-builder data preparation](../../../docs/runtime/bases/public-data-work.md) in source.
It resolves retained public build receipts and exact source/layout identities, reviews canonical data inputs through the selected executable, and runs the existing producer through a fixed live operation.
Temporary QA access remains gated by actual guest application preflight. Durable run records bind exact producer bytes to their execution boot.
Cold retry and completed replay retain their separate ownership rules. Active work uses the existing destruction cancellation owner.
Source tests and isolated Linux process checks are distinct from native guest, SQL and application qualification.
Application publication, complete reusable content policy, normal workflows and every conversion/retirement/Apple gate remain open. The installed schema-43 runtime and protected reboot fixtures remain pinned.


Schema 64 binds [reusable sealing to retained public build and data records](../../../docs/runtime/bases/public-data-work.md#sealing-from-retained-public-work) in source.
The manager regenerates exact canonical sealing bytes from its unique immutable parents, checks execution ancestry, and compares the selected verifier review. Capture and verification share the checked reader, including after checked builder destruction.
Bootstrap preparation cannot substitute for completed public work. The meaning-only upgrade retains historical bytes and a standalone backup; clients require the new provenance capability before application preparation.
These source checks do not certify complete reusable contents, native SQL or application publication. The installed schema-43 service and protected reboot fixtures remain pinned. All original workflow, conversion, retirement and Apple gates remain required.


Schema 65 extends the [reusable container policy](../../../docs/runtime/bases/reusable-container-policy.md) to both login homes.
New selected companions bind `empty-container-stores-v2` through preparation and capture.
The fixed recipe refuses rootless default stores and per-user runtime configuration before identity cleanup or receipt replay.
Historical version-1 and empty-policy evidence keeps its original bytes and meaning. Older writers refuse the new registry version.
Private filesystem and Unix/SQLite checks do not qualify native guests or exhaustive content absence.
Whole-home admission, trusted input provenance and expected-head publication remain required.
Installed schema 43, protected reboot fixtures and all original migration, retirement and Apple gates remain unchanged.


Schema 66 binds [reusable image admission](../../../docs/runtime/bases/reusable-images.md) into the immutable builder creation request.
The canonical producer and runtime share a closed context catalogue. Unknown recipes, units or OS pins refuse new reusable allocation.
Exact approved manifest bytes survive lost acknowledgements, restart and passive inspection. Historical builders retain their original policy without gaining new build authority.
Recipe correspondence is not build attestation, exhaustive content assurance or native qualification. Complete content admission and expected-head publication remain required.
Installed schema 43, protected reboot fixtures and all original workflow, conversion, retirement and Apple gates remain open.


Schema 67 adds [application base publication](../../../docs/runtime/bases/application-publication.md) in source.
The runtime composes the original admitted image, actual public build/data work, version-2 sealing, complete capture and both clones' checked write/cold campaign.
One transaction retains an immutable receipt and moves the expected publication head. Lost acknowledgements replay the original receipt without native work or moving a later head.
Retained reads survive checked verification-clone destruction and revalidate producer bytes on each new read. Older writers refuse schema 67; original rows and the standalone schema-66 backup remain intact.
Source Unix/SQLite and profile checks do not qualify native complete-volume publication or real applications. Published-generation ticket consumption, normal workflows, conversion, retirement and Apple gates remain required.
Installed schema 43 and the protected reboot fixtures stay pinned. No fleet VM has been converted.


Schema 68 adds [published application ticket clones](../../../docs/runtime/bases/application-publication.md#published-ticket-clones).
An explicit immutable publication selects the complete prepared disk set through
one existing clone journal and two-boot identity/storage owner. Pending clones
remain excluded from ordinary access; ready published clones admit normal
operations while candidate verification clones remain protected. Retries retain
their publication across head refresh and cannot borrow another route's authority.
Source tests do not qualify native SQL or normal Forge backend workflows. The
installed schema-43 runtime, protected reboot fixtures and all conversion,
retirement and Apple gates remain unchanged.


The source adds an [explicit Firecracker machine backend](../../../docs/machines/somewhere-firecracker-backend.md)
through the normal runner and existing checked runtime clients. Application
membership comes from published clone journals and explicitly admitted completed portable restore
journals; technical fixtures remain
excluded. Creation recovery precedes normal provisioning, saved sleep remains
distinct from cold shutdown, and protected credential input keeps its own
admission. Source adapter/domain/Unix transport checks are distinct from native
SQL and application qualification. Linux default selection, installed schema43
and all conversion/retirement gates remain unchanged.


Schema 70 adds explicit [application admission for completed portable restores](../../../docs/runtime/recovery/portable-restores.md#normal-forge-workflows).
The owner retains the exact restore, destination and actor. Completion alone
does not expose a recovery experiment to normal application inventory.
Admission adds no clone origin and does not certify source conversion.
