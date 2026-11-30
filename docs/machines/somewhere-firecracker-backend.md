# Firecracker machine backend

Somewhere defaults to the `firecracker` backend for Linux application machines.
The host needs the installed management service and its owned storage and
network before creating or importing machines.

## Select a qualified runtime

The backend invokes the current host Somewhere executable through the normal runner.
Lifecycle, files and guest commands reuse the checked runtime CLI and SDK. It
requires a runtime supporting published application clones and explicit restore
admission. An older service refuses before allocation.
See [application publication](../runtime/bases/application-publication.md)
for the admitted construction and complete captured storage required first.

Read the runtime-owned gateway and set `firecracker.host_address` in
`~/.config/somewhere/config.toml` to that address:

```sh
sw-machined host runtime status --output json
sw-machined host runtime network status --output json
sw --backend firecracker doctor
sw --backend firecracker machine list
```

`firecracker.socket` defaults to `/run/sw-machined/api.sock`. New application
machines default to eight CPUs and 12288 MiB. Configure `firecracker.cpus` and
`firecracker.memory_mib`, or choose the `standard` or `solver` creation profile.
The solver profile selects sixteen CPUs and 24576 MiB. Reprovisioning and recovery
preserve existing concrete limits. These settings do not resize an existing VM.

`base` is a protected publication alias, not a guest. Normal inventory includes
publication-bound application clone journals and explicitly admitted completed portable restores,
with their observed states. Restored machines retain their own disk and activated
guest identity. Their backup is provenance, so they do not acquire a clone origin. It
excludes builders, protected verification machines, raw bootstrap guests and
retired destinations. Technical qualification fixtures cannot enter normal bulk
sleep, provision or destroy flows merely because the runtime knows about them.

A completed portable restore enters normal application workflows only after:

```sh
sw-machined host runtime admit-application-restore RESTORE_ID
```

Schema 70 retains this admission. Completing a recovery experiment alone does not
expose it to bulk actions. The same restore ID safely repeats the admission.

## Imported development machines

A ticket machine cloned from the published application base is listed without
configuration: the runtime's clone record names its publication. The machines
View shows it with the provenance `published_clone` and its `clone_source`.

Add an older ordinary runtime machine, made before publications existed, to the
host's managed inventory using its exact runtime ID in
`~/.config/somewhere/config.toml`:

```yaml
firecracker:
  imported_machine_ids:
    - MACHINE_ID
```

Then run `sw machine list`.

The list includes configured imported Firecracker machines with a provider column. Listing a stopped machine does not
start it. Runtime observations supply its state, username and resource limits.
Protected builders and verification guests cannot be imported this way.
Reprovisioning an imported machine preserves its existing resources.

Imported guests keep their SSH server keys. SSH obtains their public key through
the verified running guest control channel. Published clones and portable
restores retain their recorded identity checks.

## Imported seed generations

An existing clean seed can retain its prepared database without a QA refresh.
Stop the converted seed, publish its complete storage layout, then capture it
with `sw-machined host runtime checkpoint-storage`. Configure its immutable generation:

```yaml
firecracker:
  imported_base_generations:
    - CURRENT_SEED_GENERATION_ID
```

When no public application base is published, the first configured generation
provides `base`. Additional IDs retain older imported clone ancestry. Somewhere uses
the runtime's complete-generation clone operation, including fresh guest identity
and credential cleanup. Only clones of those exact generations enter normal
machine workflows. A published application base takes precedence for new clones;
existing imported clones keep their original source and resource limits.

Select only clean seed captures. This explicit import does not certify a public
base build. Public base preparation and publication retain their own checks.
Historical seed captures remain available through native disk-generation history.

## Creation and recovery

```sh
sw --backend firecracker machine create int-9054 \
  --branch INT-9054 --resource-profile standard
sw --backend firecracker machine wake int-9054
sw fleet sleep int-9054
```

Creation selects a specific published base and clones its entire prepared storage,
including the local database. It does not fetch replacement QA data. The existing
explicit `--refresh-db` provisioning option remains the separate refresh path. It
restores the host's cached slice when there is one.

The clone's `services` stage runs only the ticket phase of guest provisioning: machine
settings, credentials, the ticket branch from the host mirror or GitLab, migrations when
MIS moved from its base head, and the boot unit. It does not reinstall packages,
toolchains, agents, Playwright or images. `sw machine provision <machine> --repair`
reinstalls what a base lacks. See [guest provisioning phases](provisioning.md).

A partial clone already has a machine name. The domain now asks the provider to
finish its retained creation operation before starting or provisioning that name.
Retries keep the original publication, request identity and resource limits even
if the current base or host defaults change. Candidate-only verification and raw
generation routes cannot replace that authority. A retired name can be used for a
new request. The retired request itself remains non-replayable for creation.

Cold-start retries continue an active boot's stored request. Saved-state retries
continue the original suspension or restoration operation. An unknown state is
refused. Explicit wake resumes a saved application machine. Passive reads and
completion never wake it or refresh its activity. A refused resume names the step
that refused and its cause in the wake failure and in `sw-machined host runtime resumes`.
A memory refusal also lists the host headroom, the reserve and each commitment's
limit and current use. The refusal still blocks a cold start. A refused suspension
names its step and cause the same way in the sleep failure and in
`sw-machined host runtime suspensions`.

### The guest identity gate

Each start of a clone or restored machine runs the runtime's identity program in the
guest after it boots. The program writes `sw-instance-identity.service` and a
`30-sw-identity.conf` drop-in for each guarded unit: SSH, PostgreSQL, memcached,
Docker, containerd, Podman and the application services. Each guarded unit then
requires the identity check and starts after it.

The base has no identity unit, because its builder has no guest identity. Clone
creation boots the new clone twice before it is ready. The first boot writes the
runtime's current unit and the second boot activates it. A new clone's first start
therefore runs the current unit.

systemd plans a boot from the units on its disk, before the runtime writes them. When
the runtime changes the unit text, each existing machine's next boot runs the old
text. A unit from before 19 November 2026 formed an ordering cycle, and systemd
deleted a start job to break it. The deleted job was `sockets.target`, a guarded
socket or the identity check itself, together with each job that required it. When
activation replaces a unit or a drop-in, it marks the boot under `/run`. After the
identity check is active, it queues `sockets.target` and each enabled guarded unit
that is loaded and inactive, with `systemctl start --no-block`. A disabled or failed
unit, or one whose unit file does not load, is not started. The repair is best effort: if
it fails, activation still passes and the boot stays as systemd planned it. A unit outside
the guarded list that lost its job, such as a stack service that requires Docker, is not
restarted. The journal of that boot can still show the cycle, but the next boot is
planned from the new text.

## Sleep, commands and destruction

Firecracker sleep captures paired disk and RAM state. Successful completion is
reported as `suspended`, including the fleet action's changed result. Dry runs
report `would-suspend`. Interrupted capture retries continue the retained owner
without making a new idle decision. A failed or incomplete capture does not claim
a stopped machine. The backend's separate cold `Stop` uses checked shutdown. It
does not discard a held saved generation.

Guest execution preserves argv, selected environment, removed environment keys,
working directory, binary streams, terminal metadata and exit status. It uses the
runtime's boot-bound guest channel. Environment and argument sensitivity metadata
remain attached to the host command and guest request. Credential files and
streamed AWS profile merges use protected credential admission before they deliver private input. Ordinary file delivery stays separate.

Checked destruction retains the machine identity reviewed by the domain and the
caller's explicit force policy. If another operation reassigns a name after review, the command refuses before credential removal or deletion. The runtime continues to own
cancellation, physical ownership checks, cleanup and retirement.

The company gateway uses the checked Firecracker bridge address and a separate
control socket/state directory under `~/.local/state/somewhere/firecracker`.
Only explicit
creation or routing commands may prepare a route. Inventory remains observational.

## Refresh the application base

For an imported source, normal refresh retains the prepared local database.
Use the [code-only refresh guide](base-refresh.md) for preview, resume, freshness
and rollback. Its generation manifest retains imported provenance.

### Fresh public construction

Source now connects normal base refresh to the public runtime workflow. Configure
`firecracker.base.image_sha256`, `kernel_sha256` and `vmm_sha256` using exact
approved imported manifests. Select `root_gib`, `database_gib` and `containers_gib`
for the complete storage profile. The guest CPU and RAM settings also apply to
the builder and each verification clone.

`firecracker.base.companion` selects the pinned Linux runtime executable used by
the system management service. Its digest must match the service's public
producer. When running the pinned executable directly, you can leave this field
empty. An imported code-only refresh uses the Linux Somewhere CLI as its
guest companion.
A private checked copy is retained with each operation.

For an external workload, export its provisioning archive with the pack's own
tool and set `firecracker.base.provision_archive` to the absolute archive path.
The host administrator reviews the archive and approves its exact SHA-256 with
an empty root-owned mode-0644 file at
`/etc/somewhere/base-packs/<sha256>`. Keep the approval directory root-owned
and writable only by root. The archive carries the repository catalog, the
guest provisioning recipe and the Linux workload helper. Capture retains their
digests across retries. The management service checks the approval before
admitting the build. The guest runs the approved database helper under its
ordinary account and uses the same helper to verify the local slice at sealing
and clone inspection.

Set `firecracker.base.credential_file` to the absolute path of a dedicated
operator-owned regular file with mode 0600. Store `SOMEWHERE_DB_PASSWORD` there.
The runtime opens it after the protected guest proves its identity. The
shared credential files used for ticket guests are separate.

Run the runtime preview to check the required configuration and artifacts before
starting the refresh.

```sh
sw-machined --backend firecracker host runtime refresh-application-base --refresh-db --dry-run
sw --backend firecracker machine refresh base --refresh-db
sw --backend firecracker machine refresh base --refresh-db --resume
```

A fresh public base requires its own prepared database. `--refresh-db` is explicit;
this workflow never copies a ticket's private credentials or reuses a mutable seed.
Ordinary ticket creation still clones its own prepared local database and does
not fetch replacement QA data.

The host captures GitLab defaults, creates a protected builder with independent
database and container disks, runs the fixed public build and live data operators,
prepares and checks reusable contents, and captures the complete stopped layout.
Verification runs one guest at a time using the selected gate. Only the runtime can certify the result and publish against the original expected publication head. Existing tickets and the previous base remain intact
while preparation or verification fails.

The private host workspace is
`~/.local/state/somewhere/application-base-refresh`. Its immutable intent freezes
resources, artifacts, public settings, source URL, companion digest, gateway and
expected head before allocation. Source commits freeze before builder creation.
A process lock excludes another coordinator; native operation IDs remain stable
after worker death or a lost reply. A retained terminal builder attempt permits a
new boot epoch, recorded before start; unknown observations keep the existing
request. Progress records checked owner acknowledgements.
Temporary database credentials are resolved only after the bound live preflight;
they enter neither the journal nor the reusable base.

An unfinished operation resumes automatically using its original settings. Use
`--resume` to replay even a completed publication. After completion, an invocation
without `--resume` deliberately starts a new refresh. A changed publication head
refuses publication; it never silently rebases the old request. Package-route
recovery checks the original approved direct or SOCKS route and does not rewrite
the frozen build plan.

The diagnostic entry point uses the same coordinator and can show the full public
plan without creating workflow state or native resources:

```sh
sw-machined host runtime refresh-application-base --refresh-db --dry-run --output json
```

A new operation verifies with the local gate: one clone, booted once for the
initial inspection and the SQL and Git write probe. `--campaign full` uses the
two-clone campaign with cold persistence boots instead. Use it after a change to
the storage layout, kernel or clone recipe, or for a base meant for other hosts.
A retained operation keeps the gate it began with, and the publication records
it. See [the local gate](../runtime/bases/complete-campaigns.md#the-local-gate).

After inspecting unusable retained work, the diagnostic command's
`--new-operation` option starts a distinct intent and retains the old directory.
It does not stop or delete prior native resources. It is mutually exclusive with
`--resume`. Old builders, held verification boots and recovery data need their
existing checked cleanup operations; a failed refresh does not discard them.

Source process tests exercise actual worker death, kernel locks, immutable
producer/configuration retention and metadata link rejection. Runtime stages in
that host recovery test are declared components. The existing Unix/SQLite owners
supply separate construction and publication evidence. These checks do not
qualify native application builds, databases, clone isolation or company GitLab
authentication.

## SSH and editors

Run `sw --backend firecracker machine ssh-config --write` with the qualified
host CLI. The managed `*.sw.test` block uses strict host-key checks and
OpenSSH's [KnownHostsCommand](https://man.openbsd.org/ssh_config#KnownHostsCommand).
It reads the guest's public Ed25519 key through the boot-bound channel and checks
its canonical digest against the retained instance identity. The lookup refuses
unknown, retired, technical or reassigned machines and mismatched roots or keys.
It never wakes a machine or copies credentials.

The command separates the guest identity from OpenSSH's connection lookup name.
Address or port overrides retain the checked guest identity. Host and user trust
files and DNS key records do not provide alternative authority for this block.
Each connection checks the runtime's current machine identity, so a reused name
cannot reuse an old trust-file entry. Regenerate the block after changing or
removing the pinned host CLI executable. Remote Mac clients still need their
reviewed connection and key-lookup setup through the Linux host.

New managed blocks precede existing defaults. An unconditional scope reset keeps
existing global options active for other hosts. Updating an existing block keeps
its position. Apple blocks and trust files remain separate.
Somewhere includes each guest's username in editor destinations. Direct SSH callers
must also select that guest user, such as `ssh USER@int-9054.sw.test`.

Ticket provisioning enables the identity-guarded SSH service after its normal
credential and provisioning work. Editor and SSH-terminal open prepare the
reviewed application's service before connecting. Preparation never adds login
keys. `--no-credentials` still skips credential copies, so an SSH login can remain
unavailable. A failed access step preserves the completed provisioning result.
An editor opens only after its SSH preflight succeeds.

Source checks use actual OpenSSH handshakes against a loopback fixture. They
cover accepted keys, foreign server keys, a changed guest key, configuration
precedence and argument escaping. Native guest SSH authentication, live editors
and remote Mac connections still require qualification.

## Resources and copied-source reporting

```sh
sw --backend firecracker host resources --output json
sw --backend firecracker fleet --local --output json
sw --backend firecracker machine detail int-9054 --output json
```

Machine inventory carries configured CPUs and guest RAM, the runtime memory
limit, measured host memory, durable reservations and snapshot reservations.
Saved-state accounting separates logical and physical bytes. Missing measurements
remain absent in JSON and appear as unknown or not reported in the dashboard.
A measured zero remains a present zero. These values are separate from the guest
stack's own memory report.

Host resources retain available host memory separately from runtime accounting.
Runtime totals include protected builders and test guests outside the normal
application list. Measured memory is a subtotal with an unknown count. Saved
storage covers retained runtime generations, including earlier generations.
Each observation has its own timestamp. Host and machine reads are independent,
so their values need not describe one atomic instant. None grants permission to
start another VM. The runtime still checks admission against the current boot.
A failed runtime read reports its error while preserving available host memory.
Owned Firecracker pool capacity is reported when the storage observation is available.

Each application's `clone_source` records its original publication, candidate,
complete disk generation, seal and bootstrap image digest. Refreshing the current
base does not rewrite these fields. Detail views and new guest provisioning
stamps retain this identity. It does not prove current database contents or
replace the guest's database checks. The optional stamp field preserves the
existing schema-2 reader contract and Apple's existing origin reporting.

The fleet app contract adds optional resource and source objects. Older host
responses can omit them. The existing closed state vocabulary remains unchanged.
Saved and other provider states retain their exact value in `provider_state`.
The core still decides whether wake or sleep is available. The generated Go and
Swift clients share the same schema and populated sample. The Mac detail pane
shows the provider state, copied base and runtime accounting.

## Linux host setup

`sw --backend firecracker host setup` and the dashboard use the same passive
checklist. It checks only the selected provider. Its modifying commands pin
`--backend firecracker`, and Linux selects Firecracker by default.

The checklist separates management-service compatibility, owned storage,
selected artifacts, network configuration, private credentials, SSH configuration,
the company route, application-base publication and the idle timer. A configured
`sw-admin` membership absent from the current process requires a fresh login.
The checklist stops before runtime access in that case.

Review and apply one step at a time on the target Linux host:

```sh
sw --backend firecracker host setup --output json
sw --backend firecracker host setup --step prerequisites --apply --yes
sw --backend firecracker host setup --step bootstrap --apply --yes
# Start a fresh login after sw-admin is first configured.
```

[Package preparation](../runtime/prerequisites.md) installs only a checked
new-package transaction. Bootstrap uses the pinned management-service installer
at its default socket.
Somewhere refuses custom-socket bootstrap until separate service review.
Kernel prerequisites remain separate. Check the Linux/KVM, ZFS,
networking and filesystem tools in the [runtime runbook](../../runtime/internal/machined/README.md)
before preparing resources. Package readiness leaves kernel and live checks
explicit. A running compatible manager alone does not prove
that native guest execution works. Review registry backups and recovery fixtures
before upgrading an existing manager.

Review pool capacity with `sw-machined host runtime storage init` before applying it.
Specify both capacities explicitly. This example shows the required arguments,
not a recommendation for a conversion storage budget:

```sh
sw --backend firecracker host setup --step storage --apply --yes \
  --capacity-gib 512 --state-quota-gib 256
sw --backend firecracker host setup --step artifacts --apply --yes \
  --image-directory /checked/image --kernel-directory /checked/kernel \
  --vmm-directory /checked/vmm
```

Artifact setup requires all three configured `firecracker.base` manifest digests.
It checks every local directory before the first upload. The runtime independently
checks each upload and retains completed imports if a later one fails.

Review `sw-machined host runtime network init`, configure `firecracker.host_address`
to its gateway, then apply the network step. Optional `--subnet` and `--mtu`
select the reviewed topology. The existing owners prepare the bridge, DHCP/DNS,
firewall and host resolver. Host forwarding prerequisites still apply.

```sh
sw --backend firecracker host setup --step network --apply --yes
sw --backend firecracker host setup --step credentials --apply --yes
sw --backend firecracker host setup --step ssh --apply --yes
sw --backend firecracker host setup --step gateway --apply --yes
sw --backend firecracker host setup --step seed --apply --yes --refresh-db
sw --backend firecracker host setup --step timer --apply --yes
```

The historical `seed` step name now means application-base publication for
Firecracker. It requires ready storage, selected artifacts and current network
configuration. It runs the normal resumable base-refresh owner. QA database
preparation requires explicit `--refresh-db`. Ticket creation still inherits the
published database without fetching replacement QA data.

Readiness labels describe the check performed. Storage requires a current healthy
pool observation. Network readiness checks retained records against this boot.
Startup independently checks live network ownership and health. SSH readiness
checks that the current managed block leads the configuration file. Guest
SSH authentication remains a separate check. Idle sleep is no setup step: swd's idle sweep
(`machine.idle-sweep.v1`) applies `machines.idle_timeout`, see [idle machines](operations.md#idle-machines).
Provider completion records stay separate and never
replace these checks.

Source tests exercise the actual Unix client and CLI dispatch. Native setup on a
clean host, complete application workflows and recovery still need qualification.
Preserve protected recovery fixtures when updating the pinned manager.

## Verification and remaining work

Source checks exercise the shared backend contract, retained request adaptation,
retired-name reuse, technical-guest exclusion, domain creation ordering, saved
state reporting and reviewed-identity destruction. The CLI transport check uses
an actual Unix HTTP connection and independently parsed guest frames, including
protected credential routing. Runtime admission, native disks, SQL contents and
application behavior are separate qualification boundaries.

Normal base-refresh orchestration is connected. Imported seed generations provide an
explicit source for converted prepared data. Neither imported captures nor source
tests replace native application, SSH/editor, clean-host and recovery qualification.
Existing-VM resizing and discarding a held saved generation for a cold restart need
their own checked runtime operations.

Firecracker is the Linux default. Incus provisioning and provider selection have
been retired; historical backup readers and conversion provenance remain available.
Apple container is the supported Mac runtime. Consult the
replacement plan for
the original design and the review records for qualification limits.
