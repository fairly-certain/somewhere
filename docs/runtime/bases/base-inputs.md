# Controlled repository inputs for a Firecracker base

See the [input-set format](../../../runtime/internal/baseinputs/README.md) for the on-disk contract.

Capture freezes default-branch commits from GitLab or a complete local
repository catalog and packs them with Somewhere's embedded provisioning files. It copies no
working tree, ignored file, Git hook or local authentication configuration.
The resulting input set can supply a fresh builder without copying host Git
credentials into that guest.

These are code inputs. They contain no prepared database, installed application
toolchain or workload-verification result. Checking them does not publish an
application base or authorise ordinary ticket cloning.

## Capture and verify

Use an ordinary host login with Git and OpenSSH installed. Direct GitLab capture
needs host SSH access to the configured GitLab service. Authenticate the host
SSH agent and trust GitLab's host key through your normal SSH setup first.
Capture uses batch mode: it does not ask for passwords or host-key approval.

```sh
sw-machined host runtime prepare-base-inputs --gitlab \
  --directory "$new_private_directory" --output json
```

This refreshes the [host Git mirrors](../../machines/git-mirror.md) and freezes
each repository's default branch and exact commit from them. It needs no local
application checkout, running guest or Incus source. Discovery runs in a private
bare repository so the caller's repository-local Git URL rewrites and includes
cannot redirect it. Host SSH configuration supplies authentication and host-key
trust; that configuration and its credentials stay outside the input archive.

### Delivery: mirror or bundles

The plan names how the builder receives the pinned commits:

| Delivery | Input set | The builder |
| --- | --- | --- |
| `mirror` (default) | The plan and the provisioning archive only | Fetches each pinned commit from `git://<firecracker.host_address>/<GitLab path>.git` as a blobless partial clone, and fetches blobs from the mirror on demand |
| `bundles` | Also one full-history bundle per repository | Installs from the bundles without network access |

Mirror delivery needs `sw host mirror serve` running. Capture checks that
every pinned commit is in its mirror and that the service answers for every
repository. If it does not answer, capture stops and names it. Start the
service, or choose bundles explicitly with `--input-delivery bundles` (also on
`sw-machined host runtime refresh-application-base`). Capture from local checkouts
always uses bundles. A retained plan keeps its delivery; changing it needs a
new capture directory. Plans captured before the choice existed (schema 1) are
bundle plans.

Alternatively, prepare local repositories under one source root using the paths
in Somewhere's repository manifest. Each repository must have the configured GitLab
origin URL. Working checkouts need a tracked `origin/HEAD`. Bare repositories use
their symbolic `HEAD`.

Local capture does not fetch or update those repositories. Refresh controlled
sources first when a new capture needs current GitLab revisions. It never selects
a working checkout's current ticket branch. A branch, dirty file or ignored file
outside the selected default commit cannot enter the exported graph.

```sh
sw-machined host runtime prepare-base-inputs "$source_root" \
  --directory "$new_private_directory" --output json
sw-machined host runtime verify-base-inputs "$new_private_directory" \
  --sha256 "$approved_input_manifest_sha256" --output json
```

`--gitlab` and `SOURCE-ROOT` are mutually exclusive. Verification is the same for
both acquisition paths.

The capture command reads `gitlab.ssh_base_url` from Somewhere configuration.
Origins must match its canonical SSH URLs. Verification needs no configuration,
GitLab connection, management-service access or running guest. Both commands
refuse root or set-user-ID execution. Run them without sudo.

Choose a new capture directory. An existing unmarked directory is refused.
The directory must remain owned by the current user, mode 0700, without a final
symlink. Published files use mode 0400. Keep these private because the Git
objects and provisioning files contain company source code.

## Frozen inputs and retry

`input-plan.json` records the complete repository catalog, default branch and
commit for each repository, GitLab base URL and provisioning-archive digest.
This plan commits before any repository export. Captured Git bundles contain
only the selected branch and its complete reachable object history.

Retry with the same directory and GitLab URL. Direct capture requests the original
commits again; it does not rediscover default branches. The server must still
permit fetching those objects. If it refuses an unadvertised or removed commit,
capture stops and preserves the plan. It never substitutes the current default.
Local capture instead requires a source root that still contains the pinned objects. Advancing a source's default branch does not change the
plan. Completed bundles are retained and checked. A completed input set replays
without reading the source repositories. Select a new directory to refresh it.

A process lock serialises capture writers. Process death releases the lock.
Known pending-file names retain interrupted publication. Retry checks ownership
before removing incomplete scratch or completing an interrupted link operation.
It never removes unrelated files. Unknown content requires inspection.

The final `inputs.json` manifest binds file names, sizes and SHA-256 digests.
It appears only after the complete input set passes verification. Capture and
verification return its SHA-256 for a later explicitly approved transfer.
Failure retains the plan and completed exports. No failure substitutes newer
commits or silently accepts incomplete history.

## Independent checks

Verification snapshots the exact declared files into private temporary storage
before Git parses them. Changed source paths cannot retarget those checks.
The verifier rejects wrong hashes, undeclared files, unsafe ownership, symlinks,
hard links, unexpected modes, oversized metadata and incomplete input sets.

Each bundle must advertise exactly its pinned branch and commit. A fresh bare
repository must accept it without existing objects or external prerequisites.
Git checks object integrity and complete reachability. Additional objects outside
the selected history are refused. No host Git configuration, hook or credential
helper enters the resulting bundle.

Shallow and partial source repositories are refused before capture.
Submodules and Git LFS pointers are currently refused because a normal Git
bundle does not contain their external data. Such a repository needs a complete
capture path before it can supply an accepted base input set. There is no silent
skip or network fallback.

The provisioning archive comes from the embedded Somewhere bundle. Its repository
catalog must match the frozen plan. The archive permits only bounded regular
files under its declared code and documentation roots, with ordinary modes.
It cannot carry links, device nodes, extra ownership metadata or traversal paths.

The format currently allows up to 256 repositories, 8 GiB per file and 32 GiB
for the full set. Metadata and provisioning files have smaller limits. Capture
and verification also need temporary space for repository checks and private
copies. These limits describe this format, not fleet disk or RAM allocations.

## Install into a fresh builder

Deliver the complete private input directory through the checked
[directory receiver](../execution/files.md). Use a checked Somewhere guest companion
that includes the materialiser. Run the hidden command as the guest's ordinary
account, without sudo:

```sh
sw-machined internal materialize-base-inputs "$guest_input_directory" \
  --sha256 "$approved_input_manifest_sha256" --target "$HOME/stack"
```

The guest verifies private copies of the complete approved set again. The same
copies supply installation, even if the incoming directory disappears afterwards.
Each repository gets its selected branch and commit, complete captured history,
canonical GitLab origin and default-branch tracking. With mirror delivery the
history is commits and trees; blobs beyond the checked-out tree come from the
mirror on demand, the repository's only promisor remote, named `mirror`.
Installation does not fetch from GitLab or copy host Git configuration, hooks,
working files or credentials. It unpacks the approved provisioning files
without running them.

The destination must be absent. Its parent must belong to the current account
and forbid group or other write access. Installation creates a private sibling
directory, syncs the complete result, then publishes it with an atomic
no-replacement rename. A destination created during installation causes refusal.
The command never replaces or adopts an existing working tree.

The returned JSON and `.sw-base-inputs/materialized.json` bind the installed
revisions to the approved manifest. Provisioning files live under
`.sw-base-inputs/provision`. This receipt records code installation only.
It does not prove installed toolchains, a prepared database or application health.

Ordinary failure removes the command's staging directory and leaves the
destination absent. Process death can leave `.sw-base-build-*` scratch beside
the destination. Inspect it before removal. After a lost acknowledgement, inspect
the final directory and receipt before retrying. A completed destination is
refused on replay. A parent-directory sync failure can also leave the published
destination present. There is no automatic overwrite, scratch adoption or
remove-and-rename fallback.

## Provision without refreshing approved commits

A current companion can check an installed tree without changing its selection:

```sh
sw-machined internal verify-materialized-base-inputs "$guest_input_directory" \
  --sha256 "$approved_input_manifest_sha256" --target "$HOME/stack"
```

This checks the complete approved input set, installed receipt, provisioning
files and repository state. It rejects changed branches, refs, tracked files,
hidden index flags, missing history, altered Git configuration and extra
provisioning files. Ignored and untracked build output is allowed. Credential
cleanup and application-base publication have separate gates.

Use this boundary only for controlled base builds. Normal ticket work and
conversion must preserve developer refs, tracked edits and ignored data.

The current provisioning recipe has an explicit approved-base mode. Set all
three process-local variables to the input directory, approved digest and
checked guest companion:

```sh
export SOMEWHERE_BASE_INPUTS_DIRECTORY="$guest_input_directory"
export SOMEWHERE_BASE_INPUTS_SHA256="$approved_input_manifest_sha256"
export SOMEWHERE_BASE_INPUTS_COMPANION="$checked_guest_companion"
```

Supply the resolved guest configuration and a checked companion at the normal
guest Somewhere path before provisioning. These variables select repository policy.
They do not freeze toolchain settings or prepare application data.

Run the captured `guest/provision.sh` as the ordinary guest account, with
`SOMEWHERE_BACKEND=firecracker`, `SOMEWHERE_HOST_HOME=` and `SOMEWHERE_NO_CREDENTIALS=1`.
The mode requires `SOMEWHERE_DB_SETUP_MODE=defer` and the base `master` intent.
Each repository retains its own captured default branch, including `main`.
The script refuses unsafe options before creating configuration or running
package installers. It checks pins again at the repository stage, before
database policy and before success. It never refreshes those repositories.

Recapture and approve inputs after updating the recipe. Older input artifacts
retain their original provisioning script and cannot acquire this mode merely
by setting new variables. The command must run from the installed captured
bundle. Ordinary ticket provisioning retains its existing repository policy.

Guest CLI configuration now excludes host-only environment overrides. The
runtime identity in `SOMEWHERE_BACKEND` therefore cannot select a host provider
inside a guest. Host validation and default provider selection remain unchanged.

## Freeze and run a complete provisioning build

Use `prepare-base-build` to freeze the public guest settings from Somewhere's
configuration. Resolve Node.js and package-manager selectors to exact versions
first. Java settings must use full SDKMAN identifiers. The MIS asset runtime
must belong to the selected Node.js set. Corepack and MIS asset Yarn have
canonical configuration fields alongside the other toolchain settings.

```sh
sw --config "$exact_build_configuration" host runtime prepare-base-build \
  "$input_directory" --inputs-sha256 "$approved_input_manifest_sha256" \
  --machine "$running_protected_builder_id" --directory "$new_plan_directory" \
  --companion "$checked_linux_companion" --output json
sw-machined host runtime provision-base-build "$new_plan_directory" \
  --sha256 "$approved_build_plan_sha256" --inputs "$input_directory" \
  --companion "$checked_linux_companion" --output json
```

The plan binds the input digest, companion bytes, exact settings, builder ID,
root ID and GUID, ordinary guest account, guest identity and kernel. It also
records the retained Somewhere gateway and guest DNS name. The selected machine
must be an owned, running protected builder with ready guest control.
These commands never start another machine or change its resource limits.

Check the private package route before preparing the build:

```sh
sw-machined host runtime network gateway status --output json
sw-machined host runtime network gateway start --output json
```

The runtime gateway uses the retained Somewhere bridge and a separate SSH control
socket under `runtime-gateway` in user state. It leaves the existing Incus
listeners and gateway state untouched. Its status command needs package access
only and starts no tunnel. Start requires the configured Mac and its VPN when
direct access is unavailable. Stop closes only this runtime gateway.

The producer probes package access and freezes the selected direct or forwarded
route. A forwarded plan records its SOCKS port and ProGet address. Execution
checks package access before delivering files. The guest receives the approved
proxy and hosts mapping without private credentials.

Keep the plan directory private. A completed plan replays only with identical
settings and target. Changed settings need a new directory and approval.
The provisioning archive must match the companion's embedded recipe. Recapture
inputs with that companion after changing the recipe.

Execution checks the target again and delivers the complete inputs, plan and
companion through checked guest transfers. The ordinary guest account verifies
its identity, kernel and running companion before materialising repositories.
The installer receives the frozen guest configuration and a clean environment.
Host-only settings, passwords and ambient credentials cannot enter that environment.
The installer has no host home mount. Database setup remains deferred.

The captured recipe runs without refreshing the approved repository commits.
Application autostart remains disabled for this build. Success requires unchanged
repository inputs and actual installed Node.js, package-manager, Java and Maven
versions matching the plan. The result records timestamps and a private guest
log. A repeated completed build checks the retained configuration, companion
and installed tools before returning its original receipt.

The command allows 90 minutes for transfer and provisioning by default.
Use `--timeout` to set another positive duration. Cancellation terminates the
guest command through the existing control stream. Failure retains installed
files and logs for inspection. It creates no success receipt and publishes
no base. Retry uses the same approval and refuses altered retained inputs.

## Remaining application-base work

Keep the input digest separate from a prepared or verified base generation.
The complete captured recipe and exact completed-receipt replay now have native
qualification. Actual prepared data and application workflows remain separate.
The application base also needs database preparation, temporary-access cleanup
and bound preparation evidence. It then needs checked sealing, independent
verification clones and atomic base-head publication.

The application-base design
and [runtime proposals](../README.md)
retain those gates. Normal provisioning must consume the selected inputs without
fetching newer repository commits during a base build.


## Data input approval

After a completed build, freeze its data selection without reading QA credentials
or running database commands:

```sh
sw-machined host runtime prepare-base-data "$build_plan" \
  --build-sha256 "$build_sha256" --companion "$checked_data_companion" \
  --directory "$new_data_plan" --output json
sw-machined host runtime verify-base-data "$new_data_plan" \
  --sha256 "$data_sha256" --output json
```

The producer checks the live protected builder and reads its completed receipt.
It binds the exact receipt, original build and checked data companion. Its route
comes from the approved build, including the separate Somewhere gateway in forward
mode. Replay retains the approval bytes. Passive verification contacts no guest.

This approves inputs only. The data executor, temporary QA access and recovery
remain unimplemented. The data preparation design
records those requirements and the remaining application/publication gates.


## Qualification

Commit `2f0ee15` passed the full source gate and four removed-guard checks.
An actual host capture exported all 54 repositories. A standalone copy verified
successfully, and completed replay needed no source repositories. Root execution
was refused before Git inspection. No VM operation ran during these checks.
The qualification record
retains the exact scope and the application-preparation work still required.

Commit `1823f17` passed the full source gate and three removed-guard controls.
The guest installation qualification
records all 54 pinned checkouts in the protected builder, independent Git checks,
corrupt-input and existing-destination refusal, and normal shutdown. It also
retains the earlier bootstrap growth correction and failed checkers. Installed
code remains separate from prepared databases and verified application bases.

Commit `450ec7d` passed the full gate and six removed-guard controls. The
approved provisioning qualification
records native installed-input validation, tracked-edit refusal and exact
restoration, and the actual repository stage with remote Git operations denied.
Guest configuration and repository commands also passed with the Firecracker
identity. At that checkpoint, complete provisioning and prepared data remained
open. The later full-build checks are recorded below.

The complete fresh build record
now covers the revised kernel, all 15 critical tool observations, exact receipt
replay across a cold restart and the installed browser rendering a test page.
The data-plan producer also passed native approval replay and passive
verification while stopped. No application data was fetched or base published.
