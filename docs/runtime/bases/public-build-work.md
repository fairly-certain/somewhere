# Public build inputs

Schema 61 adds fixed public build operations for fresh reusable builders. The public build review selects exact input files. The runtime owns their delivery, companion installation and execution. A review alone grants no guest action or application publication authority.

After capturing source inputs and preparing the public build plan:

```sh
sw-machined host runtime review-base-build PLAN_DIRECTORY \
  --inputs INPUTS_DIRECTORY --sha256 APPROVED_BUILD_SHA
```

The command verifies private copies of the actual captured inputs under the ordinary host account. It emits an opaque approval and a readable review of the guest/root identities and expected files. It does not contact or start a guest. The selected runtime executable can inspect the same approval through `internal inspect-public-build-inputs`. That inspection hashes its own executable and requires the build plan's companion identity to match.

The selected files are the frozen build plan, captured input manifest, captured input plan, compiled provisioning archive and numbered repository bundles. Input capture excludes developer working trees, ignored files, Git hooks and host authentication configuration. Public build settings exclude host, sensitive and unknown settings. Approved committed source remains an explicit trust input. This is not exhaustive scanning for credentials committed to a trusted repository.

Metadata inspection accepts no host paths and runs no Git commands. It checks the build document's canonical bytes, source manifest and plan relationships, fixed filenames, size limits and the selected executable's provisioning recipe. Actual bundle verification remains separate. A metadata review can remain valid while a local bundle file has changed. Preparation and the transfer owner reject those changed bytes before installation.

## Fresh protected builders

Use `sw-machined host runtime prepare-builder --reusable` with the normal image, kernel, VMM, resource and data-volume arguments. This selects `reusable-application-v1` at fresh allocation. It cannot adopt an existing machine or captured generation. Historical builders retain an empty profile and cannot reserve public work.

The profile excludes unrestricted guest streams and credential delivery from birth. Container services remain masked on every boot. After filesystem initialisation, PostgreSQL can run for the later data-preparation owner. The complete original root and selected layout must remain unchanged. A foreign root or layout cannot retain public-build eligibility.

Prepare the build through fixed, boot-bound guest facts:

```sh
sw-machined host runtime prepare-public-base-build INPUTS_DIRECTORY \
  --machine BUILDER_ID --storage-layout-id LAYOUT_ID \
  --directory PLAN_DIRECTORY --inputs-sha256 APPROVED_INPUTS_SHA \
  --companion CHECKED_LINUX_COMPANION
```

The companion must match the runtime's selected executable. Review the resulting plan, then execute its approved digest:

```sh
sw-machined host runtime provision-public-base-build PLAN_DIRECTORY \
  --inputs INPUTS_DIRECTORY --sha256 APPROVED_BUILD_SHA \
  --storage-layout-id LAYOUT_ID --request-id STABLE_REQUEST_ID
sw-machined host runtime public-base-builds --output json
```

Only one public build can use each fresh builder. Reservation atomically freezes the selected review and complete file plan. Upload endpoints accept only file positions and bytes. The manager derives destinations, hashes, sizes and permissions from that plan. It hashes bounded, anonymous host scratch before contacting the guest. Authentication material must never use this upload path.

The manager supplies its own retained companion. The guest installer checks exact bytes and publishes it inside a root-owned private directory. Its immutable intent permits recovery from interrupted publication. Foreign names, modes, links and conflicting files cause refusal. The root worker holds the executable descriptor and work lease, drops to UID/GID 1000, and runs the fixed build with a scrubbed environment. The recipe inherits the lease and stays in the guest command's process group.

File, companion and execution acknowledgements retain their actual launch and guest boot. A failed final acknowledgement can recover the guest's retained build result after cold restart. Its original execution boot must resolve through the stored launch graph. Completed replay and passive reads use metadata only, including after checked builder destruction. Destruction cancels an active input worker and waits for its final acknowledgement before cleaning resources.

The Unix API rejects caller-supplied commands, environment, paths and success receipts. Fixed facts use an explicit POST action. Passive GET operations never start guests or run commands. The `public-base-builds` capability prevents older services from silently accepting these operations.

## Qualification and remaining work

Schema 62 retains the exact producer receipt with the build's execution record. The JSON publisher returns its actual bytes while the workspace lock is held. Retained execution returns the original bytes from the same lock. The manager checks their digest and bounds them to one MiB before acknowledging the complete record. Interrupted execution acknowledgement, cold retry and builder destruction preserve those bytes. Historical records retain their original encoding and remain inspectable. A historical result without receipt bytes cannot authorise data preparation.

Prepare data inputs from a stored build:

```sh
sw-machined host runtime prepare-public-base-data BUILD_ID --directory DATA_PLAN_DIRECTORY
```

This command uses passive runtime records. It checks the canonical public source, exact receipt and execution binding before calling the existing data-plan owner. It does not contact a guest, resolve credentials or access QA. A companion path and a caller-provided success receipt cannot select the operation. Database execution uses the separate [dedicated data owner](public-data-work.md) from schema 63.

Source checks cover the real Unix/SQLite owners, cancellation during input, atomic reservation, lost result acknowledgement, cold-boot replay and retained proof after destruction. Native storage, VMs, selected review and guest replies are declared components in those owner tests. Separate private-filesystem tests execute the shipped companion publisher through interrupted rename boundaries, bad bytes and foreign files. These checks do not qualify native guest execution or a real application build.

Dedicated data execution now has its own source owner. Native temporary QA qualification and sealing that resolves actual build/data provenance remain unfinished. The unrestricted build path gains no publication eligibility from these operations. Trusted image and committed source approvals remain explicit trust inputs. This profile does not prove that trusted code contains no credentials.

Homes, rootless stores, private configuration, trusted image inputs and the complete source policy still require their original gates. Keep the [system container rule](reusable-container-policy.md) and [campaign certificate](complete-campaigns.md) as additional requirements. Expected-head publication, ticket cloning, native qualification, normal Somewhere workflows and all conversion/retirement/Apple gates remain unfinished. The installed schema-43 runtime and protected reboot fixtures remain pinned.


New reusable builders require [image admission](reusable-images.md) before definition or disk allocation.
Schema 66 retains the approved manifest and selected policy in the immutable creation request.
Historical requests remain replayable, but an older builder without image admission cannot start a new public build.
The image producer must still be run and qualified separately. This rule grants no application-base publication authority.
