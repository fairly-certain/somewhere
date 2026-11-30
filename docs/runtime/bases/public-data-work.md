# Public builder data preparation

Schema 63 adds a dedicated data operation for fresh reusable builders. It uses the existing data-plan and PostgreSQL owners. It does not grant application publication authority or expose unrestricted guest execution.

Prepare a public build first, then freeze its retained producer receipt:

```sh
sw-machined host runtime prepare-public-base-data BUILD_ID --directory DATA_PLAN_DIRECTORY
sw-machined host runtime provision-public-base-data DATA_PLAN_DIRECTORY \
  --build-id BUILD_ID --sha256 APPROVED_DATA_SHA --request-id STABLE_REQUEST_ID
sw-machined host runtime public-base-data --output json
```

The passive preparation command requires the exact completed build bytes. Historical build records without those bytes remain readable but cannot authorise data work. Provisioning accepts a public plan and the retained build identity. It accepts no companion path, guest command, destination, environment or success receipt.

Only one data intent can use each public build. The runtime resolves its stored build, source, receipt, original root and storage layout. Its pinned executable reviews the canonical data plan. The current execution library must independently accept that review. A version disagreement refuses execution. Reservation records only public metadata and does not resolve credentials.

## Live access and execution

A separate full-duplex Unix HTTP operation carries fixed ready, phase, completion and failure messages. Public file-upload scratch never carries credentials. The manager selects the complete guest command and public input envelope.

The guest agent must acknowledge its actual process dump protection and selected boot before input delivery. The pinned root worker verifies the original build envelope, executable descriptor, guest identity and protected profile. It holds the root work lease, selects UID/GID 1000 and passes a scrubbed environment to the ordinary data producer. The producer also holds its existing workspace lock. Direct SQL children inherit both work descriptors. New guest images permit the fixed `sudo -C 5` path to preserve them through local administration commands. The root worker checks that exact image policy before execution. Older images without it refuse data work before credentials. Native SQL and sudo inheritance still require guest qualification.

The existing producer checks materialised inputs, build receipt, configuration, companion and tool versions. It checks its local database ownership and data intent, and requires guest swap to be absent. Only its matching application preflight can request temporary QA access. Transport readiness alone cannot request a password.

The host CLI resolves the configured QA password lazily through the existing secrets owner. A configured gateway forward is established at that point. One bounded live frame carries the credential, and the client closes only its input half. No password enters the public plan, operation journal, phase messages or retained result. Errors on the dedicated transport use fixed public messages.

The manager, guest agent, root worker and data producer disable their own process dumps before handling access material. The root worker also configures the isolated builder's kernel core handler to discard dumps through `/usr/bin/false`. This guest setting covers SQL children after exec resets their process dumpability. It never changes the host's kernel settings. Linux documents the distinction between size limits and piped dump handlers in [core(5)](https://kernel.googlesource.com/pub/scm/docs/man-pages/man-pages/+/refs/tags/man-pages-6.11/man/man5/core.5).

Reusable builders remain ineligible for RAM suspension through their existing immutable purpose. A database operation does not make their memory eligible for a reusable generation. Disk publication retains its separate content and provenance requirements.

## Recovery and ownership

Each execution retains its actual launch and guest boot before guest work. The actual producer publishes exact result bytes under its workspace lock. The runtime stores those bytes with their digest and execution binding before sending completion. The work lease remains held through that final acknowledgement.

A lost host acknowledgement can recover the guest's completed result on a later cold boot. The original execution boot must still resolve through the data run journal and actual launch graph. The guest's existing SQL owner checks retained local data before returning its result. A completed host record replays from metadata without guest or QA access, including after checked builder destruction.

Unfinished data work fences storage changes and sealing. Cold stop and restart remain available. Active execution uses the existing per-builder cancellation owner. Destruction cancels and joins that owner before resource cleanup. Slow guest work does not hold the launch mutex.

## Evidence and remaining gates

Source tests exercise the actual canonical parsers, captured local Git inputs, Unix HTTP transport, SQLite journals, credential-release gating, cancellation, lost acknowledgement, cold retry and completed replay after destruction. Their native VM/storage, selected executable and guest SQL completions are declared components. A separate isolated process test checks actual Linux dump flags and the guest agent's wire acknowledgement across exec.

These checks do not qualify the root worker inside a real VM, the guest-wide dump handler, SQL child behaviour, a real QA slice, or MIS/frontend workflows. Those require disposable native qualification with the updated guest agent and companion. The source sealing path now resolves retained build/data provenance as described below. The complete reusable content policy remains required before application-head publication. Normal Somewhere integration, conversion, fleet migration and provider retirement remain open. The installed schema-43 runtime and pending reboot fixtures remain pinned.

## Sealing from retained public work

Schema 64 binds reusable application sealing to the runtime's completed public build and data records. Prepare the canonical approval without guest or QA access:

```sh
sw-machined host runtime prepare-public-base-seal-inputs DATA_ID --directory SEAL_DIRECTORY
```

Use that directory and its approved digest with the existing application builder preparation operation. The runtime resolves the unique public build for the original machine and the unique data intent for that build. It checks their actor, original root, storage layout and retained execution ancestry. It regenerates the entire canonical sealing document from the stored producer bytes and compares the selected verifier's metadata review. A caller's internally consistent replacement receipt cannot substitute for the acknowledged data result.

Reusable builders cannot use bootstrap preparation to bypass this requirement. Capture, immutable candidate and verification readers resolve the same public ancestry. Retained sealing evidence compares exact acknowledged bytes without reapproving an old build through today's provisioning recipe or configuration defaults. It remains readable after checked destruction without opening the retired guest or executing a newer companion. New or unfinished preparation still requires the current library and selected executable to agree. A damaged or missing parent causes refusal without repairing the evidence. Non-public historical builders keep their existing preparation path and do not acquire public provenance.

The upgrade changes registry meaning without adding tables or rewriting historical records. The runtime retains its normal standalone upgrade backup; older writers refuse schema 64. Application preparation clients require the `public-base-sealing-provenance` capability before posting, including when an older service already supports data preparation.

The source lifecycle test covers the real Unix/SQLite graph, exact receipt comparison, a self-consistent replacement receipt, backup retention, destruction and reopen. Guest storage/preparation results remain declared components. This source link does not certify reusable filesystem cleanliness or publish an application head. Native SQL, complete content checks, expected-head publication and all original workflow, conversion and retirement gates remain open.
