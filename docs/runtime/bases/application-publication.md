# Application base publication

Registry schema 67 adds `application-base-publication`. It composes retained
[reusable image admission](reusable-images.md), actual public
build/data work, complete immutable capture and a
[complete clone campaign](complete-campaigns.md). A candidate or
caller-authored application approval alone cannot become a published base.

Read the current head, then publish against its exact publication identity:

```sh
sw-machined host runtime application-base --output json
sw-machined host runtime publish-application-base CANDIDATE_ID \
  --campaign-id CAMPAIGN_ID --request-id REQUEST_ID \
  --expected-publication-id PREVIOUS_PUBLICATION_ID --output json
sw-machined host runtime application-bases --output json
```

Omit `--expected-publication-id` only for the first publication. A request must
keep its stable identity, candidate, campaign and expected predecessor on retry.
The predecessor is a publication receipt, rather than a candidate ID: publishing
the same candidate again still changes the selected head identity.

## Construction authority

The runtime resolves the original reusable builder and its birth-time image
approval, exact public build and data acknowledgements, version-2 empty-container
preparation, clean database stop and captured complete disk set. It then resolves the write and inactive-release records for the certified gate. A full campaign also requires cold persistence on both verification clones. The candidate, layout, snapshot-set digest and actor must agree.
Historical builders without image admission, generic application preparations
and older container policies retain their original meaning. Publication does not
upgrade them to the new authority.

`trusted-reusable-construction-v1` means construction from operator-approved
bootstrap bytes and approved public source/build inputs, through restricted
write channels and the fixed data operation, followed by sealing and immutable
capture. Reusable builders deny arbitrary guest commands, file delivery and
credential ingress. The selected sealing recipe checks known private state and
the version-2 container policy. Approved images, packages and scripts remain
trust inputs; the policy does not detect every possible secret string or prohibit
generated build outputs. Converted ticket machines preserve their private data
and never receive reusable-base cleanup.

A publication records the `gate` of the certificate that certified it, either
`complete-campaign-v1` or `local-gate-v1` (see [the local gate](complete-campaigns.md#the-local-gate)).
The caller does not choose it, and a trigger refuses a publication whose gate
differs from its certificate's. A publication without a gate predates schema 71
and was certified by the complete campaign.

## Atomic publication and retained reads

Initial publication checks every physical source snapshot identity. The receipt
and expected-head update commit in one SQLite transaction. A stale selection,
concurrent refresh or failed head write leaves no partial receipt or moved head.
There is no endpoint for importing a success flag or caller-selected proof.

A completed retry returns its original receipt before checking the current head
or native storage. It never moves a later head. History retains references to
the original source and campaign. Checked destruction of disposable verification
clones does not invalidate those records or require their removed devices.
Readers use retained bytes and their existing owning validators, without current
recipe reapproval, guest execution, allocation or repair.

A single graph read checks its immutable sealed preparation and ready sealed
complete generation once when multiple clone/probe paths reach the same source.
That scope ends with the read. Failed, pending and native checks are not cached.
A new request rereads and validates retained producer and captured-generation
evidence; a changed or corrupt record refuses without repair. Native snapshot
checks remain outside that scope.

The schema upgrade adds publication/head tables and foreign-key retention. It
keeps earlier source rows unchanged and creates the normal standalone schema-66
backup. Older writers refuse schema 67. Clients require the new capability before
submitting publication work.

## Published ticket clones

Schema 68 adds `published-application-clones`. Select an explicit publication
receipt, stable request and concrete resource limits:

```sh
sw-machined host runtime clone-application-base PUBLICATION_ID \
  --request-id REQUEST_ID --name TICKET_NAME --cpus 4 --memory-mib 8192 \
  --output json
```

The runtime clones the publication's entire captured disk set, including its
prepared local database and container volumes. It does not rerun public build or
data preparation and does not fetch replacement QA data. The source candidate,
captured generation, snapshot origins and publication retain separate identities.
The creation journal binds publication authority in an immutable indexed field,
not only in JSON. A publication is available to local runtime administrators;
the requesting administrator owns the new machine.

The existing clone owner reserves the destination and every volume identity in
one transaction before allocation. It reuses checked writable clones, two
isolated boots, fresh machine/SSH identity, native disk identities, mount checks
and a final stop. Pending clones exclude ordinary starts, commands and credential
delivery. Ready published clones admit those normal operations. Candidate-only
verification clones retain their protected purpose and exclusions.

Retry the same publication and request after interruption. A changed current
head cannot change the selected source. Raw disk-generation and verification
routes cannot adopt a published request, even when all other fields match.
Completed replay performs no native or guest work; destruction or retirement
refuses further creation retries. Retained history remains readable after checked
cleanup. Physical generation retirement and garbage collection still need their
own explicit recovery gate.

The backed-up schema-67 upgrade leaves existing publication and verification
receipts unchanged. Empty historical publication bindings retain their original
meaning; verification clones do not become ordinary ticket machines. Older
writers refuse schema 68.

## Qualification and remaining work

Unix/SQLite source tests exercise the actual public-work, capture, campaign and
publication owners, transaction rollback, concurrent refresh, lost replies,
reopen and checked verification-clone destruction. Native disks, VM processes,
SQL and guest preparation remain declared components in this proof. Published
consumption also exercises allocation/guest/ready acknowledgement loss, typed
route isolation, a moving head, ordinary access, retirement and schema upgrade.

Native complete-volume publication and independent application clones still
require qualification. A standalone bootstrap image build does not prove guest
SQL, core/swap handling or real MIS/frontend behavior. The [explicit backend](../../machines/somewhere-firecracker-backend.md) now connects core normal
creation and lifecycle in source. Complete normal workflows, reporting, conversion, fleet
retirement and Apple verification remain required. The installed schema-43
service and original reboot fixtures stay pinned; no fleet VM has been converted.
