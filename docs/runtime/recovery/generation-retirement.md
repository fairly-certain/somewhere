# Retire unused disk generations

Source schema 69 adds `disk-generation-retirement`. An administrator can retire
an unused disk-only generation while retaining its capture and member records.
The operation removes only its exact reviewed snapshots. It does not remove the
machine's writable root, data volumes or other generations.

The installed schema-43 service and held reboot fixtures remain pinned. These
commands require the new capability. Older services refuse before retirement
requests or native deletion. Installing a new CLI does not upgrade the service.

## Review and apply

```sh
sw-machined host runtime review-generation-retirement GENERATION_ID --output json
sw-machined host runtime retire-disk-generation GENERATION_ID \
  --request-id REQUEST_ID --review-sha256 REVIEW_SHA256 --output json
sw-machined host runtime generation-retirements --output json
```

Review reads the retained generation and current native graph without recording
intent or deleting storage. Its SHA-256 binds the generation, pool and complete
snapshot set. Apply requires that exact fingerprint and a stable request ID.
Snapshot sizes are logical volume capacities, not estimates of reclaimed space.
Shared copy-on-write extents can make actual reclamation much smaller.

Apply records its fence before native deletion. New consumers cannot acquire
the generation or individual snapshot members afterwards. This includes direct
SQL insert/rebind guards derived from the schema's foreign keys. New reference
types retain their sources by default, including new columns on known tables.

Active clones and unfinished exports retain their snapshots. Completed portable
exports can release physical references after their archive acknowledgement and
reader cleanup pass the existing owner's checks. Retired clones can retain audit
references without retaining physical authority. These rules do not guarantee
that someone has kept an export file. Verify the required recovery copies before
deleting snapshots needed for a migration's rollback policy.

Sealed application-base and suspension-owned generations remain protected by
their respective owners. Standalone retirement refuses them. Their broader
retention policies remain part of the migration work.

## Interruption and cancellation

Retry the unchanged generation, request ID and review digest. The operation keeps
its original snapshot identities. Its stages are:

| Stage | Meaning |
| --- | --- |
| `reviewing` | Intent and reader exclusion are durable. No removal authority has been published. |
| `removing` | The complete graph passed review. Exact snapshot removal can have partially completed. |
| `ready` | Every reviewed snapshot is positively absent after pool synchronisation. |
| `cancelled` | Review-stage intent was cancelled before removal authority. |

Cancellation uses the retirement receipt's ID and its original administration user:

```sh
sw-machined host runtime cancel-generation-retirement RETIREMENT_ID \
  --request-id CANCELLATION_REQUEST_ID --output json
```

Only `reviewing` can cancel. A cancelled removal request never restarts. A new
reviewed request can retire that generation later. Once `removing` is durable,
recovery must finish the original set. Cancellation cannot make a partly removed
generation available again. Whole-machine destruction waits for an unfinished
generation retirement to complete.

A failed deletion reply leaves `removing`. Retry checks positive absence and each
remaining object's original GUID and markers. A failed final acknowledgement can
complete without deleting an absent object again. Completed replay returns its
retained receipt without accessing removed snapshots.

Capture history stays unchanged. A capture's `ready` describes its original
publication, not current physical availability. The separate retirement history
records revocation and removal. New native consumers check that fence.

## Native checks and verification scope

The native owner checks the owned pool, current parent volume GUIDs and all
snapshot markers, sizes and GUIDs. Full-pool enumeration detects renamed objects,
bookmarks and unexpected generation-owned objects. Clones, holds and deferred
destruction refuse removal. Every deletion rechecks the remaining graph and names
one snapshot. It uses no forced or recursive destruction. Recovery synchronises
the pool even when every deletion already completed.

Source tests exercise actual Unix HTTP and SQLite ownership, schema upgrade and
backup, derived consumer guards, cancellation, interrupted deletion/publication,
registry reopen and retained history. Existing export and clone workflows check
their distinct retention and release rules. Native command-contract tests check
identities, aliases, holds, dependencies, exact deletion and lost replies with
declared ZFS effects. The SQL builder tests use quoted SQL-like schema names.

No native deletion ran on this host for this source change. Actual ZFS retirement,
application recovery and coordinated reboot still need qualification. No fleet
machine has been converted or retired.
