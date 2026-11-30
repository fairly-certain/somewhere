# Independent Incus backup copies

`sw-machined machine conversion copy-backup` prepares copies from an existing approved
Incus VM export. It retains the complete original archive and extracts independent
raw root and snapshot disks. It does not contact Incus or the management service.
It never mounts a source filesystem or executes archive contents on the host.

This is the copy stage of conversion. Guest adaptation, native filesystem and
application checks, portable recovery, source fencing and runtime admission remain
required. A successful copy does not make a machine eligible for normal Somewhere
inventory, or authorise source retirement.

## Prepare and retry

Use an ordinary Linux login. Keep the inventory and archive in owned mode-0700
directories, with private, singly linked regular files. The destination's parent
must also be an owned mode-0700 directory. Its child workspace can be new or empty.
An existing workspace must retain the identical intent.

```sh
sw-machined machine conversion copy-backup "$approved_archive" \
  --inventory "$captured_inventory" --project "$source_project" \
  --name "$source_name" --sha256 "$retained_archive_sha256" \
  --directory "$copy_workspace" --budget-bytes "$destination_budget_bytes" \
  --output json
```

Use the exact schema-2 inventory and independently retained archive digest for
this source. The intent freezes the complete inventory, selected project/UUID,
archive digest and budget. Changing any of them requires a different workspace.
The source must be recorded as stopped, persistent and without saved execution
state. Discovery evidence alone does not establish current source quiescence.
The later converter must obtain and retain that evidence before export and cutover.

Retry the same command after interruption. Existing prefixes must match before
copying continues. Conflicting or unexpected files remain available for inspection.
A process lock excludes another writer. Published files never replace an existing
target. Completed archive publication permits retries after the original archive
path disappears. Every successful retry checks the retained archive and disk bytes
again, including an interrupted final receipt. It does not trust `copy.json` alone.
After checking retained bytes, recovery also finishes read-only permissions and
directory durability if publication stopped after the rename.

The workspace contains:

- `intent.json`: immutable source selection and copy budget.
- `source.backup`: the complete original archive, including configuration-volume
  metadata, private configuration and snapshot contents.
- `root.raw` and `snapshot-NAME.raw`: independent logical block images.
- `copy.json`: the checked source identity, captured CPU/RAM settings, archive
  digest and disk sizes/digests, with stage `copied`.

Files remain private. Do not commit the workspace, print archive configuration or
copy ticket configuration into a reusable application base. Configuration-volume
metadata stays in the original archive. The command does not recreate its links,
permissions or device nodes on the host.

## Format and storage limits

The reader supports generic uncompressed or gzip VM backups. It checks the index's
VM name, UUID, captured limit strings and complete snapshot set against the
selected source. Every expected root/history disk must appear exactly once as a
regular image. Unknown layouts, optimised storage, stateful history, unsafe paths
and additional persistent attachments refuse copying. These cases need explicit
preservation support before their machines can be converted.

The format follows the installed Incus 6.0 generic backup writer:
[raw block and snapshot export](https://github.com/lxc/incus/blob/v6.0.0/internal/server/storage/drivers/generic_vfs.go)
and [backup index](https://github.com/lxc/incus/blob/v6.0.0/internal/server/backup/backup_info.go).
Checksums, complete tar endings, bounded metadata and trailing-data checks prevent
a partial archive from producing a copy receipt.

The budget covers the destination archive, all logical disk sizes and a 16 MiB
metadata allowance. It gives no capacity credit for sparse zero ranges. Copies
retain those ranges as holes while hashing their complete logical bytes.
Available-space admission is a current observation. It does not reserve space
against other writers. Storage pressure can still interrupt copying, retaining
partial output for a checked retry.

This budget is not the fleet's peak storage calculation. The existing archive,
Incus server staging, future adapted disks, backups and rollback copies also need
capacity. In Incus 6.0, export updates backup metadata and can create a server-side
backup. Do not treat export as a passive inventory operation. Native exports remain
subject to source coordination and the complete capacity plan.

## Verification scope

Source tests check actual private file copying, independent root/history bytes,
archive metadata retention, sparse content, conflicting-prefix preservation,
unsafe file refusal and complete framing. A subprocess test kills a live writer,
checks exclusive ownership and resumes without the original archive. CLI tests
check exact project selection and absence of provider commands.

These tests use synthetic block bytes. They do not prove preservation of real
filesystems, Git worktrees, ACLs, SQL data or containers. Native conversion must
exercise those cases and real applications after adapting the copied disks.
The installed schema-43 runtime and held reboot fixtures remain unchanged.

Separate offline component rehearsals on 31 October 2026 exercised actual ext4
images through the built CLI. Ordinary-user filesystem creation and extraction
required no host mounts, provider contact or guest execution. Root and historical
images retained numeric ownership, hardlinks, symlinks, ACLs and user attributes.

The linked-worktree rehearsal restored the original paths after moving the source
tree aside. Git 2.43 retained branches, indexes, staged and unstaged changes,
untracked and ignored binary files, and fixture-private repository configuration.
Both worktree registrations remained usable. New commits through each restored
linked worktree changed its restored branch while preserving the original source.
Removing the restored common store made both worktrees fail, checking that an
accessible original repository could not supply a false success.

The two layouts used absolute forward gitfiles and relative forward gitfiles with
ordinary absolute reverse registrations. This does not qualify the newer fully
relative worktree format or moving repositories to different guest paths. The
first rehearsal incorrectly made a reverse registration relative: Git could read
the repository but marked the worktree prunable. The corrected rehearsal checked
registration as well as file contents and repository commands.

These checks cover raw-copy components, before guest adaptation. They do not prove
whole-disk partition/LVM adaptation, database consistency, container recovery,
Firecracker boot, source fencing, runtime admission or portable machine restore.
