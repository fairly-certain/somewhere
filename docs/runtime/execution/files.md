# Somewhere runtime file delivery

The runtime client can deliver regular files and directory trees through its
existing boot-bound guest command stream. This supports future companion, configuration
and credential synchronisation. Normal backend and provisioning integration
remain outstanding. These commands do not start or resume a machine.

```sh
sw-machined host runtime push-file "$machine_id" ./private-file \
  /home/developer/.config/example/settings --mode 0600
```

Use the machine's actual guest home. The runtime selects its ordinary guest
account. The destination must be a clean absolute path beneath that account's
home. The receiver resolves the home from the executing account's UID. It does
not trust a supplied HOME environment value. Parent directories must be real
directories. Missing parents use private permissions. A symlink, directory or
special file at the destination causes refusal. Replacing a regular file does
not change its other hard links.

The client hashes the opened source before obtaining the guest connection.
It sends the file as binary stdin to `/usr/local/bin/somewhere internal receive-file`.
The guest helper checks the exact size, SHA-256 and end of input before replacing
the destination. It writes a private temporary file beside the destination,
syncs it, renames it and syncs the parent directory. New parent directories
also receive directory syncs. Permission bits default to `0600`. Set-id and
other special bits are forbidden. Ownership follows the executing guest user.

An incomplete or corrupt transfer leaves the previous destination intact.
Ordinary failures remove the temporary file. A killed receiver or guest crash
can leave a private `.sw-upload-*` file in the destination directory.
Inspect that file before removing it. A lost acknowledgement can mean that the
complete new file already exists. Check its contents and permissions before
retrying. The client never retries a transfer automatically.

Directory delivery replaces the complete target tree. It does not merge old
entries into the new tree:

```sh
sw-machined host runtime push-directory "$machine_id" ./provision \
  /home/developer/.cache/somewhere/provision
```

The client first captures the source in a private uncompressed tar file. It
checks source identities, sizes, modes and modification times during capture.
Keep the source unchanged while copying. The receiver accepts regular files and
real directories. It preserves their permission bits and empty directories.
The client includes hidden files. It refuses links, special files, duplicate paths,
traversal, unsupported extended metadata and special permission bits. Parents
must precede children. Both ends limit trees to 10,000 entries, 64 path components
and 4,096 bytes per relative path. File ownership follows the guest account.
This interface does not preserve source hard links, ACLs, xattrs or timestamps.
Use the dedicated converter for complete machine data preservation.

The guest unpacks into a sibling staging directory with private initial
permissions. It verifies the complete archive, including its end marker, byte
count and hash. It syncs files and directories before publishing. Linux atomic
rename exchanges an existing target with the staged tree. The guest syncs the
parent before removing the old tree. The target's contents are always a complete
generation. An empty archive replaces the old contents with an empty directory.
The guest kernel and filesystem must support `renameat2`. Cleanup uses
`fchmodat2` with kernel no-follow handling. The approved 6.18 guest kernel has
these interfaces. There is no remove-and-rename fallback.

Before publication, failure leaves the old target untouched. Ordinary failure
removes staging. A crash or failed sync can leave a `.sw-tree-*` directory
beside the destination. After publication it can contain the old tree. Its
permissions can match that old tree. Inspect the destination and retained
staging before deleting anything or retrying. Client interruption can also leave
a private `.sw-tree-*.tar` in its temporary directory. No transfer retries
itself automatically.

The installed management service must advertise `guest-execution`. The guest
needs a companion containing the hidden receiver command at the path above.
Rebuild the bootstrap image with the current companion before qualifying this
path. Updating the host CLI or the guest user's separate companion alone does
not replace an older `/usr/local/bin/somewhere`. Missing receiver support fails the
operation. There is no shell or host mount fallback.

File contents stay in the guest command stream. They do not enter runtime state,
logs or HTTP headers. The client discards receiver stdout and stderr. It reports
transport errors or a nonzero exit code. The existing stream limits and
[guest identity checks](execution.md#bind-execution-to-the-selected-guest)
apply. Download support remains outstanding.

Tests use real temporary files and a private Unix HTTP peer. They exercise the
actual receiver CLI with binary data, permission changes, corrupt input and a
lost acknowledgement. Directory checks include long UTF-8 names and hidden
files. Filesystem tests cover interruption, path confinement, old-reader
retention and cleanup of read-only trees. Negative controls check hash enforcement
and refusal to follow a replaced directory during cleanup.
These checks create no VM and do not establish live file transfer or conversion
parity. Native boot, application and recovery qualification remain required.
