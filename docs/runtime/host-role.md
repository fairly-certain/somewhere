# Explicit Linux host role

Somewhere uses an explicit role to distinguish a machine host from a development
guest. Linux runtime installation publishes `/etc/somewhere/role` containing
`host`. Future CLI invocations can discover host commands when Incus is absent.

## First installation on a clean host

An unmarked Linux machine without Incus begins in the guest default. Use the
existing environment override for the initial host setup:

```sh
SOMEWHERE_ROLE=host sw --backend firecracker host setup
SOMEWHERE_ROLE=host sw --backend firecracker host setup --step prerequisites --apply --yes
SOMEWHERE_ROLE=host sw --backend firecracker host setup --step bootstrap --apply --yes
```

Review the plan before applying each step. Bootstrap installs the verified,
pinned executable and publishes the host marker before activating the service.
When administration group membership has changed, start a fresh login before
normal machine operations.

After the marker is installed, the role override is unnecessary:

```sh
sw --backend firecracker doctor
sw-machined host runtime status --output json
```

The marker declares this machine's host position. Provider selection remains
separate. During migration, Linux still defaults to Incus; select Firecracker
explicitly until the fleet cutover gates pass.

## Existing markers and interruptions

The installer's default review checks the marker without requesting privilege
or creating its directory. A valid existing host marker is retained. Guest and
unknown markers, symbolic links, foreign ownership, writable parents, multiple
hard links and unexpected file permissions cause refusal.

An existing marker must be a regular root-owned file with mode `0644`. Its
parent directories must be root-owned, permit public traversal and prevent
writes by other accounts. The installer does not relabel a guest, including
when the caller supplies `SOMEWHERE_ROLE=host`.

New publication uses a temporary file in the checked directory, file sync,
atomic publication without replacement and directory sync. A marker created by
another writer cannot be overwritten. Retrying installation preserves an
already valid host marker. If a later installation stage fails, the marker or
pinned binary can remain; inspect the failure and repeat the reviewed install.
A host marker alone does not establish service readiness.

The privileged marker helper runs through the checked root-owned installed
executable. Candidate inspection happens before privilege. Preserve any pending
runtime recovery experiment before applying an installer update.

`SOMEWHERE_ROLE` retains its existing precedence for an individual CLI process.
Guest provisioning still writes `guest`, which takes precedence over provider
binary detection. Apple role detection and workflows retain their existing
behavior.

## Verification

```sh
make test-host-role
```

Linux source verification uses Docker to isolate root filesystem checks. The
harness builds a `scratch` image from local static binaries without a base-image
pull. The container has no network access, privileged mode or host path mounts.
It checks ownership,
permissions, redirection, publication races, guest preservation and actual CLI
host-command discovery with Incus absent. It removes only its own image and
container. This check runs with installer tests in local and Linux CI gates.

These are isolated component checks. Clean Ubuntu host installation, native KVM
operation and full application/recovery qualification remain governed by the
replacement plan.
