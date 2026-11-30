# Somewhere base builder definitions

The runtime can reserve a fresh builder with an immutable `base-builder`
purpose. It also provides a credential stream that rejects builders before
contacting a guest. These are controls for the application-base workflow.
They do not create a sealed base generation or clone a populated application.

## Reserve a builder

Install a service advertising `base-builders` and registry schema 17 or later first.
Updating the CLI does not update the pinned management service.
Import the [checked artifacts](../artifacts.md) before defining it.

```sh
sw-machined host runtime define-builder base-builder \
  --request-id "$builder_request_id" \
  --cpus 2 --memory-mib 2048 --disk-gib 12 \
  --image-sha256 "$approved_image_sha" \
  --kernel-sha256 "$approved_kernel_sha" \
  --vmm-sha256 "$approved_vmm_manifest_sha"
sw-machined host runtime machines "$builder_id" --output json
```

Choose resources for the intended build. The example does not change existing
machines or authorise smaller fleet limits. Definition alone allocates no root,
host account, NIC or RAM reservation. The existing explicit preparation and
start commands remain available for a builder.

The dedicated definition endpoint assigns the purpose. Callers cannot set it
through an ordinary definition or edit it afterwards. The request ID remains
scoped to the Unix peer. Retrying the same builder intent returns the same ID,
MAC and vsock CID. Reusing an ordinary machine's intent as a builder fails.
Reusing a builder intent as an ordinary machine also fails.

The immutable specification owns the purpose. Readers bind the machine receipt
to that specification and its SQL identity. Editing a display receipt cannot
silently remove credential protection. Unknown purposes fail inspection.

## Deliver credentials through their protected stream

Credential copies use a distinct operation:

```sh
sw-machined host runtime push-credential "$ticket_id" "$private_file" \
  /home/developer/.config/somewhere/secrets.env
```

The receiver always publishes the file with mode 0600 under the ordinary guest
account. The manager checks the retained purpose before opening the guest
socket. A builder returns `credentials-forbidden`, including stopped builders
and builders without roots. No credential bytes reach that guest.

The client requires the service capability before requesting this stream.
An older service produces an error. The client never falls back to ordinary
file delivery. Admitted streams keep the existing supervised VMM, guest boot,
argument, binary transfer and acknowledgement checks.

The runtime API is an administration interface. Its ordinary command and file
operations still support explicit provisioning work. Those operations can write
arbitrary guest files. The credential stream prevents accidental automatic
delivery through callers that use it. It does not certify that an administrator
supplied a credential-free build. The normal Firecracker adapter must route
credential copies and merge commands through this stream when we add that adapter.

## Registry and recovery

Schema 17 fences writers that do not understand builder purpose. Upgrade makes
a standalone private backup before changing the schema version. Existing
bootstrap definitions keep their empty purpose and original request encoding.
Machine, root, boot and checkpoint receipts require no rewrite.
Older management binaries refuse schema 17. Preserve the complete current state
before following [registry rollback](../artifacts.md#registry-upgrade-and-rollback).

Source checks use the protected Unix API and real SQLite. They cover concurrent
retries, process death, role conflicts, rejected caller-selected roles, credential
admission and changed display receipts. Upgrade checks compare existing receipt
bytes with the standalone backup. CLI delivery checks run the actual guest
receiver and check private mode and refusal of an older service.

Local native checks
passed builder boot, credential rejection before preparation and while running,
and purpose retention through management restart. A separate ordinary guest
received a synthetic credential file with mode 0600. The live schema upgrade
preserved existing receipt bytes, and the previous binary refused schema 17.
All four disposable guests are stopped.

## Remaining publication boundary

A builder purpose is not a clean-data certificate. Controlled provisioning,
temporary build-access cleanup and prepared-database checks still need their
own recorded inputs and evidence.

Sealing needs a durable fence against new commands and boot attempts. It must
also account for command streams already open before the fence. It then stops
applications and database clusters, clears clone identity, syncs data and proves
the intended guest shutdown. Current lifecycle inactivity alone does not
distinguish a clean shutdown from an unexpected VMM exit.

Checked immutable root capture now has source and native evidence.
Complete extra-volume sets, application generation metadata, independent
verification clones and atomic head publication remain unimplemented. Follow the
application-base design
before exposing base publication or normal ticket cloning.

[Sealing reservations](builder-seals.md) now exclude runtime
commands and boots for a bound builder. Their native checks passed on schema 18.
[Bound guest preparation](builder-preparation.md) and
[checked capture](builder-capture.md) now have native evidence
on schemas 19 and 20. For the later complete workflow, see [application base publication](application-publication.md).
