# Public instance configuration after cloning

Sealing removes the source's `machine.env`. A new instance needs its own public
Somewhere name and address before applications start. Otherwise the guest companion
falls back to an OrbStack hostname, and Vite refuses the Somewhere hostname.

```sh
sw-machined host runtime configure-instance MACHINE-ID --output json
```

Run this explicit setup after successful clone start and identity activation.
Start applications afterwards. Existing application processes need a restart to
load changed settings. Normal backend integration must own that ordering.
The command does not start a stopped guest.

The host derives the machine name, guest user, root and boot identity from the
runtime. The ready Somewhere network supplies its DNS domain and gateway address.
The command accepts no guest path, executable or caller-selected address.
Protected builders and guests without verified instance identity refuse setup.

The guest checks its role, account, kernel identity and boot before writing.
It runs as the registered guest user. The settings contain the Firecracker
backend, machine name, URL hostname, gateway alias, guest user and empty host
home. The destination is the guest's normal
`~/.config/somewhere/machine.env`, with mode 0600.

## Retry and existing settings

Missing settings use atomic publication without replacement. Files and parent
directories sync before acknowledgement. The writer checks directory ownership
and refuses symlinks, hard links, non-regular files and unsafe permissions.

An existing file must contain matching core settings. Additional provisioning
settings remain unchanged. A retry reports `created: false` and retains its bytes.
Conflicting instance values refuse without overwriting the file. Inspect those
settings before choosing a deliberate repair through normal provisioning.

The acknowledgement binds the selected machine, root and boot. Its core digest
must match the host's selected public settings. The file digest describes the
current complete settings, including preserved additional fields. Neither digest
certifies that an existing application process loaded those settings.

The implementation uses the existing admitted guest command stream. It requires
no management-service upgrade or change to the identity-key recipe. The native
qualification used the installed schema 25 service. The captured source and its
approved guest companion remain unchanged.

## Qualification scope

Real application clones exposed HTTP 403 through their Somewhere hostnames despite
successful local application startup and principal login. Their address files
were absent after sealing. The new command created each clone's own settings.
The native sequence now starts PostgreSQL explicitly before checking MIS
and browser authentication. Automatic service activation remains workflow work.

Filesystem tests cover creation, immutable retry, preserved extra settings and
refusal of conflicts and unsafe objects. Native results and source checks are
recorded in the
application qualification report.
