# Apple container development machines

This is the Apple `container machine` setup and Somewhere's default macOS provider in this
checkout. Apple documents [persistent machines](https://github.com/apple/container/blob/main/docs/container-machine.md)
and the [machine/image commands](https://github.com/apple/container/blob/main/docs/command-reference.md);
[Orchard](https://orchard.andon.dev/machines.html) is the installed GUI for machine state and
resource graphs.

## Quick OOTB Base Image (`sw provider add apple --build-base`)

Apple `container machine` (`1.4.1`) boots a persistent VM into the image's init system rather than
an interactive shell. Upstream `docker.io/library/ubuntu:24.04` sets `CMD ["/bin/bash"]` and ships
no `/sbin/init`, so creating a machine directly from bare `ubuntu:24.04` immediately exits `127` on
boot. Conversely, the full multi-service toolchain recipe in
[`guest/images/apple-base/Containerfile`](../../guest/images/apple-base/Containerfile) installs five
JDKs, SDKMAN, PostgreSQL, and memcached (~20 minutes).

To bootstrap a clean, org-neutral macOS setup in one command (~25 seconds):

```sh
sw provider add apple --build-base
```

`--build-base` writes a minimal Ubuntu 24.04 `Containerfile` (`systemd` + `CMD ["/sbin/init"]`,
SHA-256-verified `mise` `v2026.11.9` with `node@26.8.1`, `python3`, `git`, `ripgrep`, `jq`, and
macOS `gid 20` `staff` group alignment), runs Apple's `container build -t local/sw-apple-base:24.04`
(override the tag with `--image <name:tag>`), registers `image = "local/sw-apple-base:24.04"` in
`~/.config/somewhere/config.toml`, and signals `swd` to reload. The resulting image passes all
Tier 0 workspace checks (`make eval-tier0`), including native Node 26 `.ts` type-stripping.

## Current base machine

- Machine: `dev-base`, created from `local/sw-dev-base:2026-09-24`, Ubuntu 24.04
  arm64, 6 CPUs, 4 GiB RAM. The image is built from [`guest/images/apple-base/Containerfile`](../../guest/images/apple-base/Containerfile).
- `homeMount=none`: the Mac home is **not** shared with the guest. Code and the local database
  live on the guest's persistent disk.
- `~/stack` contains the copied workspace repository layout; MIS, frontend, PostgreSQL and
  memcached run as systemd services. The image includes only Node 26 via mise, Java 8,
  21 and 25, Maven, PostgreSQL, SSH, and the pinned agent/development CLIs. It is not the full
  Somewhere provisioning profile. Java 25 (assessment-service, admissions-service) was
  installed into the running seed with SDKMAN on 2026-10-15; images from `2026-10-15` carry it.
- Agent and QA credential files were copied into the guest with private permissions. They
  must never be put into an OCI image, a database snapshot or this repository. Claude's
  copied credential file did not result in a working Claude login; Codex login did.
- The machine contains a copied local PostgreSQL database. It is independent of
  a separate runtime's database and does not need the VPN for local development.

Orchard can start/stop machines and show CPU, memory, network and disk usage. Use Somewhere
for ticket machines, services, logs and editor access:

```sh
sw machine list
sw machine wake int-9054
sw machine service int-9054 status
sw machine service dev-box logs api --lines 80
sw machine service dev-box restart web
sw machine open int-9054 --action terminal
sw machine proxy status
open http://int-9054.sw.localhost:30000/
```

`swd` serves each machine's web apps at `http://<machine>.sw.localhost:<port>/` (and the legacy
`http://<machine>.localhost:<port>/` alias), on the same
port as in the guest. It is the same web proxy on every provider; see
[browser links](operations.md#browser-links) for the URL shape, the routes file and what to do
for a machine provisioned before it.

| Service | Host URL | Guest port |
| --- | --- | --- |
| Web | `http://<machine>.sw.localhost:3000/` | 3000 |
| API | `http://<machine>.sw.localhost:8080/` | 8080 |

Apple machines have no `.sw.test` name, so the `.localhost` links are their only browser
links. Somewhere resolves the machine's current guest IP for each request.

On Apple container 1.4.1, a cold-boot test once failed with
`hostname(s) already exist: ["dev-base.machine."]` although the machine showed as
stopped. `container system stop` followed by `container system start` cleared the stale
runtime registration. The machine then booted with all services healthy.
Those system commands interrupt **all** Apple containers, including the builder, so check
for other running workloads before using this workaround.

Apple's optional `.test` DNS resolver was tested against the persistent machine: both the
machine name and backing container ID returned `NXDOMAIN`. Apple documents DNS naming for
ordinary containers, not this machine type. The unsuccessful `.test` resolver was removed;
the `.localhost` proxy avoids hard-coded DHCP addresses and repeated `/etc/hosts` edits.
The [Apple DNS setup](https://github.com/apple/container/blob/main/docs/tutorials/start-here.md#set-up-a-local-dns-domain-optional)
can be done with the CLI or Orchard for ordinary containers.

For Remote SSH, Somewhere uses `<machine>.sw-apple`, for example
`int-9054.sw-apple`, and opens `/home/dev/stack` or a repository below it.
`sw --backend apple machine ssh-config --write` installs the client block;
`~/.local/bin/somewhere machine ssh-proxy %h` resolves the current machine IP. The base uses
the same naming convention: `dev-base.sw-apple`. The guest SSH server uses
[`sshd.conf`](../../guest/images/apple-base/sshd.conf): public-key login only,
no root/password login, no agent forwarding or X11 forwarding. Start the machine first,
then use **Remote-SSH: Connect to Host** in VS Code or Cursor. SSH access does not share
the Mac filesystem; `homeMount` remains `none`.

## What “update the base” means here

There are four separate update streams:

| Layer | How to update | Effect on existing machines |
| --- | --- | --- |
| Apple `container` runtime/kernel | Update the installed runtime and its recommended kernel; verify against Apple's release notes. | Machine disks remain, but restart and regression-check them. |
| OCI machine image | Rebuild a versioned image from a reviewed Containerfile and newer Ubuntu/toolchain inputs. | **None automatically**: an existing persistent machine keeps its writable disk and original image layers. |
| Guest packages and tools | Reprovision or upgrade inside an existing machine. | Changes that machine only; validate services afterward. |
| application repositories and local DB | Fetch/check out the desired branches and refresh a sanitized local DB snapshot as separate operations. | Per-machine state; not part of the generic image. |

The canonical toolchain image is a **recipe**, separate from the populated base disk.
To refresh the toolchain, review
the Containerfile and pins, then build a new dated tag:

```sh
container image pull ubuntu:24.04
container build --progress auto -t local/sw-dev-base:YYYY-MM-DD guest/images/apple-base
container machine create --name dev-next --cpus 6 --memory 4G \
  --home-mount none local/sw-dev-base:YYYY-MM-DD
```

The image includes the shareable toolchain, not repositories, database contents or
credentials. Provision those separately, verify SSH, PostgreSQL, MIS and frontend, then
remove the superseded machine and image tag. `container image tag` and `container image
save` do not capture changes made to a persistent machine's writable disk. Do not delete
the only working machine before the replacement passes health checks.

An existing machine can receive targeted in-guest updates, but retagging or rebuilding the
base image will not upgrade it. When reproducibility matters, create a replacement machine
from the new versioned image and provision its own state.

Every successful provisioning run records what it used in the guest at
`~/.config/somewhere/provenance.json`: the backend, the configured base image, a content
digest of Somewhere's embedded provisioning bundle (Markdown excluded, since `sync-docs` refreshes
it in place), the branch, the Somewhere version and the time. `sw doctor` reads the stamp from
every running machine and reports it as `current`, `stale` with the reason (for example, a
base image tag that no longer matches `apple.image`), or `unstamped` for machines provisioned
before stamps existed. Stopped machines are not woken to check.

## Somewhere ticket machines

Somewhere stores versioned, stopped base disks under
`~/.local/share/somewhere/apple-seeds/dev-base/`. Each ticket gets an independent
writable APFS copy containing the repositories, database and dependency caches.
Creating or provisioning a ticket never starts the base.

The disk adapter is pinned to Apple container **1.4.1**. It registers a fresh machine
with `--no-boot`, verifies the pinned OCI image and ext4 disk attachment, then replaces
only that unbooted machine's disk. This uses the inspected private bundle format,
not an Apple clone API. An unverified runtime version is rejected. APFS cloning must
succeed; Somewhere does not fall back to copying the full sparse disk. `homeMount=none`
keeps each machine's code and PostgreSQL storage inside its own disk.

```sh
# Initial migration preserves the original base and stops it. Later refreshes
# use a temporary copy of the currently published disk.
sw machine refresh dev-base
# Without GitLab/VPN, use the base's cached default-branch refs explicitly.
sw machine refresh dev-base --offline
```

```sh
# While VPN/GitLab is unavailable, use explicitly cached refs from the clean base.
sw machine create int-9054 \
  --branch INT-9054 --seed dev-base --offline --output json

# Without --offline, Somewhere fetches fresh refs from GitLab; the base still supplies
# the independent local database and approved private local configuration.
sw machine create int-9054 \
  --branch INT-9054 --seed dev-base
```

A refresh is serialized under Somewhere's seed lock. It provisions a temporary machine
on default branches, checks repository cleanliness and application readiness, removes
temporary credentials, stops PostgreSQL and the applications, and shuts down the VM.
Only then does it publish a read-only disk generation and atomically replace `current`.
A failure before publication leaves the previous generation selected. Existing tickets keep their
own disks and data. Earlier generations are retained for recovery.

Published disks contain no copied agent, SSH client or AWS credentials. Each new VM
gets a fresh runtime identity and hostname. The sealed disk has an empty machine ID
and no SSH host keys; systemd assigns a new machine ID and generates host keys before
SSH listens. MIS, frontend and warm-up remain disabled in the template. Ticket
provisioning enables application startup after its builds and database check.

`--offline` applies to **private Git refs**, not public package registries. Somewhere
selects the ticket branch from the private copy, otherwise `master` then `main`, and
reports the selected branch, commit and `offline` source. Online provisioning fetches
current refs from GitLab. Dirty work and local commits are preserved rather than reset.
Reprovisioning uses the ticket's existing disk, even if no base VM is running.
`sw exec dev-base -- <command>` inspects a temporary private copy and discards
it afterwards. It never boots or modifies the published disk.

For editor access, run `sw --backend apple machine ssh-config --write` after installing Somewhere.
The links need no install step: `swd` serves them.
`sw machine open int-9054 frontends/frontend --action copy` produces a Remote-SSH target;
`sw exec int-9054 -- <command>` runs in the guest. Orchard remains useful for resource
graphs. `sw machine list`, `sw fleet --local`, and the dashboard include both local
Mac providers and identify the provider on each machine.

The proxy needs macOS Local Network access for `swd`, which macOS grants per code
signature. An ad-hoc signed build (the default) is a new identity on every update, so links
can stop loading with "no route to host" after an update while shell commands still reach the
guest. The readiness step `web-proxy` (`sw readiness daemon`) then warns that the proxy
could not reach the machine. Allow `swd` under System Settings > Privacy & Security > Local
Network, then restart it with `launchctl kickstart -k gui/$(id -u)/dev.fairlycertain.somewhere.swd`. To
keep the permission across updates, build releases with `SOMEWHERE_CODESIGN_IDENTITY` set to a
codesigning identity (`security find-identity -v -p codesigning`).

Builds before the web proxy moved into `swd` ran it as the LaunchAgent
`dev.fairlycertain.somewhere.apple-proxy`. `sw machine proxy install` and `sw machine proxy uninstall`
now only remove that old agent.

The default Apple profile starts only PostgreSQL, memcached, MIS and frontend. A ticket
can install an additional Linux service inside its own guest and control it explicitly,
for example `sw machine service int-9054 start unit:redis.service`; `status`, `logs`,
`stop` and `restart` accept the same form. Somewhere does not install or enable that unit on
other tickets. Use guest `systemctl enable` only if it should return after machine wake.

The web proxy runs inside `swd`. Check the active build with `sw version`, the provider
and machines with `sw doctor`, and the proxy with `sw machine proxy status` and the
`web-proxy` step of `sw readiness daemon`.
The original base stays stopped after migration. For a new ticket, run
`sw machine create <name> --branch INT-xxxx` after publishing a base disk with
`sw machine refresh dev-base`; the base does not need to run.

## Cache policy

Keep `homeMount=none`. Apple container 1.4.1 supports only a whole-home mount for a
persistent machine, not a selective host-directory bind mount. Do not switch to
`homeMount=ro` or `rw` merely to expose the Mac's caches: that would expose the whole Mac
home and shadow this machine's private Linux home. Ordinary `container run` has selective
mounts, but the machine CLI does not.

Ticket disk copies include the Linux Maven and Gradle caches, wrapper distributions
and frontend dependencies. Branch-specific builds run in the private ticket machine.
A Mac package store is not a substitute for these Linux dependencies.

The online ticket was re-provisioned idempotently and survived a stop/wake cycle; its
MIS and frontend recovered through the stable proxy. The release gate is
`make pre-push`. Keep existing Apple machines untouched when
cleaning up a disposable ticket.
