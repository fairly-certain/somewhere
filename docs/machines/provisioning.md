# Guest provisioning phases

A Firecracker guest is provisioned by `provision.sh` in the provisioning bundle
(`clients/cli/pkg/assets/provision/guest/`). The script takes its phase explicitly and refuses any other
argument. The phases split what a base holds from what a ticket adds, so a ticket clone does not
re-provision a base.

| Phase | Who runs it | What it does |
| --- | --- | --- |
| `provision.sh base` | The public base builder (`sw-machined host runtime provision-public-base-build`) | A check that the image holds every apt package, pinned JDKs, Maven, Node, pnpm, yarn and bun, agents and tools, the shell, the 54 repositories at default heads, build caches, the frontend dependency install, Playwright Chromium, the MCP servers, PostgreSQL 16, the pinned container images, the slice when the database mode asks for it, and a record of each repository's head in `~/.local/state/somewhere/base-heads` |
| `provision.sh ticket BRANCH` | The `services` stage of `sw machine create` and `sw machine provision` | Machine settings (`machine.env`, shell startup files, network routing), Git identity, agent configuration and skills, GitLab login, the ticket branch in each repository, Docker enabled with its Compose plugin, Mailpit's container, `sw db migrate` only when MIS moved from its base head or the data is refreshed, and the stack boot unit |
| `provision.sh repair [BRANCH]` | `sw machine provision <machine> --repair` | The base phase's installs, each of which does nothing when its pin is already installed, then the ticket phase. Use it for a ticket whose base lacks something. It does not move default heads or reload data. |

`SOMEWHERE_PROVISION_DRY_RUN=1 bash provision.sh <phase>` prints the phase's steps and exits before changing
anything. The provisioning log of the last run, its phase, its current step and its failures are under
`~/.local/state/somewhere/provision/` in the guest.

The Firecracker provider passes the phase to the CLI as `sw-machined host runtime lifecycle run services --phase
ticket` (or `repair`) and `run base --phase base`. The CLI derives the same phase from the request and
refuses a disagreement before the stage runs.

## Apt packages from the bootstrap image

The [bootstrap image](../../clients/cli/pkg/assets/runtime/image/README.md) installs every apt package a
guest needs from its dated archive: the OS and service packages, the Compose plugin, the developer
packages (`build-essential`, `ripgrep`, `fd-find`, `neovim`, `gh`, `glab` and the rest), `adb`, `strace`,
`sysstat` and the system libraries Playwright's Chromium needs. The base phase therefore makes no request
to the archive.

The `system` step checks each package in `GUEST_APT_PACKAGES` with `dpkg-query`. The `agents` step
checks `adb`, and the `playwright` step checks the packages that `install-deps --dry-run chromium` names
for the frontend's Playwright release. Only when the image lacks a package does the step refresh the apt
lists, download the missing packages and record a warning that names them. A missing package from the
`system` step that does not install fails the step. Such a warning means the image is older than the
provisioning bundle: rebuild and import the image.

The ticket phase's `containers` step enables Docker, which the image leaves disabled so that a builder's
container stores stay empty for the seal. It installs the Compose plugin the same way when a clone of an
older base lacks it. `TestGuestAptPackagesAreInstalledByTheImage` keeps the package list and the image's
`configure.sh` in step.

## Pins

`toolchains.json` beside the script declares every download and package version the script installs:

- SDKMAN, mise, the JDKs, Node, Maven, starship, atuin, bun, Claude Code, herdr, maestro, oh-my-zsh,
  zsh-syntax-highlighting and the PostgreSQL apt key, each by URL and SHA-256, per architecture where the
  file differs.
- The exact npm versions of pnpm, yarn, ast-grep, codex, opencode, pi, omp and the Playwright MCP.
- The digests of the container images a base bakes.

`pinned.sh` checks each digest before it unpacks anything. It asks the
[host artefact cache](artifact-cache.md) for each pinned file first and uses the pinned URL when the cache
cannot serve it; the log names the source of each file. It records what it installed under
`~/.local/share/somewhere/pins`, so a second run does nothing. The `toolchain.*` configuration keys still
choose which Java and Node pins apply, and a selection without a pin fails the step. `toolchain.corepack`,
`toolchain.mis_assets_yarn`, `toolchain.agent_browser` and `toolchain.chrome_devtools_mcp` keep their exact
versions in configuration, because the host uses them too. The installed `toolchains.json` and the pin
records are part of the toolchain digest that base refreshes use to decide which builds to rerun.

To change a pin, edit `toolchains.json` with the new URL and its SHA-256 for each architecture.
`TestToolchainPinsAreDigestChecked` and `TestDefaultToolchainSelectionsArePinned` in
`clients/cli/pkg/assets` check the file. `TestProvisioningHasNoMovingInstallers` refuses a `curl | bash`
installer or an `@latest` tag in any guest script. Claude Code's auto-updater is off in guests
(`DISABLE_AUTOUPDATER=1` in `~/.stackrc`), so every ticket of a base runs the same release.

## Repositories from the host mirror

Guest provisioning follows the [host Git mirror](git-mirror.md) contract. The mirror base URL is
`git://<SOMEWHERE_HOST_ALIAS>` unless `gitlab.mirror_url` (`SOMEWHERE_GIT_MIRROR`) names another one, and `off` turns
it off. The script probes the mirror once. For each repository the ticket phase then:

1. Fetches the default branch from `<mirror>/<GitLab path>.git` into `origin/master` or `origin/main`.
2. Fetches the ticket branch from the mirror, when the mirror has it.
3. Asks GitLab for the ticket branch's tip and fetches from GitLab only when that commit is missing. The
   mirror can lag GitLab by up to one refresh.

The checkout's origin stays GitLab, and nothing is pruned from the mirror. A repository the base lacks is
cloned from the mirror. Without a reachable mirror, every fetch goes to GitLab as before. The provisioning
log names the source of each repository: `mirror`, `mirror+gitlab` or `gitlab`.

## The QA slice from the host cache

`sw db slice` runs on the host. It returns the newest cached slice under
`~/.local/state/somewhere/db-slice/<tenant>-<since>-<date>.dump`, with its fetch receipt beside it, while
the slice is younger than `database.slice_max_age` (one day by default). Otherwise it fetches a new one: a
throwaway PostgreSQL 16 container, pinned by digest, takes QA's schema and the tenant's rows through the
same fetch a guest runs, and its own `pg_dump` writes the archive. The cache keeps the newest three dumps
of each tenant and window. `--refresh` fetches even when a fresh slice is cached. The QA password comes
from the environment or from the host's private `secrets.env` and `.env`.

When provisioning replaces a guest's database (`--refresh-db`), the host gets a slice this way over the
guest's own QA route. It pushes the dump and receipt to `~/.cache/somewhere/db-slice/` in the guest and
names the dump in `SOMEWHERE_DB_SLICE_DUMP`. `local-db.sh` then runs `sw db restore`, which needs no QA
credential and opens no QA connection. If the host cannot produce a slice, or the restore fails, the guest
fetches from QA as before.

## Container images in the base

The base phase pulls the images in `toolchains.json` that are not already present: PostgreSQL 15,
MySQL 8, LocalStack and its socat relay into Docker, and Mailpit and optional local services into rootful Podman. A
ticket's first `sw stack up` then pulls nothing. `stack.ContainerImages()` is the same list, and a test
keeps the two equal and every image pinned by digest.

The public builder still runs with `SOMEWHERE_BASE_CONTAINER_IMAGES=skip`. The runtime's sealing policy
`empty-container-stores-v2` (`runtime/internal/machined`) refuses any content in `/var/lib/docker` or
`/var/lib/containers`. That builder therefore stays without images until the runtime accepts an allow-list
of these digests. Mailpit and optional local services pull their image on first use when the base lacks it.
