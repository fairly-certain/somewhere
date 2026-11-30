# Host artefact cache

The host keeps every file that guest provisioning downloads by a pinned SHA-256 in
`clients/cli/pkg/assets/provision/guest/toolchains.json`: SDKMAN and its native CLI, the five JDKs,
Maven, mise, the five Node releases, and the shell and agent tools. Guests read these files from the
host over the Somewhere bridge and use the internet only for a file the host cannot serve. A base build
that fails therefore does not download the files again on the next attempt. The measurements are in
Rethinking base construction.

## What the host keeps

| Item | Value |
| --- | --- |
| Store | `~/.local/share/somewhere/artifacts/sha256/<digest>`, one read-only file per pinned digest |
| Contents | Only pins: each file comes from its pinned URL and is stored only when its bytes hash to the pin |
| Architectures | The host's own (amd64 here) and the architecture-independent files; `--all-architectures` adds the other |
| Not kept | npm packages, the Playwright browser, apt packages and container images (see [what still uses the internet](#what-still-uses-the-internet)) |
| States | `absent`, `present`, `corrupt` (a status with `--verify`); a fetch ends each pin `present`, `fetched`, `refused` or `failed` |

```sh
sw host artifacts fetch            # download what is absent or corrupt; verify before storing
sw host artifacts status           # each pin's state and size; no network
sw host artifacts status --verify  # also hash every stored file
```

A fetch hashes each stored file and skips it when it matches. It downloads four files at a time and
retries a network failure twice. When a URL serves bytes with a different digest, the fetch refuses
the file, names the pin and both digests, stores nothing, and continues with the other pins. The
command fails when any pin was refused or failed, and running it again downloads only those. A pin
removed from `toolchains.json` stays on disk, and `status` counts it as a stored file no pin names.

## Serve to guests

```sh
sw host artifacts serve           # write and start sw-artifact-cache.service
sw host artifacts serve --remove  # stop and remove it; the store stays
```

The unit runs `swd --serve-artifacts`, an HTTP server inside the daemon binary, as a systemd user
service. It runs the build symlink `~/.local/bin/swd`, so it runs each new build after a restart:

- It listens on `firecracker.host_address` (172.31.240.1 today) port 9419 only, so it is not reachable
  from the LAN. It restarts every 15 seconds until the bridge exists.
- It answers `GET /sha256/<64 lowercase hex digits>` with the stored file and nothing else. Other
  methods get 405. Other paths, a query, an absent digest or a link in the store get 404.
- Each request is admitted only from an address on the bridge address's /24, as the mirror's
  access hook does; any other client gets 403. The runtime's own firewall already
  accepts guest traffic to the host from that subnet; nothing else is opened.
- It logs one line per request to the journal: client, path, status, bytes and time.

Check it from a guest with
`curl -so /dev/null -w '%{http_code}\n' http://host.sw.internal:9419/sha256/<digest>`.

The unit outlives the build that wrote it. The daemon's `host services` readiness step
(`sw readiness daemon`) renders it again from its own settings and does not hold when it
differs, for example a unit that runs a removed command or one release's `swd`. Its fix is
`sw host artifacts serve`. When the step stops holding, the `readiness-failed`
notification alerts once in the notifications View, so the dashboard and a following client
see it without a person reading the checklist.

## Guest contract

`pin_fetch` in `pinned.sh` is the only reader:

1. **URL.** A pinned file is `http://<SOMEWHERE_HOST_ALIAS>:9419/sha256/<digest>`. A ticket guest's alias is
   `host.sw.internal`; the public builder's is the bridge address. `SOMEWHERE_ARTIFACT_CACHE` names another
   base URL, and `off` turns the cache off. A guest without a host alias does not use the cache.
2. **The digest decides.** The guest checks the cached file against the pin exactly as it checks a
   download. A file with another digest is deleted.
3. **Fall back on any failure.** An absent file, other bytes, a timeout or no answer sends the guest to
   the pinned URL. When the cache does not answer at all (curl exit 6, 7 or 28), the rest of the run
   skips it. A missing cache never fails provisioning.
4. **Logged.** Each file's line in the provisioning log names its source: `host artefact cache` or the
   pinned URL.

The public builder needs no new admission. Its provisioning recipe is in the plan's digest, the cache
URL is the builder's own host alias, and the cache cannot change what the builder installs, because the
pins sit in the same recipe.

## What still uses the internet

| Download | Why it is not cached | What a cache would need |
| --- | --- | --- |
| `npm install -g <name>@<version>` (pnpm, yarn, ast-grep, codex, opencode, pi, omp, agent-browser, the Playwright MCP) | npm fetches through its own client by name and version; `toolchains.json` holds no tarball digest | An npm registry mirror on the bridge (for example Verdaccio) and `npm_config_registry` pointed at it, or tarball pins with their `integrity` |
| Playwright Chromium (`playwright install chromium`) | Playwright downloads by revision path from its CDN; the frontend lockfile pins the version, not a digest | `PLAYWRIGHT_DOWNLOAD_HOST` pointed at a server with Playwright's `builds/chromium/<revision>/` layout, and a digest per revision |
| apt packages, the frontend's `pnpm install`, Gradle and Maven dependencies, container images | Each has its own client and source | A package proxy each: apt-cacher-ng, a pnpm store or registry mirror, ProGet already, a registry mirror |
