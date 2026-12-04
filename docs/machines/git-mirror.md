# Host Git mirrors

The host keeps a bare Git mirror of every repository in the provisioning manifest
(`clients/cli/pkg/assets/provision/guest/repos.txt`). Base construction pins commits from the mirrors
instead of fetching history from GitLab, and its builder and guests clone and fetch from them on the
Somewhere bridge instead of over the SOCKS gateway. The design and its measurements are in
Rethinking base construction
and step 5.

## What the host keeps

| Item | Value |
| --- | --- |
| Mirrors | `~/.local/share/somewhere/mirrors/<GitLab path>.git`, one per manifest entry |
| Refs | `refs/heads/*` and `refs/tags/*` as GitLab had them at the last refresh; `HEAD` names GitLab's default branch |
| Not kept | GitLab's `refs/merge-requests/*`, Git LFS objects, credentials, hooks |
| Records | `~/.local/share/somewhere/mirror-records/<GitLab path>.json`: state, default branch and head, every branch head, last fetch and last attempt |
| States | `absent`, `cloning`, `current`, `stale` (no fetch for an hour), `failed` (the last attempt failed; the last fetched refs stay served) |

The mirrors are created as `git clone --mirror` would create them, with the refspecs narrowed to
branches and tags, and refreshed with `git fetch --prune` through the host's own SSH setup and
route to GitLab. A refresh runs six repositories at a time.

## Refresh

swd runs `gitlab.mirror.refresh.v1` every 15 minutes and folds one row per repository into
the `mirrors` View. Set `machines.mirror_refresh` to change the interval, or to `0` to stop the
schedule; swd reads it when it starts. Ask for a refresh early through the capability, or at
the host:

```sh
sw admin mcp call gitlab.mirror.refresh.v1 '{}'  # clone absent mirrors, fetch the others, name what moved
sw host mirror status                            # each mirror's state, default head and last fetch; no network
```

A refresh in which one repository fails reports that repository as `failed` and continues with
the others. `sw-machined host runtime prepare-base-inputs --gitlab` and a seed base refresh refresh
the mirrors themselves before they freeze commits, so they never pin from a stale mirror.

## Serve to guests

```sh
sw host mirror serve           # write and start sw-git-mirror.service
sw host mirror serve --remove  # stop and remove it; the mirrors stay
```

The unit runs `git daemon --export-all --base-path=<mirrors>` as a systemd user service:

- It listens on `firecracker.host_address` (172.31.240.1 today) port 9418 only, so it is not
  reachable from the LAN. It restarts every 15 seconds until the bridge exists.
- `receive-pack` and `upload-archive` are disabled and cannot be enabled per repository.
- Its access hook, the script `~/.local/share/somewhere/mirror-admit.sh`, refuses every
  request that is not `upload-pack` from an address on the bridge address's /24. The runtime's own firewall already accepts guest
  traffic to the host from that subnet; nothing else is opened.

Check it from a guest with `git ls-remote git://host.sw.internal/development/libraries/common.git HEAD`.

A refusing hook leaves the unit active while `git daemon` turns every guest away, so the daemon's
`host services` readiness step (`sw readiness daemon`) checks that the unit and the hook are the
ones this build writes. Its fix is `sw host mirror serve`. When the step stops holding, the `readiness-failed`
notification alerts once in the notifications View, so the dashboard and a following client
see it without a person reading the checklist.

## Guest contract

This is the interface guest provisioning (`provision.sh`, base and ticket phases) relies on.

1. **URL.** A repository's mirror is `git://host.sw.internal/<GitLab path>.git`, where
   `<GitLab path>` is the second column of `repos.txt`. For example, `backends/example-service` is
   `git://host.sw.internal/development/services/example-service.git`. `host.sw.internal` is
   the guest's `SOMEWHERE_HOST_ALIAS`; on Firecracker the runtime's DNS also answers
   `host.sw.test`. `SOMEWHERE_GIT_MIRROR=off` in the guest's environment turns the mirror off
   and every fetch goes to GitLab, as before.
2. **Read-only, public history.** The mirror serves fetches and clones only. It holds the
   branches and tags any guest with GitLab access can already read, and nothing private. Pushes
   always go to GitLab: `origin` stays the GitLab SSH URL in every checkout.
3. **Up to one refresh behind.** The mirror may lag GitLab by up to the refresh interval, 15
   minutes by default. Treat it as a cache of GitLab, never as the source of truth for a tip.
4. **Fall back to GitLab.** Fetch from GitLab whenever the mirror cannot answer: the bridge or
   the service is down, the repository is absent, the ref is absent (a ticket branch pushed
   seconds ago), or the mirror's tip is older than the commit GitLab advertises. A missing
   mirror never fails provisioning.
5. **Never prune from the mirror.** A mirror fetch never deletes a guest's refs, because the
   mirror may lag GitLab.

The recipe that meets the contract, per repository:

```sh
mirror="git://${SOMEWHERE_HOST_ALIAS:-host.sw.internal}/${gitlab_path}.git"
origin="ssh://git@ssh.git.corp.example:2222/${gitlab_path}.git"

# Probe once per provisioning run; fall back to GitLab for everything if this fails.
timeout 10 git ls-remote "$mirror" HEAD >/dev/null 2>&1 && use_mirror=1

# New checkout: clone from the mirror, then point origin at GitLab.
git clone --no-checkout "$mirror" "$dir" && git -C "$dir" remote set-url origin "$origin"

# Existing checkout: bring the default branch from the mirror, then the ticket branch
# if the mirror has it. A ref the mirror lacks fails its own fetch only.
git -C "$dir" fetch --no-tags "$mirror" "+refs/heads/$default:refs/remotes/origin/$default"
git -C "$dir" fetch --no-tags "$mirror" "+refs/heads/$branch:refs/remotes/origin/$branch" || true

# The ticket branch: GitLab decides. Fetch from GitLab unless the mirror brought its tip.
want="$(git -C "$dir" ls-remote origin "refs/heads/$branch" | cut -f1)"
[ -z "$want" ] || [ "$want" = "$(git -C "$dir" rev-parse -q --verify "refs/remotes/origin/$branch")" ] \
  || git -C "$dir" fetch origin "+refs/heads/$branch:refs/remotes/origin/$branch"
```

The last step costs one SSH round trip to GitLab and transfers only the
commits the mirror lacks. It compares refs, not objects: in a blobless clone
`git cat-file -e` on a missing commit fetches it from the promisor on demand.

### Blobless base checkouts

A base built with mirror delivery (the default, see
[base inputs](../runtime/bases/base-inputs.md#delivery-mirror-or-bundles)) holds
blobless partial clones: full commit and tree history, blobs only for the
checked-out tree. In the base image, each checkout starts with a second remote,
`mirror` (`git://<host alias>/<GitLab path>.git`), configured as its promisor so
ticket provisioning can fetch fork-point blobs over the host bridge while the
mirror is reachable (passing `-c remote.origin.promisor=false` during the ticket
checkout and merge so `origin` is not queried ahead of the mirror).

Once the ticket phase finishes checkout and merge (or before checkout when the
mirror is unreachable), `provision.sh` switches each blobless checkout to an
origin-only promisor configuration: `extensions.partialclone = origin`,
`remote.origin.promisor = true`, `remote.origin.partialclonefilter = blob:none`,
and `remote.mirror.promisor = false` (unsetting
`remote.mirror.partialclonefilter`). Already-migrated checkouts with
`remote.mirror.promisor = false` are left untouched. After provisioning,
day-to-day guest Git commands (`git fetch`, `git log -p`, `git merge`,
`git commit`, `git push`) fetch missing blobs lazily from `origin` (GitLab)
without contacting the host mirror or requiring manual `-c` flags.
