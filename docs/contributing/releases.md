# Releasing Somewhere

Somewhere builds, signs, and publishes releases through three GitHub Actions workflows across the `canary`, `beta`, and `stable` channels.

## Prerequisites

- **Self-hosted runners online:** the Linux (`amd64`) and macOS (`arm64`, which also cross-compiles and verifies `linux/arm64` in an Apple container) runners must be awake and connected, with the Mac login keychain unlocked ([runners](github-actions-runner.md)).
- **Release manifest signing secret:** `SOMEWHERE_RELEASE_SIGNING_KEY` must be configured in repository secrets so `release-manifest.json` can be signed with `ssh-keygen -Y sign` in the `sw-release` namespace.
- **macOS executable signing variable:** `SOMEWHERE_CODESIGN_IDENTITY` must be configured in repository variables (`dev.fairlycertain.somewhere.<binary>`).
Build and sign desktop releases in [Somewhere Desktop](https://github.com/fairly-certain/somewhere-desktop).

## Channels and workflows

| Workflow | Channel | Trigger | Tag format | Notes |
| --- | --- | --- | --- | --- |
| [Canary workflow](../../.github/workflows/somewhere-canary.yml) | `canary` | Nightly at 02:23 UTC on the default branch, or manual | `vX.Y.Z-canary.<run>.<sha>` | Full build and manifest signing |
| [Promote workflow](../../.github/workflows/somewhere-promote.yml) | `beta`, `stable` | Manual `workflow_dispatch` | `vX.Y.Z-beta.<n>` or `vX.Y.Z` | Zero-rebuild promotion from a verified release |
| [Release workflow](../../.github/workflows/somewhere-release.yml) | `stable` | Push tag `vX.Y.Z`, or manual on tag ref | `vX.Y.Z` | Direct full rebuild from tagged commit |

## Standard release flow (canary to beta to stable)

Prefer building once on `canary` and promoting verified archives through `beta` and `stable` with the promote workflow.

1. **Publish or trigger a canary build** from `main`:

   ```bash
   gh workflow run somewhere-canary.yml --ref main
   ```

   Watch the run finish with `gh run list --workflow somewhere-canary.yml --limit 5`.

2. **Promote canary to beta:**

   ```bash
   gh workflow run somewhere-promote.yml \
     -f source_tag=v0.1.0-canary.42.abc123def \
     -f target_channel=beta \
     -f target_version=v0.1.0-beta.1
   ```

3. **Promote beta (or a verified canary) to stable:**

   ```bash
   gh workflow run somewhere-promote.yml \
     -f source_tag=v0.1.0-beta.1 \
     -f target_channel=stable \
     -f target_version=v0.1.0
   ```

## Direct stable tag release

To rebuild `stable` directly from a commit without promoting a canary or beta release, push a semantic version tag matching `vX.Y.Z`:

```bash
git tag -a v0.1.0 -m "Release v0.1.0"
git push origin v0.1.0
```

To re-run an existing release tag without deleting and re-pushing the tag:

```bash
gh workflow run somewhere-release.yml --ref v0.1.0
```

## Updating hosts and fleet rollout

On an individual host:

```bash
sw update --check --channel stable
sw update --channel stable
# Optional modes: --stage-only, --wait-for-drain, --if-idle, --apply-daemon
# Run only when sw update reports a changed root-owned helper:
sudo sw update finalize-privileged
```

For multi-host fleet rollouts across canary host, gateways, hosts/bundles, sandboxes, and clients, trigger convergence (`fleet.converge.v1`) from the Web UI or Desktop app Updates view.

With `updates.experimental_convergence` and `updates.live_convergence` both on, the coordinating daemon only stages its own release inside the rollout (`sw update --stage-only --expect-manifest-digest`), checks the staged manifest's canonical digest and channel, and records a checkpoint in `~/.local/state/somewhere/convergence/activations.json`. Once every wave succeeds, it launches `sw update --staged <dir> --expect-manifest-digest <digest> --wait-for-drain --apply-daemon` detached (its own systemd user unit, or its own session), after the Operation returns, so `swd` never restarts itself mid-rollout. A halted rollout discards the checkpoint. Peers are sent `host.upgrade.v1` as the person who started the rollout, and count only when they answer with `executor: "live"` and the pinned digest. Targets deferred with `defer_offline` are kept in `deferred.json` beside it and replayed, after a quarantine check, when their peer answers again.

## Verification

Check that the release workflow succeeded and published all required manifests and signatures:

```bash
gh run list --workflow somewhere-canary.yml --limit 5
gh release view v0.1.0 --json isDraft,isPrerelease,assets --jq '.assets[].name'
```

Confirm that `release-manifest.json`, `release-manifest.sig`, `channel-<channel>.json`, and the expected platform `.tar.gz` archives are present, and verify client discovery with:

```bash
sw update --check --channel canary
```

## Qualify the Epoch-0 public tree

Run `make public-hygiene` in the standalone checkout. It reads tracked working-tree files and reports the path, line where available, and class of finding. In the single-commit release checkout, run `make secret-scan rust-deny compat-check` and the initial pre-push gate against the empty Git tree. Record the clean Ubuntu and Apple Silicon onboarding results before publishing.

Epoch 0 uses a dedicated Ed25519 key for `release@fairlycertain.dev`. Its OpenSSH fingerprint is `SHA256:LXBA1DsGnAa2woGHlYWwaFYlcQ+Tzu2r8aBE4DNu97k`. The gate checks this fingerprint and the `sw-release` namespace in both the updater and the bootstrap installer. Signing requires the matching private key in the release workflow’s `SOMEWHERE_RELEASE_SIGNING_KEY` secret.

Review new captures against their source before adding them. The public fixtures use example accounts, hosts and network addresses. Public reports use aliases for captured identifiers and retain the recorded measurements. Author attribution and the release signing identity have distinct roles. Regenerate the Epoch-0 SQL through `make rust-store-fixture CUT=epoch-0` from scenario S16. Keep sealed historical cuts in the private archive.
