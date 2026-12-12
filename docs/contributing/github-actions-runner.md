# GitHub Actions runners

The Blacksmith GitHub App supplies the runners for this repository. The labels in
[the actionlint configuration](../../.github/actionlint.yaml) cover Ubuntu 24.04
on x86-64 and ARM64, and macOS 15 on Apple silicon. The release matrix builds
and checks each archive on its own architecture. Linux ARM64 builds the static
guest agent for `aarch64-unknown-linux-musl`.

## CI workload

Use **Actions → Somewhere CI → Run workflow → Quick** to check the private
module download, Go formatting, vet, selected tests and CLI smoke tests.
Full CI also runs the Mac signing check. A release tag starts the full checks.
Ordinary pushes to main run the CBOM workflow. For release configuration see
[Releasing Somewhere](releases.md).

Hosted jobs start from a clean image. Keep tool installation in the workflows.
In particular, x86-64 Linux development builds use mold. The scorecard uses the
standard Linux limits. The former workstation's CPU quota does not apply.

## Credentials and recovery

- Store the private half of a read-only deploy key for `somewhere-net` in
  `SOMEWHERE_NET_READ_KEY`. Only the dependency download step receives it.
  The step pins GitHub's SSH host key, uses the version and checksum in
  `runtime/go.mod` and `runtime/go.sum`, and removes the temporary key on exit.
- On a release or full CI run, the Mac imports the signing certificate into a
  temporary keychain for signing and deletes the keychain afterwards.
- If a job stays queued, check the app's repository access, the label and the
  organisation's runner allowance. Inspect the runner name in the job log.
  Local runner services can stay registered for recovery. Jobs will only use
  them after an explicit workflow change.
