# GitHub Actions runners

This repository uses two runner planes configured in
[the actionlint configuration](../../.github/actionlint.yaml):

- **Everyday CI plane:**
  - **Coreload** runs public Linux x86-64 CI jobs (`coreload-lite-4vcpu-8gb`,
    `coreload-lite-16vcpu-32gb`, `coreload-fast-2core-4thread-8gb`,
    `coreload-fast-4core-4thread-16gb`).
  - **Groundbox** runs unsigned macOS 26 Apple silicon CI jobs (`groundbox-macos`).
- **Trusted Release & Signing plane:**
  - **Avrea** runs canary, release, and promote workflows plus macOS jobs that
    require Apple Developer ID signing certificates or `SOMEWHERE_NET_READ_KEY`
    (`avrea-ubuntu-24.04-2-vcpu`, `avrea-ubuntu-24.04-8-vcpu`,
    `avrea-ubuntu-24.04-arm-8-vcpu-16gb`, `avrea-macos-26-8-vcpu`).

The release matrix builds and checks each archive on its own architecture.
Linux ARM64 builds the static guest agent for `aarch64-unknown-linux-musl`.

## CI workload

Use **Actions → Somewhere CI → Run workflow → Quick** to check the private
module download, Go formatting, vet, selected tests and CLI smoke tests.
Full CI also runs the Mac signing check on Avrea. A release tag starts the full
checks. Ordinary pushes to main run the CBOM workflow on Coreload. For release
configuration see [Releasing Somewhere](releases.md).

Hosted jobs start from a clean image. Keep tool installation in the workflows.
In particular, x86-64 Linux development builds use mold. The scorecard uses the
standard Linux limits. The former workstation's CPU quota does not apply.

## Credentials and recovery

- Store the private half of a read-only deploy key for `somewhere-net` in
  `SOMEWHERE_NET_READ_KEY`. Only the dependency download step receives it.
  The step pins GitHub's SSH host key, uses the version and checksum in
  `runtime/go.mod` and `runtime/go.sum`, and removes the temporary key on exit.
- On a release, canary, or full CI run, the Avrea macOS runner imports the
  signing certificate into a temporary keychain for signing and deletes the
  keychain afterwards.
- If a job stays queued, check the provider app's repository access, the label
  and the organisation's runner allowance. Inspect the runner name in the job
  log. Local runner services can stay registered for recovery. Jobs will only
  use them after an explicit workflow change.
