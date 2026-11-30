# Guest diagnostic tools

New provisioning installs these tools for plain `sw exec`, login shells and
subprocesses. System Python 3 remains the provisioning interpreter. Use uv for
isolated Python environments and requested Python versions.

| Tool | Pin or observed Ubuntu version | Purpose and location |
| --- | --- | --- |
| uv | 0.13.5 | Python environments/version management. `~/.local/bin/uv` |
| Ruff | 0.17.2 | Python checks. uv tool environment, `~/.local/bin/ruff` |
| Pyright | 1.1.414 | Python type checks. user npm prefix, `~/.local/bin/pyright` |
| strace | Ubuntu package, observed 6.8 | System call tracing. `/usr/bin/strace` |
| sysstat | Ubuntu package, observed 12.6.1 | Process and I/O samples. `/usr/bin/pidstat` and `/usr/bin/iostat` |
| Mike Farah's yq | 4.54.1 | YAML inspection. `~/.local/bin/yq` |
| async-profiler | 4.6 | JVM profiles. `~/.local/bin/asprof` links into `~/.local/share/somewhere/tools` |

The uv, yq and profiler downloads use pinned SHA-256 digests for amd64 and arm64.
Ruff uses uv's package-index hash checks. npm verifies Pyright's package integrity.
Pins come from the projects' release metadata:
[uv](https://github.com/astral-sh/uv/releases/tag/0.13.5),
[Ruff](https://github.com/astral-sh/ruff/releases/tag/0.17.2),
[Pyright](https://github.com/microsoft/pyright/releases/tag/1.1.414),
[yq](https://github.com/mikefarah/yq/releases/tag/v4.54.1) and
[async-profiler](https://github.com/async-profiler/async-profiler/releases/tag/v4.6).

`sw stack facts` records paths in both process environments and observed
versions. It also records Java, jcmd, jstack and JFR paths beside each declared
service JDK. `sw stack doctor` reports missing tools and tools absent from
plain execution. Java 11 and 17 join Java 25 in the additional provisioning JDKs.
The Apple image source carries the same JDK pins. Apple image changes still need a build and publication.

On Incus, commands use the guest account's actual primary and supplementary
groups. The seed's `dev` account has primary group 1001 while Docker has 1000.
The former numeric-group launcher prevented attachment to native JVMs. Resolving
the account groups fixed jcmd, jstack, JFR and async-profiler without changing
the guest's ptrace policy. Numeric UID/GID settings still govern copied files.

## Validation

The embedded installer ran successfully on `sw-documents-validation`, job
`20261023T081944Z-2d8f9b`. Facts and doctor reported every requested tool available
from plain execution and a login shell. Job `20261023T083330Z-db4ee4` checked an
isolated uv environment, Ruff/Pyright, YAML reads, strace and sysstat samples.
It attached matching JDK tools to the actual Java 11 Discovery and Java 25 API
services, plus a fabricated Java 17 process. All three produced readable JFR
recordings. async-profiler also produced a readable wall-clock JFR recording.
Private traces and recordings remain under the guest validation directory.

Initial smoke runs exposed the Incus group mismatch, then an existing temporary
venv that the harness tried to recreate. The harness now reuses its own venv. No account, application database or permission policy was reset.

I built the verified `ff9b04e` checkpoint in a clean worktree and installed it on
Linux as `dev-20261023T084831Z-ff9b04e`. Full provisioning then passed on the
documents VM in 4m1s with matching host/guest commits and the inherited database.
Job `20261023T085414Z-58cfce` repeated all diagnostic smokes, Eureka/API requests,
retained document workflows and actual frontend clients successfully.

Full provisioning installs the active host companion. That step replaces a canary copied with `machine sync-cli --from`. An initial run used the older
installed companion, so I installed the verified checkpoint before repeating that check. Final host installations use the selected-service release built from a clean checkout; the final rollout response records both verified host versions.

The base audit found 54 repositories clean on default branches. The authorised
normal base refresh completed in 16m13s with the database inherited, not refreshed.
It created `ready-20261023-091251`, retained `ready-20261015-165844` and rotated
`ready-20261015-161101`. The normal workflow removed temporary credentials.
The fresh `sw-selected-validation` clone completed normal Somewhere creation in
5m0s with an inherited database and matching `ff9b04e` companion. Every requested
tool appeared in its facts and passed the doctor's plain/login checks. Job
`20261023T092450Z-a90337` passed the full smoke suite, including matching JDK
11/17/25 recordings and async-profiler, on that fresh clone.

The full repository gate passed in `pre-push-diagnostics-identity.log`.
Documentation, spelling, shell and lint checks also passed.
