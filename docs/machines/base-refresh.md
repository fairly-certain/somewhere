# Refreshing an imported Linux base

Run these commands on the Linux host using its configured Firecracker provider.
The selected imported generation must contain usable local data and installed
toolchains. Its selection must come from the global host configuration.
Environment and explicit-file overrides cannot become persistent selections here.

## Refresh code while retaining data

```sh
sw machine refresh base --dry-run --output json
sw machine refresh base
sw machine refresh base --resume
```

Preview resolves all defaults online without allocating a machine. Selection
prefers `master`, then `main`. The operation freezes exact commits, resource
limits, the companion, provisioning inputs and database policy. Resume keeps
those inputs even when GitLab advances.

The coordinator creates one private clone from the selected complete generation.
It rejects dirty repositories, unexpected branches and changed origins. Git
bundles arrive from the host without installing Git credentials in the candidate.
A failed fetch or build retains the operation and the previous selected base.
The error includes the resume command.

Builds run serially. The shared planner uses source revisions, shared libraries,
toolchain bytes, settings and provisioning inputs. Reuse requires a successful
receipt and matching observed output digest. Missing outputs require a build.
Unknown backend impact rebuilds the core conservatively. Reference repositories
receive checkout updates without becoming runnable services.

Mobile preparation installs immutable dependencies and runs its typecheck.
Signin uses its required Node version and non-mutating Expo lint command.
Missing toolchains fail with the candidate retained. Native Android preparation
requires a separate SDK. iOS builds are outside Linux seed preparation.

Code-only refresh does not resolve QA credentials or run the QA copy recipe.
It checks local PostgreSQL data and the MIS/frontend HTTP responses. Reusable-seed
cleanup removes temporary credentials and stops application/database writers
before capture. Firecracker preserves bound identity for native clone rotation.
One disposable clone checks the complete candidate generation.
Technical machines remain stopped for inspection. Their receipts identify their
resources. The original seed and existing tickets keep their disks and limits.

The replacement keeps imported provenance. Its immutable refresh manifest is
evidence, not a public construction certificate. Promotion compares the expected
head and rereads the effective source. A concurrent public publication takes
precedence. Every admitted generation remains in configuration, so older ticket
clones remain visible. Historical and referenced sources are not pruned.

## Inspect freshness and history

```sh
sw machine base status --output json
sw machine base status --check-remotes --output json
sw machine base history --output json
sw machine base rollback GENERATION_ID
```

Ordinary status reads cached metadata and runtime identity without starting a
guest. Only `--check-remotes` contacts GitLab. That comparison has a three-minute
bound and retains individual unavailable results. It compares remote defaults
with the selected generation's immutable manifest.

The default observation lifetime is one hour. Set
`firecracker.base.freshness_expiry` to another positive Go duration. An expired
observation means `not checked`. It makes no claim about current remote heads.
Partial failures remain visible beside changed counts and the last successful
check. Generations without old metadata report unknown fields.

The optional summary travels through machine inventory, fleet and dashboard
polling. Polling reads cached observations without comparing remotes. Repository
details stay in explicit base status. A ticket's copied generation records
inherited provenance, not its current working-tree contents.

Rollback selects an already admitted, ready generation for future clones.
It preserves all admitted entries and does not change existing tickets.
Retain private journals, manifests and observations under
`~/.local/state/somewhere/application-base-refresh` for recovery.

Database provenance keeps the original QA load date separate from the local
capture time. An unknown original load date stays unknown after refresh.

## Explicit database replacement and public sources

`sw machine refresh base --refresh-db` uses the protected public construction
workflow. It explicitly loads a new QA slice into its own builder. Read the
[public construction procedure](somewhere-firecracker-backend.md#refresh-the-application-base)
for artifact, network and data prerequisites.

A selected public publication cannot use the imported data-reuse strategy.
Code-only refresh returns an unsupported-policy error instead of silently loading
QA data. An initial base without prepared data needs an explicit data policy.
An unfinished QA operation requires `--refresh-db --resume`.
Apple base refresh keeps its existing supported behaviour.

The 2 November qualification record
records the first completed retained refresh and its recovery checks.
