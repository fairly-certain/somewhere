# Maintaining Somewhere documentation

Keep default agent context short. Put task details behind clear links and delete superseded instructions.

## Where information belongs

| Content | Home |
| --- | --- |
| Essential repository rules and task routing | Root `AGENTS.md` |
| Essential guest rules and task routing | `clients/cli/pkg/assets/provision/guest/guest-AGENTS.md` |
| Guest task procedures | `clients/cli/pkg/assets/provision/docs/somewhere/*.md`, exposed through `docs/guest` |
| Agent Skills | Generated into `clients/cli/pkg/assets/skills` from `swd`'s Describe View. Never edit them by hand |
| Host procedures that span several capabilities | `docs/machines`, `docs/contributing`, `docs/vpn`, `docs/runtime`, and `docs/agents` |
| Install and first successful use | Root `README.md` |
| Current host procedures and references | Topic guides linked from `docs/README.md` |
| Public architecture, interfaces and design decisions | [Architecture and interfaces](../architecture/README.md) |
| Public checks and verification procedures | `docs/contributing/gates.md` |
| Internal proposals, plans, ideas, execution records and raw measurements | Private [Somewhere planning index](https://github.com/fairly-certain/fairly-certain-internal/tree/main/products/somewhere) |
| Superseded procedures, completed plans and obsolete workarounds | Delete them. Git retains prior revisions. |

Give each fact one authoritative home. Summaries give a short answer and a precise link.
Use descriptive headings so an agent can select a section without reading the whole document.
Start procedures with prerequisites, then actions and the evidence that proves success.
Preserve conditions and required checks when shortening prose. Never turn a historical permission into standing authority.

Suggested budgets are 600 words for repository guidance, 1,200 for the guest brief and 1,500 for the README.
These are review prompts, not reasons to remove necessary rules. Split by task rather than creating many fragments read together.

## Guest distribution

Edit the canonical brief and guide files under `clients/cli/pkg/assets/provision`.
`docs/guest` is a repository alias. Do not create competing copies there.
The guest source directory's `docs` alias lets brief links resolve in the repository. It is not a runtime dependency.

Firecracker provisioning installs the guides under `~/stack/docs/` and the brief at `~/stack/AGENTS.md`.
Apple seed refresh and explicit sync install the guide set for Apple machines. `CLAUDE.md` is a relative alias.
`sw machine sync-docs <machine>` refreshes the guides and brief from the host binary.
Guides must install successfully before the new brief is published. Existing unrelated guest documentation stays intact.

Build and install Somewhere with the edited embedded assets before distribution. Check the target provider and running state.
Use `sync-docs` for a running machine. Bulk sync skips stopped guests and immutable base snapshots.
Update future base generations through the provider's audited base-refresh workflow. Do not refresh database data merely to distribute docs.

## Agent Skills

The embedded skills are generated output. `sw skills generate` writes one skill for each capability group.
It reads the Rust daemon's registry, which `swd --print-registry` prints over
`clients/cli/pkg/skills/generate/catalogue.yaml`: each capability's summary, effect class, selection guidance,
prerequisites, example and what each argument means. A skill larger than about 5,000 tokens is written as an index
with one file per capability under `references/`.
To change a skill, change the capability's registration: its `Describe` in the family's `describe.rs`, or the
kernel's Operation Intents in `core/kernel/src/describe.rs`. Then run `make skills` (or `make names skills` for a new capability) and commit the output.
`make skills-check` runs in pre-push and CI. It fails on any difference, including a hand edit.

A skill is self-contained. It never links or names a repository path: an agent's workspace and a guest have no
repository checkout, and an agent that follows such a link searches the filesystem for it. Each capability's
guidance must be complete without the docs. A procedure longer than one capability belongs in `docs/` and is the
person's, followed at the host. Add it to its group's `Docs` in `clients/cli/pkg/skills/generate`, which does not
link it but lints its CLI commands against the host and guest command trees, as skill text is.
`sw skills install` and `sw machine sync-docs` distribute the generated set. `sw skills status` compares
an installed copy with the binary's set.

## Remove obsolete material

Delete superseded procedures and obsolete version workarounds. Do not create archive copies or compatibility routing pages for deleted instructions.
Update incoming links to the current authoritative guide. Keep active proposals clearly separate from current workflows.
Keep internal evidence in the private Fairly Certain repository.
For a new comparison, save a new result with its workload and units. File-read latency is not total agent productivity.

## Verification

Run `make doc-links spellcheck` for documentation changes.
Changes to guide delivery also need the relevant Go/shell checks and tests covering installed guide availability, updates and refusal behaviour.
Check guest links against the installed layout, not only repository aliases.
