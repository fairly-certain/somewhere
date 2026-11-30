# Claims: how Forge records what relates to what

Status: **built on `main`** (`E0–E4` landed 19–20 November 2026 in `f5e4187df`..`c1a48dddb`, and
`CLI G3` switched onto `machine-summary` in `710a46250`). Proposed 15 November 2026 and revised
16 November 2026: one **claim** primitive replaces edges and attributes, and one generic walk
replaces compiled traversals, answering [F39](findings.md) and powering the
[CLI plan](../../../../clients/cli/README.md)'s machine views. The file keeps its original name, `edges.md`, so
historical links hold.

## Bottom line

An agent that reaches a machine needs to know at once what the machine is for, what state its
work is in and where to read more. A person needs the same answer in one line. Today Forge can
give neither. The `machines` View carries one `fleet.ticket` for each machine and no title. A
title has two stores that the View reads neither of: the guest's `config/ticket-title`
(`cli/internal/stack/ticket.go:44`) and the host's `titles/` directory
(`cli/internal/machine/title.go:15`). So `forge machine list`,
which reads the View (`cli/internal/cli/machine.go:146`), shows an empty TITLE column.

The fix is not a title field. It is one primitive, the **claim**: `(subject, type, object or
value)`, with its writer, the resource Generation it was observed at, its time, its stale time
and its evidence. The claim's type says whether a subject holds one or many. Informally, a claim
whose object is a subject or a reference is an edge, and one whose object is a value is an
attribute. Both are one record with one set of rules. Observers write what is true. People and
agents write what they mean. One generic walk reads the claims within a budget. The machine
summary that agents and people read is one named walk: parameters as data, not code.

Forge learns no Git, no ticket workflow and no worktree layout. Plugins register claim types,
observers and named walks. A new family in forged, `forge-family-claims`, owns the store, the
authority rule and the walker. The type registry and the row envelope sit in a small crate below
the families, `forge-claims`, which track F's checked conditions share. The CLI and the other
clients choose the walk's parameters and render. The test of the design is that, after E0,
worktrees, several tickets on one machine, QA deployments and ticket web links are each built
with no change to a compiled crate: only bundles and data.

This design adds no kernel noun. E0 changes the kernel in four small ways, which
[the kernel change](#the-kernel-change) states against the code. [Where it lives](#where-it-lives)
says why each piece sits where it does.

## Assumptions this design removes

The ticket-per-machine model holds most of the time and fails in these cases:

1. **One ticket per machine.** A machine runs several repositories, and each may be on another
   ticket's branch.
2. **One machine per ticket.** A ticket can span a frontend machine, a backend machine and a QA
   namespace.
3. **Machine name, branch name and ticket key are one string.** `int-9243` matches all three by
   convention. A reused machine or a second ticket breaks it.
4. **One working copy per repository.** Git worktrees give one repository several working
   directories, each on its own branch, and a detached worktree for a review.
5. **The reason for work is always a ticket.** It can be a merge request review, an incident, a
   base audit or a spike.
6. **A relation means "implements".** It can mean reviewing, reproducing, deployed to or delivers.
7. **Every relation is a fact.** A branch-name match is a guess. A person's statement is intent.
   They can disagree.
8. **A relation lasts.** Work moves on. A relation has a start and an end, and its history matters.
9. **The machine is where an agent works.** An agent works in a checkout during a session. What it
   is working on now belongs to that session, not to the machine.
10. **Work goes through Forge.** Coding agents run inside the guest and use Git directly, so most
    changes to a checkout happen outside any Forge Operation.

## Decisions

| # | Decision | Reason | Alternative not taken |
| --- | --- | --- | --- |
| 1 | One primitive, the claim, for every relation between subjects and references and for every value a subject holds. The owner chose composable primitives over feature capabilities on 15 November 2026, and accepted the claim in place of the edge and the attribute on 16 November 2026 | Tickets, branches, worktrees, merge requests, deployments, focus, counts and labels are all claims. One store gives them one set of rules, one history and one walk | A `ticket` field on the machine. A `links` record for tickets only. Each feature then adds its own store, as titles did |
| 2 | Forge does not create worktrees, branches or checkouts. The owner decided this on 15 November 2026 | Making a worktree is one `git worktree add`, which an agent runs in the guest or through `workspace.edit.v1`. A capability for it puts one Git workflow into the core. A plugin can offer it later | `workspace.worktree.add.v1` and `remove`. It fixes a layout before anyone needs it |
| 3 | A claim has one of two writers, and the writer fixes its lifecycle. An observer's claim ends when its next read no longer reports it. A principal's claim ends on retraction or when the owning resource ends. A guess is not a third origin: it is a claim type with the `derived` flag. Revised 16 November 2026 | An inferred edge was written, stamped and ended exactly as an observed one. Only the lifecycle differs between what is true now and what someone means. The `derived` flag on the type still separates a guess from a reading, so neither can silently replace the other | Three origins, `observed`, `inferred` and `asserted`. Two of them shared every rule. One kind of claim with a confidence number. A number cannot say who may overwrite it |
| 4 | Claim types are registered schemas with a digest, as condition types and capability schemas are | A walk, an agent and a plugin must agree on what `implements` means. A closed, versioned set lets conformance check it | Free-text type names. Two plugins could mean different things by one word |
| 5 | The ticket attaches to a branch, not to a machine or a checkout. The checkout attaches to its branch by an observer's `checked_out` claim. A branch is a subject of one clone: `<machine>/repo/<repository>/branch/<name>` | A branch switch then needs no new link: the `checked_out` claim changes and the walk follows it. Within one clone a branch keeps its ticket in the main working copy and in every worktree, which share the clone's branches. On another machine the branch is another subject: `work.start.v1` claims its ticket as a principal, or the matcher derives it | A ticket on the checkout. Every switch then needs a person or a heuristic to move it. A branch identified across machines by its remote. A remote branch is the code host's, so it would be a reference, which cannot be a claim's subject (decision 11) |
| 6 | Focus is a principal's claim from a session to a reference, ended with the session. A session is the `work` family's workspace owner Lease ([facts and offers](facts-and-offers.md)) or a delegated agent run | Two agents in two worktrees of one repository work on two tickets at once, so focus cannot be the machine's. It cannot be the workspace writer Lease either: that Lease is held for one writer step and released for the next writer (`families/family-workspace/src/lib.rs:7`), so a focus on it would end after every edit | A current ticket on the machine. It cannot hold two. Focus on the writer Lease. It ends after each command |
| 7 | One generic walk in `forge-family-claims` reads every combination of claims. It is driven by data in the claim types: from a root subject it descends through `structure` claims to a depth, attaches `about` claims and single-valued values at each subject, and resolves references through source snapshots, within a row and byte budget. Its reverse starts from a reference. A named walk, such as `machine-summary` or `work`, is the walk's parameters registered as data by a plugin or a family. Revised 16 November 2026 | A compiled `machine-summary` names `contains`, `checked_out` and `implements`, which the core registers none of. The old acceptance test passed only because it measured `forge-kernel` and `forge-core`, not the family. The CLI plan's C2e gate expects a type added to a fixture to appear with no change, which a compiled traversal cannot do. The walk is a read-time join in the family, so it adds no kernel mechanism. Cost: the generic row is a nested tree, larger than a hand-shaped row; a plugin-registered projection can come later if the byte budget needs it | A compiled View for each traversal, and a kernel join fold when a second one needs the same shape. Every new type then changes a compiled crate. A walk in each client. Each client would then join differently, as the two title stores did |
| 8 | `repository.v1` in [facts and offers](facts-and-offers.md) is answered by the `checked_out` claim through the shared envelope (decision 16). Revised 16 November 2026 | The condition asks what the Git observer's claim already says. With one envelope, the claim is the checked condition's evidence with no second read | A second observer for each condition. Two reads of one checkout could disagree |
| 9 | The outward write to a tracker stays the ticket source's `link` verb. A plugin calls it in reaction to a `delivers` claim | Every relation lives in Forge with history and evidence, whatever the tracker is. The tracker gets a projection | Relations stored only in the tracker. Forge then reads them back with the tracker's limits and loses history on a migration |
| 10 | A claim lives with its subject's owning daemon and replicates to the catalogue as that resource's rows do. A principal's claim on another host's subject is a relayed Intent | Machine rows already carry their owner daemon. One owner for each subject keeps a machine's claims together and gives each one authority to fold and end them | Claims kept by whichever daemon wrote them. Two daemons could each hold half of a machine's claims, and neither could end them when the machine goes |
| 11 | Every claim has a Forge subject. A relation between two references is anchored on the Forge subject it came through, with the other reference as evidence: `branch → delivers → ticket`, with the merge request as evidence | One ownership rule (decision 10) then covers every claim. A merge request and a ticket are both owned outside Forge, so a claim between them alone would have no owning daemon | Claims between references, owned by the daemon that observed them. It needs a second ownership rule and a way to end claims nobody owns |
| 12 | The claim type declares one or many. A single-valued claim is keyed by (subject, type), and a new value replaces the old one in place. A many-valued claim is keyed by (subject, type, object). Each key also carries its writer (decision 14). Revised 16 November 2026 | The old split argued that a value as object makes identity change with the value. That is equally true of `checked_out`, where a branch switch ends one edge and starts another. The real difference is one or many, which the type already declared. So a dirty count is a single-valued claim and replaces in place, and history records changes, not new relations | Attributes beside edges, with the same origins, authority and freshness. Two records then carried one set of rules |
| 13 | Dormancy is not a state. A subject below a resource has no record of its own, so a deleted branch is only its `contains` claim ending. A principal's claim on that branch stays in the store. No walk reaches it while the branch is gone, and a walk reaches it again when a branch of that name appears in the same clone. It ends on retraction or when the machine ends. No mechanism is needed. Revised 16 November 2026 | Deleting and recreating a local branch is routine. Intent a person stated should not vanish with a ref. The walk already reaches subjects only through `structure` claims, so reachability gives the old behaviour for free | A dormant state on the claim, set when the branch ends and cleared when it returns. It needs a watcher and a state no other claim has. Ending the claim with the branch. A routine `git branch -D` would silently drop a ticket link |
| 14 | Only the writer replaces or ends what it wrote. An observer's writer is the stamp of the Operation that wrote the claim: its capability and the bundle it pinned, which the kernel adds, not the writer. A principal's writer is the person or delegated agent. A derived claim never replaces or hides a principal's claim. Revised 16 November 2026, merging the old origins table | One rule then covers every writer, compiled family or bundle. Compiled families write claims too: `build.run.v1`, `qa.deploy.v1`, the machines family. They never pass the broker, so a stamp from the extension host alone would leave their claims without an owner. A stamp the writer supplied could be forged | A stamp from the extension host only. Two compiled families could replace each other's claims. A rule for each origin. It repeated one rule three times |
| 15 | The outward write a `delivers` claim triggers runs as the person who owns the work, through the Decision lattice: an ask unless that person saved an approval for it | A link in a tracker is an outward effect other people see. A subscriber is not a principal | A subscriber that writes as the daemon. An outward write would then have no person behind it |
| 16 | Claim types and condition types register in one type registry, and both rows use one envelope: closed digested type set, keyed-latest fold, observer, observed Generation, time, staleness and evidence. Both live in `forge-claims`, a crate below the families. A checked condition is a claim whose type takes typed arguments and whose value is `holds`. Added 16 November 2026; [facts and offers](facts-and-offers.md)' F1 is aligned to it | A checked condition in [facts and offers](facts-and-offers.md) already has this envelope. Two registries would give two digests, two staleness rules and two readers for one shape | A `forge-conditions` registry beside a claims registry. A planner and a walk would then read one fact two ways |
| 17 | A claim type declares a role, `structure` or `about`, and a display hint. A walk descends through `structure` claims, such as `contains`, and attaches `about` claims to the subject's row. Clients take columns from the display hints. Added 16 November 2026 | The generic walk must know where to descend and what to show without naming a type. The role and hint are data in the type, so a new type joins every walk and every client with no code | A walk that names its types. It is the compiled traversal again. Column lists in each client. Each client would then show a new type differently or not at all |

## Where it lives

| Piece | Lives in | Why there and not elsewhere |
| --- | --- | --- |
| The type registry and the row envelope | `forge-claims`, a crate below the families | The machines, QA and workspace families all write claims: `build.run.v1`, `qa.deploy.v1`. Boundary rule 5 in [the Rust workspace](rust-workspace.md) says a `forge-family-*` crate has no edge to another family, so the shared types cannot sit in one. Track F's conditions share it (decision 16) |
| The store, `claims.assert.v1`, `claims.retract.v1`, the `claims` View and the walker | forged, in one family, `forge-family-claims` | They need the journal for history, Intents for keyed retries, Decisions for an agent's claims, the wake index for triggers and replication for the catalogue. Only the daemon has them. Every client reads one answer: the CLI, the Mac and phone apps and agents over MCP |
| Observers: Git, the code host, the ticket source | Plugins that forged runs. The Git observer reaches the guest through compute's `run` | Git and tracker knowledge stay out of the core. A guest has no daemon, so it cannot own the data |
| The claim vocabulary and named walks | Plugins and domain families, as data in their manifests | No compiled crate names Git or tickets. A new type or walk is a bundle change |
| The writer stamp and the claim type check at bundle load | The kernel and `daemon/extensions`, changed once in E0 ([the kernel change](#the-kernel-change)) | "Only the writer replaces what it wrote" needs an identity no writer can claim for itself, compiled family or bundle. A type must be checked when its bundle loads, where capability schemas are checked today |
| Root, depth, type filter, byte budget and columns | The CLI and the apps ([CLI plan](../../../../clients/cli/README.md), decision 13) | Control at the client level sits here. A client chooses what to see; it encodes no relation |
| Not the kernel | — | The kernel holds the nouns and their mechanisms, and its size is already [F83](findings.md). Claims are built from its fold, wake index, digest, Intents and compiled-fold interface |
| Not a client | — | A store in a client is a store each client keeps differently, as the two title stores show |

## The primitives

| Primitive | What it is | Identity |
| --- | --- | --- |
| **Reference** | An object an external source owns: a ticket, a merge request, a Sentry issue, a pipeline | Source instance plus the source's own ID. The readable key and legacy keys are aliases. Its content is an [information source](capabilities.md) snapshot |
| **Subject** | Something Forge observes or owns: a machine, a clone, a checkout, a branch, a service, a QA namespace, a session | A resource ID, optionally followed by a path below it: `<machine>/repo/<repository>` for a clone, then `/checkout/<id>` or `/branch/<name>` below it, such as `res_firecracker_int-9243/repo/backends/example-service/checkout/int-9410`. The path is opaque to the core: the plugin that registers a subject kind gives it meaning |
| **Claim** | `(subject, type, object or value)` with its writer, observed Generation, time, stale time and evidence. The subject is always a Forge subject (decision 11) | (subject, type) for a single-valued type, (subject, type, object) for a many-valued one, each with its writer (decisions 12 and 14) |
| **Claim type** | Subject kind; object kind or value schema; one or many; stale rule; the `derived` flag, with the type a derived type corroborates; the role, `structure` or `about`; a display hint | Name, version and digest, registered with a plugin's Generation in the one type registry (decision 16) |
| **Named walk** | A root kind, a depth, a type filter and a budget, as data | Name and digest, registered by a plugin or a family |

A subject below a resource has no Generation and no record of its own. Its claims carry the
Generation of the resource they were observed at, as a checked condition does.

A checkout's ID is stable across `git worktree move`: the Git observer uses the worktree's
administrative name, and `main` for the main working copy. Its path is a single-valued claim. The
checkouts of one clone share its branches, so a branch subject sits under the clone, not under a
checkout.

## Writers and authority

| Writer | Writes through | Ends when | Authority |
| --- | --- | --- | --- |
| An observer: an Operation's capability and bundle | Its result, in the registered claim shape | Its next read of the subject no longer reports it, or the subject's resource ends | What is true now, or a guess when the type is `derived` |
| A principal: a person or a delegated agent | `claims.assert.v1` | `claims.retract.v1`, or the owning resource ends | What someone means |

The one rule: only the writer replaces or ends what it wrote (decision 14).

An observer writes its claims for a subject as one set. Its next read replaces the set: the fold
ends the claims that are gone. A read that fails writes nothing, so its claims keep their old
time and read stale by the type's rule. They are never removed.

A derived claim never replaces or hides a principal's claim. When they agree, the walk shows the
principal's claim and keeps the derived one as its corroboration, not as a second relation. When
they disagree on a single-valued type, the walk shows both as a contradiction, with each one's
evidence. It never picks one.

A delegated agent may claim on subjects its run created or holds the workspace owner Lease on.
Elsewhere its claim is an ask in the `decisions` queue. The Decision lattice applies as for any
effect.

## The capabilities

| Capability | Class | What it does |
| --- | --- | --- |
| `claims.assert.v1` | idempotent write | Writes a principal's claim, keyed as decision 12 says, with an optional note. On a single-valued type it replaces that principal's value in place. Asserting the same thing again changes nothing |
| `claims.retract.v1` | idempotent write | Ends a principal's claim. History stays in the journal |
| `claims` View | repeatable read | Claims by subject, object or type, with writer, evidence, start, end and freshness |
| The walk, and each named walk such as `machine-summary` | repeatable read | The walk's tree (below), for a named walk's parameters or a client's own |

Observers need no capability of their own. An observer is a recurring Operation of a plugin or a
family, and its result carries claims in the registered shape. The family folds them.

A source kind gains one verb, `resolve`: a key, a legacy key or a URL in, a reference out, with
coverage. Every client then stops matching `INT-` itself.

## Claim types to start with

The core registers none of these. Each comes with the plugin or family that writes it.

| Type | Subject → object or value | One or many | Role | Derived | Written by |
| --- | --- | --- | --- | --- | --- |
| `contains` | machine → clone, clone → checkout, clone → branch, checkout → service | many | structure | no | the Git observer; the machines family |
| `checked_out` | checkout → branch, or checkout → commit when detached | one | about | no | the Git observer |
| `tracks` | branch → remote branch, a code host reference | one | about | no | the Git observer, from the upstream configuration |
| `built_from` | service → checkout at a commit | one | about | no | `build.run.v1`'s Operation |
| `implements` | branch → ticket | many | about | no | `work.start.v1`; a person |
| `implements.matched` | branch → ticket | many | about | yes | the branch-name matcher |
| `reviewing` | checkout → merge request | many | about | no | a person or an agent |
| `delivers` | branch → ticket, with the merge request as evidence | many | about | no | `work.finish.v1`; a person |
| `delivers.matched` | branch → ticket, with the merge request as evidence | many | about | yes | the code host observer |
| `deployed` | QA namespace → build | one | about | no | `qa.deploy.v1` and the QA observers |
| `focuses` | session → reference | one | about | no | the session's holder: the work's owner or the agent run |
| `path` | checkout → text | one | about | no | the Git observer |
| `dirty`, `ahead`, `behind` | checkout → count | one | about | no | the Git observer |
| `label` | any subject → text | one | about | no | a person, replacing `forge machine title` |

A derived type names the type it corroborates, so the walk shows `implements.matched` beside
`implements` on the same branch and ticket as one relation.

## The walk

The walk is one walker in `forge-family-claims` (decision 7). It takes four parameters: a root, a
depth, a type filter and a budget of rows and bytes. From the root subject it descends through
`structure` claims to the depth. At each subject it attaches the `about` claims and single-valued
values the filter lets through. It resolves each reference through its source snapshot. Each
value carries its own freshness, from its stale time or its observed Generation. A level past the
budget reports how much it omitted. A contradiction is kept as both values.

The reverse walk starts from a reference and returns every subject with a claim about it, each
with its path from its resource.

A named walk is these parameters as data. `machine-summary` and `work` are named walks:

| Named walk | Root | Depth | Filter | Budget |
| --- | --- | --- | --- | --- |
| `machine-summary` | each machine the reader may see | 3 | every non-`derived` type, and `derived` types as corroboration | about 1 KiB for each machine |
| `work` | a reference, walked in reverse | — | every type | as the reader asks |

Clients keep these names. A client may also pass its own parameters, such as a deeper `show` or a
filter of one type.

For one machine with two checkouts on two tickets, `machine-summary` gives this tree:

```json
{
  "walk": "machine-summary",
  "root": {
    "subject": "res_firecracker_int-9243", "kind": "machine",
    "claims": {"label": null},
    "contains": [{
      "subject": "…/repo/backends/example-service", "kind": "clone",
      "contains": [
        {"subject": "…/checkout/main", "kind": "checkout",
         "claims": {"checked_out": {"object": "…/branch/INT-9243", "freshness": "current"},
                    "dirty": {"value": true, "freshness": "current"},
                    "ahead": {"value": 3, "freshness": "current"}}},
        {"subject": "…/checkout/int-9410", "kind": "checkout",
         "claims": {"checked_out": {"object": "…/branch/INT-9410", "freshness": "current"}}},
        {"subject": "…/branch/INT-9243", "kind": "branch",
         "claims": {"implements": [
           {"object": {"ref": "youtrack:INT-9243", "title": "Continuous Assessments",
                       "content": "external"},
            "writer": "principal", "freshness": "current"}]}},
        {"subject": "…/branch/INT-9410", "kind": "branch",
         "claims": {"implements.matched": [
           {"object": {"ref": "youtrack:INT-9410"}, "writer": "observer", "derived": true,
            "freshness": "current"}]}}
      ]
    }]
  },
  "contradictions": [],
  "omitted": {"contains": 0, "claims": 0},
  "more": ["tickets.read", "facts.observe.v1", "build.records.observe.v1", "claims"]
}
```

Text from a source, such as a ticket's title, is marked as external content in the row, as K4
marks a bundle's text in an agent's context
([second tier](provider-kinds-k4.md)). An agent reads it as data about the ticket, not as
instructions.

`more` names the reads that go deeper, so an agent learns where to look from the row itself.

The generic tree costs bytes. It repeats subject paths and kinds that a hand-shaped row left
out, so it is larger than the 600 bytes the old row was estimated at. If the budget for a host's
machines does not fit an agent's context, a plugin may register a projection of a named walk
later. The walk's tree stays the source.

## The kernel change

These statements were read from the code at `2b8ea9b9`.

What the kernel already has:

- A data fold, `FoldSpec`, keys rows by the string or number at one RFC 6901 pointer
  (`core/kernel/src/fold.rs:394`, `key_of` at `fold.rs:432`). A claim's key has several parts,
  so each row carries a digest of its key as one member, which the pointer names.
- The fold has a `replace` flag: a checked, complete read is the whole of its source, and the
  source's rows it did not return leave (`fold.rs:118`, applied at `fold.rs:249`). This is an
  observer's set.
- `ViewUpdate` with `whole` replaces a source's rows as a set after a write
  (`core/kernel/src/kernel.rs:112`, applied at `kernel.rs:752`).
- A fold has one stale threshold for the whole View (`fold.rs:119`, `fold.rs:380`), not one for
  each type. So each claim carries its own stale time from its type's rule, and the walk reads
  that, not the View's threshold.
- A `ViewDecl` names one reading capability and a fixed list of updating capabilities
  (`kernel.rs:64`), set when the kernel is built from `KernelConfig::views` (`kernel.rs:150`,
  turned into folds at `kernel.rs:1309`).
- A read's source, which bounds the set a replace acts on, is the receipt's provider instance,
  else the capability's declared provider, else the argument a View's `source` pointer names
  (`kernel.rs:719` and `kernel.rs:731`).
- An Operation records its capability (`core/kernel/src/operation.rs:104`) and pins its
  bundle's digest (`core/kernel/src/generation.rs:28`). `fold_views` has the Operation in hand
  (`kernel.rs:707`), but it folds only the result's rows and writes no stamp into them.
- The kernel records no family for an Operation. The capability's declaration names its provider
  instance (`core/kernel/src/registry.rs:448`), not its family.
- A compiled fold is a `Packet`: it reads keyed-latest Views, takes arguments and answers rows,
  contradictions and coverage cut by a budget (`core/kernel/src/packet.rs:78`), registered
  through `KernelConfig::packets` (`kernel.rs:162`). The walker is one such packet.
- A row that another source writes under the same key is taken over: the fold sets the row's
  source to the new one (`fold.rs:240`). The writer in the key (decision 12) keeps two writers'
  rows apart.

So E0's kernel work is four changes:

1. A View fed by capabilities that bundles register later: every capability whose output
   declares claims updates the `claims` View, not a list fixed at build time.
2. The writer stamp: the kernel writes the Operation's capability and pinned bundle into each
   claim row, and uses it with the subject as the source a set replaces. The stamp is the
   capability and the bundle, not the family, because the kernel records no family. A
   capability name belongs to one family or bundle, so it is enough.
3. Claim and condition type registration: a bundle's manifest carries types, `daemon/extensions`
   checks them when the bundle loads, and the registry in `forge-claims` holds them.
4. A lookup by object for the reverse walk. Rows are a map by key (`fold.rs:143`), so a lookup by
   object is a scan today.

## Freshness

Coding agents run inside the guest and change checkouts with Git directly, outside any Forge
Operation. So the baseline is a recurring Git read of every running machine, within the guest
source's budget: one cheap command for each clone that lists its worktrees, their heads and their
counts. It is the correctness path, as for every
[observation](capabilities.md). Triggers through the wake index
make a read earlier. They never replace the recurring one.

| Trigger | Observers it wakes |
| --- | --- |
| The recurring read of a running machine, every 30 s within its budget | Git for that machine |
| A machine is created, provisioned, refreshed or woken | Git, services |
| An Operation on a checkout ends: `workspace.edit.v1`, `build.run.v1`, `test.run.v1` | Git for that checkout |
| A guest reports a shell idle after a command, where the guest can | Git for that machine, earlier than the recurring read |
| A code host webhook or a mirror refresh | Code host: merge requests and pipelines |
| The ticket source's recurring read | Ticket snapshots for referenced tickets only |
| A machine stops | Git takes a last read; the claims then read stale by their type's rule |

A stopped machine shows its last-known checkouts as stale. Forge never claims to know what is
inside a guest it cannot read.

## Composition: features built without a core change

This table is the design's acceptance test.

| Feature | Built from |
| --- | --- |
| A ticket machine | `work.start.v1`: `resolve`, create, the recipe's checkout, then `claims.assert.v1` `branch → implements → ticket` |
| Two tickets on one machine | Two branches, each with an `implements` claim. The summary shows both |
| A worktree | An agent runs `git worktree add`, in the guest or through `workspace.edit.v1`. The next Git read, recurring or triggered, writes `contains` and `checked_out` claims |
| A deleted and recreated branch | The `contains` claim ends and the walk no longer reaches the branch's `implements` claim. A branch of the same name brings `contains` back, and the walk reaches it again (decision 13) |
| A branch switch | The single-valued `checked_out` claim changes in place. The ticket follows with no new claim |
| Parallel agents on one repository | One checkout each, a writer Lease on each checkout for each step, a `focuses` claim on each agent run |
| A review | `claims.assert.v1` `checkout → reviewing → merge request` on a detached worktree |
| A QA deployment | `qa.deploy.v1`'s Operation writes `namespace → deployed → build`, and the build's claims reach the branch and its ticket |
| Ticket web links at handover | A plugin subscribes to `delivers` claims and calls the ticket source's `link` with each claim's merge request where `lookup` finds no link, as the person who owns the work (decision 15) |
| A person's title for a machine | `claims.assert.v1` setting the machine's single-valued `label` claim |
| Today's empty TITLE column | The `machine-summary` named walk reaches the title through `implements` and the ticket snapshot |
| A new relation, such as `reproduces` | A bundle registers the claim type with its role and display hint. Every walk and client shows it |

After E0, a feature that needs a change to a compiled crate shows that a primitive is missing or
wrong. The design is changed then, not the feature.

## What the core does not do

- It creates no worktree, branch or checkout, and knows no Git. The Git observer is a plugin.
- It changes no ticket's state. A transition is not a verb until a workflow needs it, as the
  [ticket source](facts-and-offers.md) already says.
- Typed service operations use fenced Leases for runtime slots and record the serving checkout in
  `serves` claims. The [replacement test](../../../../daemon/swd/tests/w1_multi_context_sigkill_and_gwr_gate.rs)
  covers an interrupted replacement and refusal of a stale checkout's stop.

## The kernel's nouns, and none added

| Noun | Use |
| --- | --- |
| Intent | `claims.assert.v1` and `claims.retract.v1`, keyed by the claim's key and writer |
| Operation | Each observer read; each assertion; each walk. Its capability and pinned bundle stamp what it wrote |
| Generation | The registry's claim and condition types; named walks; the resource Generation a claim was observed at |
| Lease | The `work` family's workspace owner Lease, a session that `focuses`; a checkout's writer Lease for each step |
| Decision | An agent's claim outside its own resources; the outward write a `delivers` claim triggers |
| View | `claims`, and the walk with its named walks `machine-summary` and `work` |

The mechanisms are the kernel's: the keyed-latest fold for claims, the wake index for triggers
and for a type's staleness, one digest for claim keys, types and named walks, one bucket for
each source's budget, and the compiled-fold interface the walker uses as evidence packets do.
The walk is a read-time join in the family, not a kernel join fold (decision 7).

## Phases

| Phase | Work | Gate |
| --- | --- | --- |
| E0 | `forge-claims`: the type registry and the row envelope, shared with track F. The four kernel and extensions changes in [the kernel change](#the-kernel-change). `forge-family-claims` with the `claims` fold and View, `claims.assert.v1` and `claims.retract.v1`. Claims replicate with their subject's owner (decision 10) | Scenario files: assert, retract, an observer's set replacing its last set, a compiled family and a bundle each refused when they write another writer's claim, a derived claim beside a principal's claim on the same key and on a contradicting single-valued one, a single-valued claim replaced in place, a principal's claim on a branch unreachable by a walk while the branch is gone and reached again when it returns, a machine's end ending its claims, an assertion relayed to the subject's owning daemon, and a claim type added by a fixture bundle that appears in the `machine-summary` walk with no change to any compiled crate. The catalogue's size measured with nine machines' claims replicated, against [F28](findings.md) |
| E1 | The Git observer as a plugin: `contains`, `checked_out`, `tracks`, `path`, `dirty`, `ahead` and `behind`, read every 30 s on a running machine and earlier on a trigger | A worktree added by `git worktree add` in the guest, outside Forge, appears in the `claims` View within one recurring read, and one added through `workspace.edit.v1` within 5 s, with no core change |
| E2 | The walker, its reverse and the `machine-summary` named walk; the ticket source's `resolve` and snapshots for referenced tickets | `forge machine list` shows every ticket machine's title from tracker; the walk for nine machines fits its byte budget |
| E3 | `implements` from `work.start.v1` and `implements.matched` from the branch-name matcher; `focuses` on owner Leases and agent runs; the `label` claim replacing the host title files | Two tickets on one machine and two agents in two worktrees, each summary correct and each focus kept across several edits |
| E4 | The `delivers` subscriber that calls `link` as the work's owner, through the Decision lattice | A merge request with a `delivers` claim gets its tracker web link once, after a retry too, and asks the person first when no approval is saved |

E0 and E1 can start beside track F, whose F1 builds on `forge-claims`. E2 needs the ticket
source's tracker kind from [facts and offers](facts-and-offers.md).

## Measures

- After E0, every row of the composition table is built with no change to any compiled crate:
  `forge-kernel`, `forge-core`, `forge-claims` or `forge-family-claims`. Only bundles and data
  change.
- A worktree, a branch switch and a dirty change appear in `machine-summary` within 5 s of a
  Forge Operation that caused them, and within one recurring read, 30 s, of a change made in the
  guest outside Forge.
- The catalogue's growth from nine machines' claims is measured in E0 and recorded against F28.
- `machine-summary` for nine machines with two checkouts each stays under 8 KiB, or a projection
  is registered (see [the walk](#the-walk)).
- An observer that fails leaves its claims stale, never removed.

## Not verified

- Whether a checkout fits the workspace writer Lease. The Lease's resource is
  `ws:<machine>#<repositories>` (`families/family-workspace/src/lib.rs:132`), so two worktrees of
  one repository share one writer today. The key needs the checkout ID, with `main` as the
  default so existing Leases keep their names.
- Whether a guest can report an idle shell cheaply on both providers. Freshness does not depend
  on it: the recurring read is the baseline.
- Whether a Git read of every clone each 30 s fits the guest source's budget on a machine with
  several worktrees.
- Whether the `work` family's owner Lease exists by the time E3 needs it. It is designed in
  [facts and offers](facts-and-offers.md) and not built.
- Whether `git worktree`'s administrative name survives every move and prune the observer meets.
- The size of the generic tree. The 600-byte figure was estimated for the old hand-shaped row,
  and the 1 KiB for each machine in `machine-summary` is an estimate too. Neither was measured.
- Whether the lookup by object for the reverse walk must be a kernel index, or whether the
  walker can build it at read time from the rows a `Packet` reads.
- Whether a source string composed from the writer stamp and the subject is the right bound for
  an observer's set, or whether the fold needs a set key of its own.
- How two people's claims on one single-valued type should read: as a contradiction, as decision
  14 gives today, or with the newer replacing the older.
- Whether `daemon/extensions` can check claim types at bundle load with the same code that checks
  capability schemas.

## What's next

1. The owner confirms the rename to claims, and decisions 5 (tickets on branches) and 6 (focus on
   sessions).
2. E0 and E1, beside track F's F1.
3. The CLI plan's machine views read the `machine-summary` named walk
   ([CLI plan](../../../../clients/cli/README.md), decision 13).
