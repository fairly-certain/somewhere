# Store history from the cut: as built

**The rule.** From the M6 cut on, a store keeps its history across builds. A record type's
digest is over its shape as the cut wrote it, and a build changes that shape only in two ways.
It may add an optional member, which keeps every store, because a row written before it simply
lacks the member. Or it may retire a shape it can no longer write, and then it keeps one tested
reader that converts the old rows on read. No row is ever rewritten. A store a newer build
wrote is refused and left exactly as it is, so a downgrade never misreads or sets aside a
store. A store from before the cut, or of any shape the build neither writes nor reads, is
still set aside whole, as before.

Built on 10 November 2026 for finding F81, by the owner's decision "keep history from the cut",
recorded under M6 in the delivery plan. The prior art is in the
plan and document review:
of the five tactics it names, this is upcasting on read for a retired shape and a weak schema
for additions, with copy-and-transform and in-place transformation left out.

## What was built

| Part | Where | State machine |
| --- | --- | --- |
| A build's history beside the cut: each optional `Addition` and each `Retired` shape, declared on the catalogue with `Catalogue::with_history` | `core/store/src/history.rs`, `catalogue.rs` | — |
| How each record type of a store stands against the build, read from the store's `meta` | `history.rs` | `Standing::{Same, Earlier, Retired, Newer, Foreign}` |
| What the build does with a store: open it, keep it, convert it on read, create it, set it aside, or refuse it | `core/store/src/lib.rs` | `Contents::{Ours, Kept, Converted, Empty, Unreadable, Newer}` and `Opening::{Existing, Kept, Converted, Created, Replaced}` |
| The downgrade rule: a newer store is refused with `FORGE_STORE_NEWER` and left as it is | `lib.rs`, `error.rs`, `core/kernel/src/next.rs` | — |
| The build's own check of its catalogue against the cut's baseline in `record-catalogue.json` | `forge_store::check`, `core/kernel/src/catalogue.rs` | `Breaking::{Changed, Tables, NoPlace, NotOptional}` |
| The kernel's history, none yet, and a test build's history through `Faults::history` | `core/kernel/src/catalogue.rs` (`HISTORY`), `faults.rs`, `kernel.rs` (`begin`) | — |
| The install check names `kept` and `converted` and refuses a newer store | `core/kernel/src/inspect.rs`, `daemon/forged/src/serve.rs`, `cli/internal/cli/daemon.go` | `InstallCheck::{Existing, Kept, Converted, Created, Replaced}` |
| Each cut's stores saved as SQL text, and every saved cut opened by every later build | `testing/scenario/tests/store_history.rs`, `testing/scenario/testdata/stores/`, `make -C cli rust-store-fixture CUT=<cut>` | — |

### Where a record type stands

`Standing` is read from three `meta` keys a store holds per record type: `schema:<record>`, the
digest it was created with, `additions:<record>`, the additions it was last opened with, and
`retired:<record>`, the shapes it retired.

- `Same` when the digest is the build's and the additions are the build's.
- `Earlier` when the digest is the build's and its additions are a strict prefix of the
  build's. Opening it writes the build's list in `additions:<record>`, so an older build then
  finds it `Newer`.
- `Retired` when the digest is one the build declares retired. Opening it records the build's
  digest, adds the old one to `retired:<record>`, and writes `rows:<record>:<old digest>` with
  the last row of the old shape. `Store::retired_rows` answers that boundary, and the reader
  converts every row at or below it.
- `Newer` when the store's additions extend past the build's or part from them, or when the
  store retired the build's own shape.
- `Foreign` otherwise, such as a store from before the cut.

A store is `Newer` if any record type is, `Unreadable` if any is `Foreign`, `Converted` if any
is `Retired`, `Kept` if any is `Earlier`, and `Ours` otherwise.

### What an addition is

An `Addition` names a record type, a JSON pointer to a properties object in its body schema as
the cut wrote it, and the member. The build's check refuses one whose place is not a properties
object, whose member is already listed there, or whose member a sibling `required` names. The
addition is not part of the digest, which is why the digest scheme did not move to introduce
the rule. The Rust type that writes the member must read its absence as a default, with
`#[serde(default)]`, because rows from before the addition lack it. The entries test checks
every member each kind writes against the cut's schema with the build's additions in place.

A newer store read by an older build is the strict decoding's other side. `deny_unknown_fields`
would fail on a member the older build does not know, so the store refuses that build before
any row is read, from the `additions:` list alone.

### Where converted values live

In memory only. The journal is append-only and a store is never rewritten in place, so a
retired shape's rows stay as they were written, and the build's reader converts each one as it
reads it. The only writes the conversion makes are three `meta` keys, which are the store's
bookkeeping and not records. New rows are written in the build's shape after the boundary.

No kernel record type is retired yet, so no kernel reader exists. The first retirement must
wire its reader into the log reader at `Store::retired_rows`'s boundary, with a fixture store
of the retired shape. The store's own test proves the mechanism on a table whose member is
renamed.

### The baseline and the fixtures

`core/kernel/testdata/record-catalogue.json` is the cut's baseline. The test
`the_build_keeps_the_cuts_baseline` fails when a record type leaves it and the build declares
no addition or retirement that explains the change. Rewriting the file with
`FORGE_UPDATE_CATALOGUE=1` starts a new cut, which sets every installed store aside, so it is a
release decision and not a fix for a failing test.

`make -C cli rust-store-fixture CUT=<cut>` writes the daemon stores after S16's first step,
an owner holding a machine and a start pending under it, as SQL text under
`testing/scenario/testdata/stores/<cut>/`, with each daemon's identity. The text is
deterministic and a test proves it. `every_saved_cut_opens_with_this_build_and_keeps_its_history`
restores each saved cut, opens it with this build, and checks each daemon's identity, the
owner's Lease, the start still in flight, a read of the `machines`, `operation` and `ownership`
Views and the thirteen invariants, before and after the world runs on. Two cuts are saved:
`rule-2026-11-10`, written by the build that introduced the rule, and `m6`, written on 11
November 2026 by the build of `220659ce` that both hosts run.

### What the install check says

`forged --check-store` prints `existing`, `kept`, `converted`, `created` or `replaced`. A newer
store fails the check with `FORGE_STORE_NEWER`, which `forge daemon install` reports as
`FORGE_DAEMON_BUILD_SCHEMA` with the hint that a store is never downgraded. Install adds a note
for a kept store and one for a converted store, beside the existing note for a replaced one.

## Did introducing the rule move a digest

No. `git diff caa5a962 -- core/kernel/testdata/record-catalogue.json` is empty, so no commit
since the installed build `caa5a962` moved the catalogue, and this change does not either. The
digest is the same function over the same text. A store this build creates writes no new
`meta` key while the build has no additions, so the installed build still reads it, and a
store the installed build wrote opens here as `existing`. The next install keeps the store.

## Decisions

Numbered after the [ownership ledger's](ownership-ledger.md#decisions) 33 to 39.

40. **An addition sits beside the cut's shape, not inside its digest.** Taken on 10 November
    2026. The alternative, a digest over the required shape only, would have moved every
    digest once and set every installed store aside. Declaring additions keeps the existing
    digest and lets the check refuse an addition that is not optional.
41. **A store records the additions and retirements it was opened with, in `meta`.** Taken on
    10 November 2026. That is what lets an older build tell a newer store from a foreign one
    and refuse it rather than set it aside.
42. **A downgrade is refused, never set aside.** Taken on 10 November 2026. Setting a newer
    store aside, as every mismatch did before, would start a new identity and adopt every
    machine again over a store that is still good for the build that wrote it.
43. **A retired shape is converted in memory on read, and its boundary is a row.** Taken on 10
    November 2026. The journal stays as written. Only `meta` records which rows predate the
    change.
44. **A cut's fixture is SQL text over S16's first step.** Taken on 10 November 2026. Text is
    small and reviewable, the dump is deterministic, and S16's first step leaves an owner, a
    Lease and an Operation in flight, which is what a kept store must keep.

## Design claims that failed in practice

- **"An additive optional member does not change a digest"** (the review's proposal) could not
  hold for the digest the store already had. The entries table's schema lists every member, so
  any added member changed the text the digest covers. The rule keeps the digest and declares
  the addition beside it instead.
- **"A retired digest gets one tested reader"** said nothing about rows the new build writes
  into the same table. A table holds both shapes once the build writes, so the store records
  the boundary row, and the reader reads by row.

## Gates

- The store's tests: an optional addition keeps a store and an older build then refuses it,
  a retired shape is converted on read with no row rewritten, and a shape the build neither
  writes nor reads is set aside as before (`core/store/tests/history.rs`).
- The kernel's: the build keeps the cut's baseline, and a required member, a renamed member
  and a repeated addition break it while an optional addition keeps it.
- The scenario's: every saved cut opens and keeps its history, a build that adds an optional
  member keeps a cut's store and a build without it then refuses that store with nothing set
  aside, and the dump is deterministic (`testing/scenario/tests/store_history.rs`).
- `forge daemon install` over a kept and a converted store (`daemon_test.go`).

## What's next

1. The first kernel retirement wires its reader into the log reader.
2. The sweeps do not open saved cuts. A kill while a kept store records its additions falls
   inside one `meta` transaction, which is not a journal boundary.
