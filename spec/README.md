# Somewhere TLA+ models

These are the five TLA+ models of Somewhere's concurrent flows. Each model has a `.cfg` file that names its safety rules under `INVARIANTS`.

| Model | What it covers | Rules |
| --- | --- | --- |
| [OperationFlow](OperationFlow.tla) | One request, one resource and at most one child Operation: authority, intent, lease, asks, publication, one recovery retry, and the Lease an unknown keeps until a person resolves it | 11 |
| [CoreLifetime](CoreLifetime.tla) | The core's lifetime over two epochs: store lock, recovery, serving, handover, crash and restart | 12 |
| [ClientIntent](ClientIntent.tla) | A client's Intent for one root key against one owning daemon, with one same-key retry | 10 |
| [ObservationFlow](ObservationFlow.tla) | One observation source, one row, one token and two reads. Opening a View has no effect on the source | 7 |
| [TicketFlow](TicketFlow.tla) | One ticket machine, one provider and one sequential provisioning plan | 7 |

## Check the models

Run `make statecharts`. It runs `tools/scripts/statecharts.sh`, which copies every `.tla` and `.cfg` file here to a scratch folder and checks each model with TLC.
TLC checks the rules in the model's `.cfg` and checks for deadlock. The script downloads the pinned TLC jar once into the user's cache and refuses it if its SHA-256 does not match.
TLC writes nothing in this folder.

## The Rust checks of the same rules

The Rust daemon is held to the same rules. `sw_scenario::statechart` (`testing/scenario/src/statechart/`) has one `Rule` for each of the 47 rules that the `.cfg` files name.
The test `every_rule_a_cfg_names_has_its_check` in `testing/scenario/tests/statechart.rs` reads all five `.cfg` files in this folder.
It fails when a `.cfg` names a rule that has no `Rule`, when no `.cfg` names a `Rule`, or when a sixth model appears without its checks.
Run it with `cargo test -p sw-scenario --locked --test statechart`. The other tests in that file check the rules over the scenario files' journals and the stores that the gates keep.

## The rule for new mechanisms

A new concurrent mechanism, such as edges, has a model before it has code.
Add the model and its `.cfg` here, and add a `Rule` for each of its rules in `sw_scenario::statechart`.
