# Writing a provider kind with sw-sdk

A provider kind teaches Somewhere to make and run machines somewhere new: a cloud, a local
tool or a remote API. You write it in a Cargo package of your own, outside the Somewhere
checkout. The package has one Somewhere dependency, `sw-sdk`, and one implementation of one
trait, [`Kind`]. The SDK turns that implementation into the five traits the daemon calls,
into the process protocol the daemon speaks to a kind's executable, and into the bundle's
manifest. Nothing else describes the kind, so the code and the manifest cannot drift.

## The two tiers

A kind that Somewhere ships, such as Firecracker, is compiled into `swd`. Every other kind runs
as a bundle: its own executable, which `swd` starts as a supervised process in a box. A
kind you write is a bundle. A bundle you build and install yourself is operator-trusted: it
runs as your user, with a view of the filesystem that hides the daemon's state and socket.

A bundle someone else wrote installs prebuilt and signed, untrusted. Its publisher signs it with
`sw provider sign <directory> --key <key>`; the operator trusts the key with
`sw provider signer add <principal> <key.pub>` and installs it with
`sw provider install --untrusted <directory>`. It runs in the second tier: its private
directory and `/usr` read-only and nothing else, every namespace unshared, and the memory, CPU
and processes in [`Describe::resources`] within the operator's ceilings. It may name HTTPS
destinations only, no Unix socket. Its words reach an agent bounded and labelled as yours, and
its kind is evidence-only until a person raises its class for that build with a passing
conformance report. macOS runs no untrusted bundle.

A provider bundle's process has no network of its own: a TCP connect fails in its box. It
reaches the outside only through [`Net`]: a Unix socket through the daemon's own client, or
an HTTPS service through the broker, which adds the credential. The process never holds a
token, and nothing in your code reads one.

## The steps

```text
sw provider new ~/kinds/acme --kind acme
cd ~/kinds/acme && $EDITOR src/main.rs conform.yaml
sw provider conform ~/kinds/acme
sw provider install ~/kinds/acme --instance acme
```

`sw provider new` writes `Cargo.toml`, `Cargo.lock`, `src/main.rs` (a kind that lists
nothing, with each method's duty in a comment), `conform.yaml` and this guide. Its
`Cargo.toml` names `sw-sdk` as a Cargo git dependency on a Somewhere checkout, pinned to one
commit. The executable's name is the bundle's name, and the first author is its publisher.
Use only what `sw-sdk` re-exports: `sw_sdk::serde`, `sw_sdk::serde_json`,
`sw_sdk::schemars` and `sw_sdk::jiff`. Derive your configuration's traits through them:

```rust,ignore
#[derive(Debug, sw_sdk::serde::Deserialize, sw_sdk::schemars::JsonSchema)]
#[serde(crate = "sw_sdk::serde", deny_unknown_fields)]
#[schemars(crate = "sw_sdk::schemars")]
pub struct Config {}
```

`src/main.rs` ends with one line:

```rust,ignore
sw_sdk::main!(Acme);
```

With no argument the executable serves the protocol on its standard input and output. With
`manifest <directory>` it writes `manifest.json` and `schemas.json` there.

`sw provider conform` builds the kind with `cargo build --release --locked`, writes its
manifest, starts its executable in the box `swd` uses, and runs every conformance line
through it. It exits 0 when no part failed or was skipped.

## The trait

```rust,ignore
impl Kind for Acme {
    type Config = Config;            // its JSON Schema is the manifest's configuration
    const NAME: &'static str = "acme";
    const VERBS: &'static [Verb] = &[Verb::Inventory, Verb::Allocate, Verb::Delete];
    fn describe() -> Describe { /* constraints, destinations, readiness steps */ }
    fn configure(config: Config, setup: Setup) -> Result<Self, Refusal> { /* ... */ }
    async fn list(&self, cx: &Read, query: Query) -> Result<Page, Error> { /* ... */ }
    async fn lookup(&self, cx: &Lookup, attempted: Attempted) -> Result<Found, Error> { /* ... */ }
    async fn allocate(&self, cx: &Effect, request: Allocate) -> Result<Made, Error> { /* ... */ }
    async fn delete(&self, cx: &Effect, target: Delete) -> Result<Gone, Error> { /* ... */ }
}
```

You must write `describe`, `configure`, `list` and `lookup`, and one method for each verb you
declare.

| Verb in `VERBS` | Methods | Declare with |
| --- | --- | --- |
| `Inventory` | `list` | Always served |
| `Allocate`, `Delete` | `allocate`, `delete` | Both or neither |
| `Start`, `Stop` | `start`, `stop` | Both or neither |
| `Run` | `run` | Alone |
| `Capture`, `Restore` | `capture`, `restore`, `retire` | Both or neither |

Every verb method has a default. The default refuses `SW_PROVIDER_ACTION_UNSUPPORTED`
before any effect. The SDK serves only the verbs you declare. If you declare a verb and leave
its method at the default, conformance fails.

`describe().ready` names your readiness steps, in order, and `check` reads one of them. A kind
with no steps has no checklist. `adopt` is for a kind that fences its machines by owner. The
default has nothing to move.

The SDK checks a create's or a restore's spec against your constraints, as the instance's
configuration narrows them, before your method is called.

The receipts are K1's: `Made` and `Gone` are `AllocationReceipt`, `Moved` is
`TransitionReceipt`, and `Captured` is `CaptureReceipt`, for a capture, a restore and a retire.

## The rules

1. **One idempotency key.** `cx.key()` is the attempt's key. Send it as the provider's
   idempotency key with every write. The same attempt can call your method again after a
   lost answer or a killed process. The provider must then answer the first write's result,
   not do the write a second time. Set `repeated: true` in the receipt when the provider says
   it answered an earlier write.
2. **Lookups from the provider, never from memory.** `lookup` is how the daemon finds what
   a write did when its answer was lost. Your process may have been killed and started
   again. Read the provider's record of the key, such as its operations endpoint. Answer
   `Found::completed(receipt)` when the write happened, with the receipt the write gave: the
   same resource ID and Generation. Answer `Found::absent(proof)` only when the provider
   proves the write did not happen. The proof names the read, for example "acme at revision
   41 holds no write under key 3f…". An empty proof is read as unknown. Answer
   `Found::unknown(why)` when you cannot say. A write the provider refused did nothing, so
   its lookup is absent. `Found::absent_from_state` is for a start or a stop, whose target
   state proves it.
3. **Refuse before any effect.** Check what you can before the first write to the provider,
   and refuse with a [`Refusal`] that names the reason, the action and the resource:

   | Case | Reason |
   | --- | --- |
   | No machine has the name or ID | `SW_PROVIDER_TARGET_ABSENT` |
   | The name is taken | `SW_PROVIDER_RESOURCE_EXISTS` |
   | The machine's Generation is not the one the request names | `SW_PROVIDER_TARGET_CHANGED` |
   | The machine's state does not admit the verb | `SW_PROVIDER_ACTION_UNSUPPORTED`, from `Verb::admit` |
   | The attempt's key made another write | `SW_PROVIDER_KEY_CONFLICT` |
   | The provider refuses the credential, such as a `401` | `SW_PROVIDER_CREDENTIALS_EXPIRED` |

   `Verb::admit(name, &standing)` and `RestoreInto::admit(&standing)` build the state
   refusals the suite expects, naming the state and the constraint. A refusal tells the
   daemon that nothing happened.
4. **Lost answers are unknown.** If a write was sent and no answer came, or the provider
   failed with a 5xx status, return `Error::OutcomeUnknown` with the action, the attempt's
   operation `cx.attempt.operation` and the cause. The daemon then asks `lookup`.
5. **Names and states.** A machine's name is the caller's. Its `ResourceId` is stable while
   the machine exists, and a machine made again under the same name has another ID and a
   later Generation. The Generation moves on every change of the machine's state or
   identity, and never moves back. A delete names a machine by ID at the Generation the
   caller read. A start of a running machine and a stop of a stopped one change nothing and
   succeed. A delete and a capture take a stopped machine, and a run a running one.
6. **An instance sees only its own.** Two instances of your kind can share one provider
   account. Label what an instance makes with `setup.instance`, list only machines with its
   label, and refuse another instance's capture as `SW_PROVIDER_TARGET_ABSENT`.
7. **A listing that failed is not an empty one.** When a read fails, answer a page whose
   coverage is `CoverageStatus::Unavailable` and not complete. When only one machine's read
   fails, keep the others and add a coverage line for that machine. A kind that lists every
   machine in one request fails the whole read; the suite finds that out itself. A listing
   refused for its credential refuses `SW_PROVIDER_CREDENTIALS_EXPIRED`.
8. **A run's lookup is never absent.** A command leaves nothing in a machine's state to read.
   The SDK reads an absent answer for a run as unknown. A non-zero exit is an answer: return
   `Ran::Exited(status)`. A machine that is not running answers `Ran::NotRunning` and nothing
   runs.

## Reaching the provider

`Setup::net` is the kind's only way out. Declare each destination in `describe()`:

- `Destination::https(name, base, account, credential)`: an HTTPS service at `base`, such as
  `https://api.acme.com`. `account` names where the person keeps its secret: an environment
  variable's name in capitals, or `<account>/<field>` in Somewhere's accounts store. `credential`
  says how the broker adds it: `Credential::Bearer`, `Credential::Header(name)` or
  `Credential::Basic { user }`.
- `Destination::unix(name, pointer, default)`: a Unix socket at the configuration's string
  at `pointer`, else `default`. `net.unix(name)` gives a client.

`net.http(name, request)` sends one request. Build it with `Request::new(method, path)`,
`.json(&value)` and `.header(name, value)`, such as `.header("Idempotency-Key", cx.key())`.
The path is relative to the destination's base. The answer is `HttpResponse` whatever its
status: read `status`, `body` and `header(name)`. Send no `Authorization` header: the broker
adds the credential and refuses a request that carries its own. A refusal of the broker's own
is `403` with a JSON body that names a `SW_ACCESS_*` reason. An `Err` from `http` means no
answer came.

A request to a name you did not declare fails in the SDK before anything is sent.

### Streaming transfers

Buffered `net.http(...)` exchanges keep a strict in-memory `request.limit` cap (default 4 MiB) and fail with `SW_BROKER_BODY_LIMIT` when exceeded. For large file transfers, stream bytes in O(1) memory through `sw-broker`:

- `Request::upload_file(path)` and `Request::upload_range(path, offset, len)` stream file bytes directly to the broker without buffering the full payload in memory.
- `Request::download_to(path)` and `Request::download_bounded(path, max_bytes, expected_sha256)` stream bounded responses onto disk with optional digest verification.
- `net.http_stream(name, request)` returns a `StreamResponse` (`next_chunk()` / `write_to(sink, max_bytes)`), and `net.download_into(name, request, sink, max_bytes)` streams straight into any `AsyncWrite` sink while enforcing `SW_BROKER_BODY_LIMIT`.
- Advertise `binary_stream: true` in `TransferCapabilities` only when bytes genuinely stream over the broker or native channel, never on an exec-fallback or buffered adapter.

## conform.yaml

| Member | Meaning |
| --- | --- |
| `configuration` | The instance configuration the run uses |
| `spec` | What the suite creates, when not the kind's default |
| `seeded` | A machine the instance lists before the run. Without it, the run makes one when the kind allocates |
| `no_partial` | Why one machine's read cannot fail alone. The run finds this out itself, so most kinds leave it out |
| `credentials` | For each HTTPS destination, the name of the environment variable that holds its secret. `forge` reads it and gives it to the run's broker |
| `roots` | A PEM file of extra TLS roots for the run's broker: a test server's only |

## What the conformance lines check

Each line has parts. A part passes, fails, is skipped, or is "not declared" when your kind does
not declare what it needs. The run passes when no part failed or was skipped.

| Line | What it checks | Usual cause of a failure |
| --- | --- | --- |
| `inventory_identity` | A machine reads the same ID and Generation twice, and one made again reads a new Generation | A Generation that does not move, or an ID made from the name |
| `unsupported_actions` | A spec outside the constraints, a delete of a running machine and the actions each machine lists | A state refusal with another reason, or with no action or constraint |
| `timeout`, `cancellation` | A write held before or after its effect, then looked up | A lookup that answers from memory, or an absence with no proof |
| `duplicate_intent` | A write asked twice under one key does it once and says `repeated` | No idempotency key sent, or `repeated` left false |
| `ambiguous_remote_outcome` | A write whose answer is lost is found by its lookup | The lookup does not read the provider's record of the key |
| `exact_target_deletion` | A delete at another Generation, of an ID nobody has, and of one machine of two | `TARGET_CHANGED` and `TARGET_ABSENT` swapped, or a delete by name |
| `partial_observation` | A listing whose reads fail answers incomplete coverage, never a stale page | A failed read answered as an empty, complete page |
| `lookup_after_restart` | A new instance, in a new process, finds the first one's writes | Memory in the process, or another instance's machines |
| `capture_and_restore` | Capture, restore into a new machine and in place, retire, and another instance's capture refused | No instance label on captures, or a retired capture still restorable |
| `run_command` | An exit status is an answer, a stopped machine runs nothing, a run's lookup is never absent | A non-zero exit returned as an error |
| `file_transfer` | Capability truthfulness (`binary_stream`), unsafe-path refusal, stopped-machine `NotRunning`, and staged round-trip SHA-256 integrity | Claiming `binary_stream: true` on a fallback adapter, accepting `..`/symlink escapes, or mutating a target on digest mismatch |
| `broker_channel` | A machine made with a broker channel keeps it | Only for a kind whose constraints take a channel |
| `readiness` | The steps are the manifest's, each answers, and an unknown step is refused | A check that panics or never answers |
| `killed_mid_call` | For each write, the process is killed after each of its exchanges; the lookup then answers completed, or absent with proof and the write asked again leaves one result | A write that is not idempotent by its key, or a lookup from memory |
| `credentials_expired` | With the credential refused, a listing and a create refuse `SW_PROVIDER_CREDENTIALS_EXPIRED`, and the create's lookup is absent | A `401` read as an empty page or an unknown outcome |
| `resource_leaks` | The suite's machines are gone at the end | A delete that leaves the machine |

## Testing

`sw_sdk::factory::<Acme>()` is the kind's factory, which runs in your own tests with no
process.
