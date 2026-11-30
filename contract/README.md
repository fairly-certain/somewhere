# Forge app contract

[`openapi.yaml`](openapi.yaml) is the one description of what the Forge core gives its
apps. The [client plans](../clients/core/README.md) say how each client uses it.

- The Go core generates its types, and the gateway's strict HTTP server, from it into
  [`cli/internal/contract`](../clients/cli/pkg/contract) with oapi-codegen.
- The Rust workspace generates `forge-contract`'s wire types from it with typify through
  [`forge-contract-gen`](../core/contract-gen), into the committed
  [`generated.rs`](../core/contract/src/generated.rs). `make rust-contract-check`
  fails when that file is stale, and `forge-contract`'s tests decode every kernel fixture
  and sample strictly. The Rust client core decodes through it.
- Apps generate their own types from it: Swift with swift-openapi-generator
  and TypeScript with openapi-typescript. The Android Kotlin contract module was
  removed on 15 November 2026. It will be generated again when phone work starts.
- [`samples/`](samples) holds JSON that the Go mapping writes. Every app's tests decode
  the same files.

## Today's operations

| Operation | CLI form | Response |
| --- | --- | --- |
| `getVPNStatus` | `forge vpn control-status -o json` | `VPNStatus` |
| `connectVPN` | `forge vpn connect --code-stdin [--attempt ID] -o json`, code on stdin | `VPNStatus` |
| `disconnectVPN` | `forge vpn disconnect -o json` | `VPNStatus` |
| `getGatewayStatus` | `forge vpn status -o json` | `GatewayStatus` |

These are the work VPN gateway's own operations: `forge` reads the gateway directly, and the
gateway serves them on the tailnet. `forged` serves none of them.

A failed command with `-o json` prints an `ErrorResponse` on stdout, exits non-zero,
and still prints the message on stderr. Apps act on `error.code`, not on the message.
The gateway serves the same operations over HTTPS inside the tailnet, at
`https://sw-work-vpn.example.ts.net/v1/…`, for paired devices only (see the
runbook's controller section). There:

- `connectVPN` returns at once with the current state; poll `getVPNStatus`. Without a
  body it connects; with `{code, attempt_id}` it answers that request. A superseded
  request is `409` with `attempt-superseded` and the current state in `error.vpn`.
- `getGatewayStatus` describes the machine from Google Cloud's metadata: project, zone
  and machine type, but no disk, because the metadata has no disk ID.
- An unpaired or revoked device gets `401` with an `ErrorResponse`.
- POST requests need the header `X-Sw-VPN: 1`.

`forged`, the Forge daemon, serves the kernel operations, and nothing else, on the
private Unix socket `~/.local/state/somewhere/sw-api.sock`. Its log, Leases and Views
are in the SQLite database `~/.local/state/somewhere/swd.db`, which it holds locked,
so a second daemon on the same database refuses to start; its daemon ID is in
`swd.id` beside it. Every request needs `X-Sw-API: 1` and no `Origin` header. The
principal is the socket peer's user, `user@host`, from the operating system's peer
credentials; nothing in the request names it.

- The machines list is the `machines` and `hosts` catalogue Views: this host's machines,
  through the local provider, and every enrolled authority's, replicated over the tailnet.
  A host whose newest read failed keeps its last-known machines beside the error, and its
  status says why. A wake or sleep is a `machine.start.v1` or `machine.stop.v1` Intent
  sent to `POST /v1/intents` of the daemon that owns the machine, as `forge fleet wake`
  and the Mac app send it; without an `instance` it acts on that daemon's own.
- A machine's create, provision or refresh is a `machine.create.v1`,
  `machine.provision.v1` or `machine.refresh.v1` Intent, as `forge machine create`,
  `provision` and `refresh` send it. Each is a composite Operation with one child
  `machine.stage.<stage>.v1` per stage, and its journal's progress entries name the stages
  as it reaches them. `machine.delete.v1` deletes a machine; create names it as its
  compensation.
- The work VPN's placement, state, health, a cloud gateway's machine and this computer's
  switch are the `vpn` View, whose rows hold `VPNRow`; replacing the cloud gateway's daemon
  is `vpn.gateway.upgrade.v1`, with `UpgradeResult` as its result. A QA deployment is
  `qa.deploy.v1`, followed through its events.
- `forged` grants nothing itself. Its policy is the shipped default layer, the user layer
  in `~/.config/somewhere/policy.yaml` and the saved approvals in
  `~/.config/somewhere/saved-approvals.yaml`, both beside `forge.yaml` and both read
  when present. The default layer asks a person before any write, and nothing in this
  slice can answer an ask, so without a saved approval for `machine.*` a wake or sleep
  waits on its ask. `forge daemon install` writes the owner's approval for `machine.*`
  into that file when the file does not exist, and never changes it afterwards.
- The init system owns the socket. On Linux `forge daemon install` writes the systemd user
  units `swd.socket` and `swd.service`; on macOS it writes the launchd agent
  `~/Library/LaunchAgents/dev.fairlycertain.somewhere.swd.plist`, whose `Sockets` entry holds the
  socket, and bootstraps it into the user's `gui` domain. The first connection starts
  `forged` through the stable symlink `~/.local/bin/forged`. On macOS `forged` takes the
  socket through `launch_activate_socket`, so the build must use cgo; install refuses one
  that does not. Install keeps each build under
  `~/.local/share/somewhere/daemons/` and repoints that symlink; a running older
  daemon receives give-way, and the next connection starts the new build, which resumes
  from the log. `forge daemon status` shows the build, the units or agent and the daemon
  View row; `forge daemon uninstall` removes the units or agent and keeps the data. The daemon logs to
  `~/.local/state/somewhere/swd.log`. Give-way is
  `POST /v1/operations/{daemon}/intents` with `kernel.operation.give-way.v1`, accepted
  only from the user the daemon runs as. Where no init system passes a socket, such as
  CI, `forged --foreground` serves it itself.
  The Mac app reaches the socket through the Rust client core and runs no forge
  subprocess. Where nothing answers and the CLI wrote no agent, it registers its own
  through SMAppService under the same label.

A machine name with a slash, such as `firecracker/int-1`, is sent as `firecracker%2Fint-1`.

`forge dashboard` serves no contract operation. Its page reads the `machines` and `hosts`
Views from `forged`'s socket and sends wake and sleep as Intents. It can be published on the
tailnet, so it never serves an action itself.

`SOMEWHERE_CONTRACT_LIVE_DIR=<dir> go test ./internal/contract/contracttest -run TestLiveDocuments`
checks documents captured from a real forge, named `<Schema>[.anything].json`.

`--code-stdin` reads one code of at most 128 characters, only when the gateway asks.
It refuses a terminal. `--attempt` makes `connect` refuse with `attempt-superseded` if
the gateway has moved to another code request, without reading the code.

## Kernel operations

The [core platform kernel](../docs/proposals/forge/core-platform/kernel.md) adds these
operations, tagged `kernel`. `forged` serves them on its socket. The gateway's strict
server leaves them out until federation, and `forge dashboard` does not serve them.

| Operation | Path | Response |
| --- | --- | --- |
| `submitIntent` | `POST /v1/intents` | `Operation`; a refusal is `409` with `ErrorResponse` |
| `getIntent` | `GET /v1/intents/{key}` | `Operation` |
| `getOperation` | `GET /v1/operations/{id}` | `Operation` |
| `submitOperationIntent` | `POST /v1/operations/{id}/intents` | `Operation`; a refusal is `409` with `ErrorResponse` |
| `streamOperationJournal` | `GET /v1/operations/{id}/events?after=CURSOR` | `Entry` as server-sent events |
| `streamEvents` | `GET /v1/events?after=CURSOR&view=NAME` | `Entry` as server-sent events |
| `getView` | `GET /v1/views/{name}?cursor=&rows=&bytes=` | `View`; over budget is `413` |
| `getDaemon` | `GET /v1/daemon` | `View`: this daemon's row of the `daemon` View |
| `getSchema` | `GET /v1/schemas/{digest}` | `SchemaDocument` |

`cli/internal/transport` serves these paths and is the Go mapping of the kernel's
records onto the wire types. Its handlers are written over the generated types, not
generated as a strict server; the package comment says why. The machine View takes its
machine as the `machine` query parameter, and `cursor` on `getView` takes a View's
continuation. An event stream frame is one entry: `id` is its cursor, `event` its kind
and `data` the `Entry`. A client resumes with `Last-Event-ID` or `after`. A cursor the
log cannot continue from, or a subscriber too far behind, gets one `resnapshot` frame
whose data is `{cursor, view, budget}`: read that View at that cursor, then the stream
goes on from it.

The `kernel-*.json` samples are the mapping's output for a real start of a machine
through `internal/core` and the fake machine layer. The
[design fixtures](../docs/proposals/forge/core-platform/fixtures/README.md) stay the
instances the apps decode until they are cut over to these samples.
`go test ./internal/contract/contracttest` validates each fixture strictly and decodes it
into the generated Go types, and `cargo test -p forge-contract` checks the generated Rust types.

## Changing the contract

1. Edit `openapi.yaml`. Keep it OpenAPI 3.0, which every generator supports fully.
2. Run `make contract`. It regenerates the Go types and rewrites the samples.
3. Update the Go mapping in `cli/internal/workvpn/contract.go` and
   `cli/internal/workvpn/gcp/contract.go` if needed, and review the sample diff.

`make contract-check`, part of `pre-push`, fails when the generated code or a
sample is stale. Its sample test also fails when Go emits a field the contract does not
declare.

Generator notes:

- Quote a key such as `on`, `off`, `yes` or `no`: a YAML 1.1 parser reads it as a boolean.
- An `integer` with no `format` is a 32-bit `Int` in some generators, where Go uses a
  64-bit `int`. Monotonic integers, such as a journal `seq`, an epoch, a Lease fence and
  the Generations integers, carry `format: int64` so that no client reads them as 32-bit.

Compatibility:

- The contract changes in place. There are no external users, so no window keeps an old
  version, path or alias alive.
- Adding an optional field is compatible. Any change of semantics, such as removing or
  renaming a field or a path, changing its meaning, or adding an enum value, bumps
  `ContractVersion` in the same commit, and every sample, fixture and client follows.
  The enum holds only the current version. The daemon, the Go CLI, the Rust client core
  and the apps each speak that one version and refuse any other.
- Version 2 removed the legacy machine wake and sleep paths under `/v1/machines` and
  their `MachineActionResult`; a wake or sleep is an Intent.
- Version 3 removed `OperationEvent`, `OperationStage` and the provision path
  `/v1/machines/{machine}/provision`: a provision is a `machine.provision.v1` Intent and
  its progress is the journal's entries, which `-o jsonl` prints. The QA deployment watch,
  not a kernel Operation until its slice, streams its own `QAWatchEvent`. The journal
  stream's operation is `streamOperationJournal`.
- Version 4 removed the pipeline, account and AWS session paths `/v1/qa/pipelines`,
  `/v1/accounts`, `/v1/accounts/{account}`, `/v1/aws/session` and `/v1/aws/sync`. The
  daemon observes them on a schedule into the `pipelines`, `accounts` and `aws` Views,
  whose rows hold `Pipeline`, `Account` and `AWSSession`, and folds their alerts into the
  `notifications` View. Storing an account is an `accounts.set.v1` Intent, whose secret is
  a one-time answer to its interaction, and a sync is an `aws.sync.v1` Intent with
  `AWSSync` as its result. `kernel.operation.trigger.v1` reads a recurring Operation early.
  `PipelineList`, `AccountList` and `AccountValues` went with the last commands that
  printed or read them; `kernel-view-pipelines` and `kernel-view-notifications` are the
  Views' samples.
- Version 5 removed the QA read paths `getQAAccess` (`/v1/qa/access`), `listQADeployments`
  (`GET /v1/qa/deployments`), `getQARunning` (`/v1/qa/running`), `getQANamespace`
  (`/v1/qa/namespaces/{namespace}`) and `listQABuilds` (`/v1/qa/builds`). The daemon
  observes the environment status service, the Jenkins deployment history and GitLab's
  published tags on a schedule into the `qa-namespaces`, `qa-running`, `qa-deployments` and
  `qa-builds` Views, whose rows hold `QAEnvironment`, `QAServiceStatus`, `QADeployment` and
  `QABuild`; the `namespace` View of `<environment>/<namespace>` composes them as one
  `Observation` per service, field and meaning (`intended`, `last_deployed`, `running`) with
  their `Contradiction`s, and `qa-access` holds one `QAAccess`. `QADeployment` gains
  `branch`, `QABuild` gains `published_at`, `Observation` gains `service`, `field`,
  `observed_at`, `received_at` and `freshness`, and `QAAccess` no longer requires
  `contract_version`, since it is a row. The deployment submission (`POST
  /v1/qa/deployments`) and `watchQADeployment` stay hosted. `kernel-view-namespace` and
  `kernel-view-qa-*` are the Views' samples.
- Version 6 removed the hostname rule and client check paths `listRules` (`GET /v1/rules`),
  `changeRule` (`POST /v1/rules/{action}/{name}`) and `checkHostname`
  (`GET /v1/client/check`). The daemon observes the gateway's rules on a schedule into the
  `rules` View, whose rows hold `HostnameRuleRow`; a change is a `vpn.rule.change.v1`
  Intent (`action` add, remove, exclude or unexclude, and `name`), a person's write that
  asks under the default layer because it changes routing for every device, with
  `HostnameRules` as its result; the check is a `vpn.client.check.v1` Intent (`host`), a
  read, with `HostnameCheck` as its result. `forge vpn rules -o json` still prints
  `HostnameRules`, now from the View. `kernel-view-rules` is the View's sample and
  `rules-added` the change's result for an added name.
- Version 7 removed the last hosted paths, the `desktop` tag with them: `watchVPN`
  (`GET /v1/vpn/events`), `getVPNPlacement` (`GET /v1/vpn/placement`), `startVPNPlacement`
  (`POST /v1/vpn/placement/start`), `upgradeGateway` (`POST /v1/gateway/upgrade`),
  `listMachines` (`GET /v1/machines`), `submitQADeployment` (`POST /v1/qa/deployments`)
  and `watchQADeployment` (`GET /v1/qa/watch`). The daemon reads the gateway and this
  computer's switch into the `vpn` View, whose rows hold `VPNRow` (`placement` with
  `VPNPlacement`, `gateway` with `GatewayStatus`, `switch` with `VPNSwitch`), and a client
  follows it by cursor as it follows every View. Starting an installed gateway is the
  gateway step of `vpn.setup.v1`. `vpn.gateway.upgrade.v1` (`binary`) is a person's
  idempotent write that asks, with `UpgradeResult` as its result. `qa.deploy.v1`
  (`namespace`, `apps`, `branch`, `plan_digest`, `services`) is a person's non-replayable
  write that asks, submits the plan's exact tuple per service and waits on the deployment
  history; the `qa-deployments` View lists the deployments in flight with their Operation.
  The machines list is the catalogue Views. `QASubmission`, `QAWatchEvent`, `Fleet` and
  `VPNPlacement` stay as the documents `forge qa submit`, `forge qa watch`, `forge fleet`
  and `forge vpn placement` print. `kernel-view-vpn` is the View's sample.
- Version 8 changed the meaning of the ownership View's rows (F192): an unknown no owner
  holds keeps the Lease it took, and the View lists that Lease as an `unknown` row whose
  `owner` is null, its `OwnershipUnknown` naming the Operation, whose next action is
  `kernel.resource.resolve.v1` on that Operation itself. `OwnershipStanding.unknown`,
  `OwnershipUnknown` and `OwnershipRow.owner` say so; no field or value is added.
- Codes and other secrets appear only in request bodies or on stdin, never in samples,
  URLs, arguments or logs.
