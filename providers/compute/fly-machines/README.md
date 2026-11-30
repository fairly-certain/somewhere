# Fly Machines

This provider enrols existing Linux amd64 Fly Machines in one Fly app. It lists
the configured Machines and can wake or stop them. Somewhere uses each native
Machine ID as its resource name, so two Fly Machines with the same display name
remain distinct.

## Set up an instance

Use an existing dedicated Fly app. Select Machines that use `restart.policy = "no"`,
have auto-destroy disabled, and have no scheduled starts or services. Require
`rootfs.persist` to be `restart` or `always` so a stop and wake preserve the
root filesystem. Keep Fly deployments, other automation and operators from
updating or transitioning these Machines while Somewhere manages them. Use a long-running image process
so Fly's observed state can settle after each transition.

Record each Machine's ID and current version from
`fly machine status <id> -a <app> --json`. Use a deploy token scoped to that app and store it as
`FLY_API_TOKEN` in the host's private Somewhere `secrets.env`. The broker injects
it for requests to the Machines API. [Fly access tokens](https://docs.fly.io/security/tokens/)

From the Somewhere checkout, install the dependencies and build the bundle.

```sh
bun install --frozen-lockfile
sw provider install providers/compute/fly-machines --instance fly-demo
```

Fill in the registered instance with the existing app, IDs and versions. The
installer uses this list format for a fresh configuration. Up to 16 Machines
can be enrolled.

```toml
[[instances]]
id = "fly-demo"
kind = "fly-machines"

[instances.configuration]
app = "my-dedicated-app"
machines = [
  { id = "1857156b526dd8", version = "01HEPA330HZ37A78TK080NAK1M" },
]
```

Apply the broker policy entry printed by the install command. Once the daemon
has loaded the bundle and its configuration, find Machines in `sw fleet` and
use `sw machine wake fly-demo/1857156b526dd8` or
`sw machine stop fly-demo/1857156b526dd8`.

## Lifecycle and limits

- Each transition checks the pinned version and acquires that Machine's Fly
  lease before sending the lifecycle request. A separate read confirms the
  desired state. A lost reply is reconciled from Fly state. A transitional
  state or a still-held lease keeps recovery pending. A lease left by a lost
  reply expires after 30 seconds. [Fly Machines leases and lifecycle](https://docs.fly.io/machines/api/machines-resource)
- Changing the Fly configuration can change the version. An updated Machine
  needs an explicit version change in the Somewhere instance configuration.
  Complete any pending transition before re-enrolling it. The default
  evidence-only class can leave the outcome unknown if Fly cannot confirm the
  pinned Machine and its state.
- The provider covers inventory, start and stop. Machine creation and deletion,
  guest exec, workspace access, previews, snapshots and provisioning are
  outside this bundle's scope. Fly bills for Machines and attached storage.
- Leave allocation capacity unset. The placement planner can consider an instance
  without checking its enrol-only constraint.

## Verify locally

```sh
bun test providers/compute/fly-machines
bun providers/compute/fly-machines/test/conform.ts
```

The second command requires `sw-conform`, `sw-broker` and OpenSSL. It compiles
a fixture-specific bundle and uses an HTTPS server bound to loopback with
test credentials. The conformance runner checks timeout, cancellation,
duplicate transition and recovery after process restart. The generic
created-resource and kill-point cases require an allocator. The generic runner
exits 1 for the resource-leak skip when it allocated no machines. The fixture
requires the declared lifecycle cases to pass and checks that no lease or
running machine remains. Qualification against a live Fly app is pending.
