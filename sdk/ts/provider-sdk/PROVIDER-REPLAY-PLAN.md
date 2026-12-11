# Provider replay pilot

## Phase 1. Explore a lost start reply

Run `bun run --cwd sdk/ts/provider-sdk test:replay --runs 200 --seed 41` from the workspace root after `bun install --frozen-lockfile`.

The shared test drives Fly Machines and Boat through their real lifecycle methods and existing fake upstream APIs. The upstream applies the start, then the fixture loses the reply and hides the evidence that would confirm the write. Tear varies the order of reopening the provider, reading stale inventory and attempting reconciliation. Each run then reveals the upstream evidence and checks that the original attempt recovers the running resource at a newer generation. The request log and upstream state guard against an extra start.

The negative controls remove Fly’s pending-on-live-lease check and let Boat report proven absence when its operation ledger cannot be read. The combined scenario must reject both changes at the stale-recovery invariant. The ordinary provider tests still cover the healthy path and the vendor-specific contracts.

On Linux with Bun 1.3.14 and Tear 0.3.0, seed 41 passed 200 runs for each provider. Each deliberate regression shrank to a four-step failure after reopening the provider. Tear replayed each failure twice with the same assertion.

## What's Next

Add a Unix bridge fixture after comparing this pilot with the overlap in the existing conformance suite. Evaluate each provider according to the capabilities it declares and keep live qualification in the existing conformance workflow.
