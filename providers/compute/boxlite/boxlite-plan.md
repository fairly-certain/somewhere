# BoxLite integration plan

1. Qualify BoxLite 0.15.0 on Linux. Prove a jailed KVM boot, atomic name uniqueness, identity across an API crash, command exit and cleanup.
2. Add a private Unix bridge around the embedded BoxLite SDK, then connect it to the Somewhere provider SDK. Prove scoped ownership, stable inventory, durable effect recovery and exact deletion.
3. Run the existing Somewhere conformance suite using a disposable bridge and real microVMs. Document supported placement and command options and confirm cleanup.

## What's Next

Use the live conformance result to decide whether to offer BoxLite as an opt-in provider.
