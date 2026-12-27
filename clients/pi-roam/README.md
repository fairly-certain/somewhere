# Somewhere for Pi Roam

A [Pi Roam](https://pi.dev) plugin with two parts:

- **Somewhere machines** are places to work in Pi. A session on one runs its agents' tools, files and terminals there.
- **The Compute Room** shows machines with their hourly cost, providers with what is left of an allowance, pending
  decisions and recent failures. Its Admins wake and sleep machines; agents only read it.

**Install:** Pi's Plugins page → Add plugin → this folder's full path. It needs `somewhere` and a running `swd` on the
device Pi runs on.

## Machines

**Add one:** Settings of a place → New → Machines → Somewhere machine. Only an owner of the Pi can: it gives whoever may
use that place commands on the machine. Then choose it as a session's or a project's location.

### How it works

The first use puts two files in `~/.local/share/pi/bridge` on the machine: Pi's helper (`pi-env`) and `bridge.mjs`, a
WebSocket server that starts one `pi-env serve` per connection. `sw machine forward` brings its port to this device.
Pi's server and each session's worker connect to it.

- The bridge listens on every interface, as Somewhere's forwards to cloud machines need. A new random secret in the
  address guards it. The secret goes over by `sw fs write --stream` and the bridge deletes the file once read.
- Each Pi gets a bridge of its own, which ends 15 minutes after its last use.
- Deleting the machine in Pi ends its bridge. It never stops, wakes or destroys the Somewhere machine.

### Limits

- Linux machines with Node.js.
- A sleeping machine shows as unavailable. Wake it with `sw machine wake` or in the Compute Room: waking can cost money.

## Compute Room

One per Pi, at Global. The server reads `swd`'s Views and `somewhere status` every 20 seconds. A cloud machine that several
enrolled daemons report shows once. Open the room at Global to wake and sleep machines: opened through a project or a
session, a thing from above gives no more than Participant.

## Develop

The plugin runs in Pi's Node and is checked with Pi's own tools, so it is no member of this repository's Bun workspace.
Link a Pi's `node_modules` here (on macOS `~/Library/Application Support/Pi/runtime/<hash>/pi-roam/node_modules`), then
`npm run check` and `npm test`.

`npm run build` after editing `bridge.mjs`. `npm test` runs without a machine; for the real thing, name a machine you can
spare: `SOMEWHERE_TEST_MACHINE=boat/<name> npm test`. It runs Pi's own contract tests for machines.
