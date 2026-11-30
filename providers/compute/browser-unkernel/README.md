# `browser-unkernel` (Experimental)

Experimental Somewhere compute provider that turns browser tabs running [`unkernel`](https://github.com/pithings/unkernel) (Linux 7.x compiled to WebAssembly + Alpine 3.24 `aarch64` userland + 9p `/workspace`) into live Somewhere machines.

The local bridge and provider sources below describe the prototype. Browser tabs can suspend and disconnect, so this is for disposable workspaces.

## Quick start

1. **Fetch the Alpine image once and start the local bridge:**

```bash
cd providers/compute/browser-unkernel/bridge
bun install
node -e 'import("unkernel/node").then(m => m.fetchDistro("alpine")).then(console.log)'
bun run start
```

2. **Open one or more browser tabs** (Chrome/Edge 137+, Firefox 153+, Safari 27+):

- `http://127.0.0.1:4321/` (boots Alpine Linux in ~250 ms and connects outbound over WebSocket)
- `http://127.0.0.1:4321/?id=tab-two`

3. **Install the provider bundle into Somewhere:**

```bash
(cd providers/compute/browser-unkernel && bun install && bun test && bun run build)
sw provider install providers/compute/browser-unkernel --instance browser
```

Restart `swd`, then verify:

```bash
sw provider list
sw exec browser/tab-two -- sh -c 'uname -a; cat /etc/alpine-release; ls -la /workspace'
sw mcp call workspace.list.v1 '{"machine":"browser/tab-two"}'
sw mcp call workspace.read.v1 '{"machine":"browser/tab-two","items":[{"path":"README.md"}]}'
```

## Notes

- Tabs report `document.visibilityState` live: switching away from a tab flips it to `paused (hidden)` and causes `workspace.*` calls to refuse cleanly with `SW_WORKSPACE_AT_REST`.
- `bridge/server.ts` serves both `http://127.0.0.1:4321` (with `COOP`/`COEP` headers and HTTP `Range` support for `alpine.erofs`) and `unix:///tmp/sw-browser-space.sock` (reached by `sw-kind-browser-unkernel` through `swd`'s `deps.http` Unix socket proxy).
