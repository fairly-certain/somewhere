# Browser checks and Chromium

Read this guide for this task. Read `~/stack/AGENTS.md` for shared rules.

- `agent-browser` is the canonical browser CLI. Start by reading its version-matched instructions with
  `agent-browser skills get core`; do not copy a static skill from `node_modules`. Give every agent/task its own
  session with `export AGENT_BROWSER_SESSION="$(agent-browser session id --scope worktree --prefix task)"`, then
  use `agent-browser open http://localhost:30000/`, `agent-browser snapshot -i`, refs such as
  `agent-browser click @e3`, and re-snapshot after page changes. `agent-browser screenshot x.png` lands in
  `~/stack/shots/`. Close the session when finished. Prefer this for clicking through the UI.
  It runs Playwright's Chromium via `AGENT_BROWSER_EXECUTABLE_PATH`; do not run `agent-browser install`
  (there is no arm64 Linux build to download). If commands time out, the background daemon is stale:
  `agent-browser close; pkill -f "agent-browse[r]"` and retry. Use `close --all` only when intentionally stopping
  other agents' sessions. Screenshot paths are relative to
  your cwd unless absolute; use `~/stack/shots/<name>.png`.
- `stack shot <url> [name]` saves a full-page PNG to `~/stack/shots/`; read the image to verify layout.
- Forge registers `chrome-devtools` at user scope for Claude Code, Codex, OpenCode, pi and oh-my-pi.
  They all call `~/.local/bin/forge-chrome-devtools-mcp`, using the version pinned by the host's
  `toolchain.chrome_devtools_mcp`. Each session launches a headless browser with a temporary isolated
  profile; authenticate using the local test account instructions above. Use it for console errors,
  network inspection and performance traces. Claude Code also has the Playwright MCP.
  Update from the host with `forge machine sync-agent-tools <machine>` and restart client sessions
  (pi can use `/reload`). `--all` updates running machines on the selected provider and skips stopped
  machines and seed snapshots. Do not add floating `@latest` registrations. Set
  `SOMEWHERE_CHROME_EXECUTABLE_PATH` to select a browser explicitly; otherwise the launcher discovers
  Chrome/Chromium on PATH and then the guest's Playwright Chromium cache.
- Node runs with `NODE_OPTIONS=--max-old-space-size=4096` machine-wide (zshrc + `~/.stackrc`); large
  TypeScript/Vite builds exceed the 2 GB default. Raise it per command (`NODE_OPTIONS=--max-old-space-size=6144 ...`)
  rather than retrying blindly.
- Run repository typechecks, linters, and test suites directly inside the guest via `workspace.run.v1`,
  `forge run <machine> <repo> <script>`, or `forge exec <machine> --repo <repo> -- <command>` before claiming a change is done.

## Playwright and Chromium

Playwright browsers live in the shared cache `~/.cache/ms-playwright` (arm64 Linux builds).
Base machines ship Chromium for the frontend's pinned `@playwright/test` version. Rules:

1. Always run Playwright through the repo's own dependency so the browser build matches:
   `cd ~/stack/frontends/frontend && pnpm exec playwright test ...`
2. If you see `Executable doesn't exist at ~/.cache/ms-playwright/chromium-XXXX/...`, fetch the
   matching build for that repo; never download a random Chromium:
   `pnpm exec playwright install chromium` (add `--with-deps` if it complains about shared libraries;
   that needs sudo, which is passwordless here).
   The frontend's Playwright 1.54.1 ZIP extractor can stall under Node 26. Provisioning uses the
   selected Node 22 for this browser tooling. From the frontend directory, retry with
   `mise exec 22 node node_modules/@playwright/test/cli.js install chromium`.
   Keep Node 26 as the frontend default.
3. To check what is installed vs required: `ls ~/.cache/ms-playwright` and
   `pnpm exec playwright --version`.
4. Headless only. There is no display server. Do not pass `--headed` or `--ui`; use
   `--reporter=list` and `--trace on` when debugging, and read traces with
   `pnpm exec playwright show-trace --help` output or by copying the trace from the guest with SCP using its Forge SSH alias.
5. Only Chromium is installed. If a test project asks for Firefox or WebKit, install it the same
   way (`pnpm exec playwright install firefox`) rather than skipping the project silently.
6. `PLAYWRIGHT_BROWSERS_PATH` is unset on purpose so every repo shares the default cache.
7. The machine runs Ubuntu 26.04, which Playwright does not list yet. The shell exports
   `PLAYWRIGHT_HOST_PLATFORM_OVERRIDE=ubuntu24.04-arm64` so installs and launches work. If you see
   `Playwright does not support chromium on ubuntu26.04-arm64`, that variable is missing from your
   environment (e.g. a bare `sh` or a service); set it explicitly rather than changing the OS.
