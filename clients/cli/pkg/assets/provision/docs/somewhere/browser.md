# Browser checks and Chromium

Read this guide for this task. Read `~/stack/AGENTS.md` for shared rules.

- `agent-browser` is the canonical browser CLI. Start by reading its version-matched instructions with
  `agent-browser skills get core`; do not copy a static skill from `node_modules`. Give every agent/task its own
  session with `export AGENT_BROWSER_SESSION="$(agent-browser session id --scope worktree --prefix task)"`, then
  use `agent-browser open http://localhost:30000/`, `agent-browser snapshot -i`, refs such as
  `agent-browser click @e3`, and re-snapshot after page changes. `agent-browser screenshot x.png` lands in
  `~/stack/shots/`. Close the session when finished. Prefer this for clicking through the UI.
  It uses the browser selected by `AGENT_BROWSER_EXECUTABLE_PATH`. If the commands time out, close and
  reopen your own named session. Screenshot paths are relative to the current directory unless you
  provide an absolute path, such as `~/stack/shots/<name>.png`.
- `stack shot <url> [name]` saves a full-page PNG to `~/stack/shots/`; read the image to verify layout.
- Somewhere registers `chrome-devtools` at user scope for Claude Code, Codex, OpenCode, pi and oh-my-pi.
  They all call `~/.local/bin/forge-chrome-devtools-mcp`, using the version pinned by the host's
  `toolchain.chrome_devtools_mcp`. Each session launches a headless browser with a temporary isolated
  profile; authenticate using the local test account instructions above. Use it for console errors,
  network inspection and performance traces. Claude Code also has the Playwright MCP.
  Update from the host with `sw machine sync-agent-tools <machine>` and restart client sessions
  (pi can use `/reload`). `--all` updates running machines on the selected provider and skips stopped
  machines and seed snapshots. Do not add floating `@latest` registrations. Set
  `SOMEWHERE_CHROME_EXECUTABLE_PATH` to select a browser explicitly; otherwise the launcher discovers
  Chrome/Chromium on PATH and then the guest's Playwright Chromium cache.
- Node runs with `NODE_OPTIONS=--max-old-space-size=4096` machine-wide (zshrc + `~/.stackrc`); large
  TypeScript/Vite builds exceed the 2 GB default. Raise it per command (`NODE_OPTIONS=--max-old-space-size=6144 ...`)
  rather than retrying blindly.
- Run repository typechecks, linters, and test suites directly inside the guest via `workspace.run.v1`,
  `sw run <machine> <repo> <script>`, or `sw exec <machine> --repo <repo> -- <command>` before claiming a change is done.

## Playwright and Chromium

Use Playwright through the project's own dependency so the browser build matches. Guests share the
standard `~/.cache/ms-playwright` cache. From the project directory, use
`pnpm exec playwright --version` to check the pinned version and
`pnpm exec playwright install chromium` if its Chromium is missing. Request Firefox or WebKit by
name when the project needs them. Use the project's Node version for installs.

Run headless in a guest without a display server. For diagnosis, use `--reporter=list` and
`--trace on`, then read traces with the project's Playwright tooling. If a bare shell or service
fails browser selection, check the guest's configured `PLAYWRIGHT_HOST_PLATFORM_OVERRIDE` and
architecture before changing the OS or fetching another browser build.
