# Agent logins in VMs

Coding agents in Somewhere VMs sign in without a login inside each VM, and nothing in a VM can sign out
the host or another VM.

## Why logins are not copied

Claude Code and Codex rotate OAuth refresh tokens: when one machine refreshes, every other copy of that
login stops working, the host's included, and the next request fails with 400 or 401 until you log in
again ([anthropics/claude-code#61923](https://github.com/anthropics/claude-code/issues/61923),
[#54443](https://github.com/anthropics/claude-code/issues/54443); Codex reports "refresh token was already
used"). Earlier versions copied host logins into guests, so more VMs meant more sign-outs.

Somewhere separates two kinds of credential:

| Kind | Examples | What Somewhere does |
| --- | --- | --- |
| Static: the agent never refreshes it | Claude `setup-token` token, API keys | Copies it to every VM |
| Rotating OAuth login | Claude `/login`, Codex ChatGPT login, Pi, OMP and OpenCode `oauth` entries | Never copies it; each VM logs in once |

## Everyday use

Once a year, on the host:

```sh
sw auth setup claude
```

It runs `claude setup-token`, which signs in through your browser and prints a token valid for one year.
Paste it when asked; the input is hidden. Somewhere stores it in `~/.config/somewhere/agent-tokens.env`
(mode 0600) and updates every running VM. New VMs get it when they are provisioned. Restart Claude in a
VM that was already running. `sw doctor` warns 30 days before the token expires.

The host keeps its own `/login`: host shells never load `agent-tokens.env`, and `claude setup-token` does
not replace the host login.

For an agent with a rotating login, sign in once inside the VM, from your host terminal:

```sh
sw auth login demo-app codex      # codex login --device-auth; approve the code in your browser
sw auth login demo-app opencode   # opencode auth login
sw auth login demo-app pi         # opens pi: type /login, choose the provider, then /quit
sw auth login demo-app omp        # opens omp: the same
```

That login belongs to the VM. Somewhere never copies it, and `sw auth sync` never replaces it. The VM's
home survives restarts, so it is one login per VM, not per session.

To see how each agent is signed in:

```sh
sw auth status --all
sw auth status demo-app -o json
```

States: `token` (static token), `api-key`, `login` (an OAuth login stored in the VM; on VMs provisioned before this change it may be a copied host login), `api-key+login`, `missing`.
Status never shows a value or a fingerprint.

## Repairing a VM

`sw auth sync` copies static credentials into running VMs. Setup already does this, so use it when a VM
was stopped during setup or a token file went missing:

```sh
sw auth sync demo-app
sw auth sync --all --dry-run
sw auth sync --all --agent claude
```

It never wakes a stopped machine and refuses base machines and seeds. Each result names the provider,
machine, agent and outcome: `synced`, `unchanged`, `kept` (the VM has its own login, left alone),
`login` (rotating login: use `sw auth login`), `skipped` or `failed`.

## What is copied, and where

| Agent | Host source | In the VM |
| --- | --- | --- |
| Claude Code | `~/.config/somewhere/agent-tokens.env` | Same path, loaded from `~/.stackrc` by every shell as `CLAUDE_CODE_OAUTH_TOKEN`. A copied `claudeAiOauth` in `~/.claude/.credentials.json` is removed; MCP logins there are kept |
| Codex | `~/.codex/auth.json`, API-key mode only | `~/.codex/auth.json`, unless the VM has its own ChatGPT login |
| Pi | `~/.pi/agent/auth.json`, `api_key` entries | Merged; a provider the VM logged in to stays |
| OMP | `~/.omp/agent/agent.db`, active `api_key` rows | Imported through OMP's SDK; a provider the VM logged in to stays |
| OpenCode | `~/.local/share/opencode/auth.json`, `api` entries | Merged; a provider the VM logged in to stays |

API keys you export in `~/.zshrc`, `~/.zprofile` or `~/.zshenv` (for example `DEEPSEEK_API_KEY`) reach
VMs through `sw secrets sync`, which writes them to `secrets.env`; provisioning pushes that file.

Host discovery respects `CODEX_HOME`, `PI_CODING_AGENT_DIR` and `XDG_DATA_HOME`. OMP also respects
`PI_CONFIG_DIR`, `OMP_PROFILE` and the `PI_PROFILE` fallback. OS keychains and environment-only
credentials are not exported. Configurations, sessions, skills and browser profiles are not copied;
`sw machine sync-agent-tools <machine>` installs MCP clients.

Guests retain their own rotating logins. Static tokens are copied privately through Somewhere.

## Limits of the Claude token

- It can only make model requests: no claude.ai connectors and no Remote Control inside VMs. MCP servers
  that log in inside the VM still work.
- `ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN` and `apiKeyHelper` take precedence over it. Do not set them in a VM.
- When it expires or is revoked, requests fail with 401. Run `sw auth setup claude` again.
- Every VM can read it, including code an agent runs with `--dangerously-skip-permissions`.
  See [Claude Code authentication](https://code.claude.com/docs/en/authentication) and
  [development containers](https://code.claude.com/docs/en/devcontainer).

## Storage and failures

Values travel through 0600 files and private stdin, never command arguments or output. JSON stores are
replaced atomically with mode 0600. Invalid destination JSON stays unchanged, and a differing shared
directory is refused. Each agent is independent: some can succeed while another fails, and the command
then exits nonzero with per-agent results. A failed OMP import can leave some providers updated; retry
after fixing the reported problem.

Seed checks reject the token file and every agent store. Destroying a VM removes the copies first.
