# Somewhere development machine

This Linux guest keeps its development stack under `~/stack`. Use the selected repository path for your project checkout.
These rules apply to every coding agent. Read only the guide needed for the task.

## Where you are running

Check `somewhere doctor` (or `sw doctor`) for role and provider. Linux alone does not identify a guest.
Run application builds, tests, installs, browser checks and broad searches inside the target guest.
From a host, prefer typed `workspace.*` tools (or `somewhere fs ...`) for reading, searching, editing, and testing code, or `somewhere exec <provider>/<machine> -- <command>`.
Arguments after `--` arrive verbatim. Request a shell explicitly when needed.

## Start here

- `somewhere config show` and `somewhere config explain <key>` report effective settings and their source. Check before guessing.
- Check repository branches before editing; a machine name does not prove branch selection.
- Put repository-specific quirks (formatter settings, preferred typecheck/test commands, known baseline flakes) in `.somewhere/agent-hints.md` so workspace capsule surfaces them automatically.

## Task guides

Provisioning and `sw machine sync-docs` put these guides under `~/stack/docs/somewhere`. Read the guide for the task at hand.

| Task | Guide |
| --- | --- |
| Provider access, toolchains, URLs, sleep or agent login | [Execution](docs/somewhere/execution.md) |
| Local databases and sandboxes | [Data and sandboxes](docs/somewhere/data-and-sandboxes.md) |
| Service builds, dependencies, memory or local configuration | [Local services](docs/somewhere/local-services.md) |
| Browser sessions, test jobs or missing Chromium | [Browser checks](docs/somewhere/browser.md) |
| Mobile devices and VM forwarding | [Mobile](docs/somewhere/mobile.md) |
| Email capture and local sender configuration | `docs/MAILPIT.md` |

## Diagnostics and guest control

- `sw-guestd.service` runs the guest control daemon over host vsock.
- Local email capture is handled by `forge-mailpit.service` when enabled.
- Inspect service health with `systemctl status sw-guestd.service` and `journalctl -u sw-guestd.service`.

## Protect work and credentials

Preserve dirty trees, local data and unrelated changes. Commit completed, verified work in small, focused commits before handover.
Stage only your changes. Do not push or merge unless requested.

Keep passwords, tokens, browser state and signed URLs private and ignored. Never print them or copy credentials into reusable bases.
Do not modify generated `~/.zshrc`.

## Data and service safety

Verify the running database before local mutations.
Database refreshes replace local data and require an explicit request. Back up affected data privately first.
Boot must not fetch or reset data.

Keep local queues and delivery workers separate from shared environments. Do not send real notifications or payments during local tests.

## Completion

Run the checks required by the affected repository before claiming completion.
Read failure logs and report checks you could not finish.
Close your browser sessions when done. Preserve other agents' sessions and unrelated processes.
