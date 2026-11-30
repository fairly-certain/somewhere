# Somewhere runtime guest execution

The runtime source now carries guest commands through its protected local Unix
API. The jailed vsock path stays private. The selected machine must already
have a verified running boot generation. Execution never starts or resumes it.

The installed service must advertise `guest-execution` through
`sw host runtime status`. Updating the CLI alone does not update that pinned
service. A stale `sw-admin` session still requires a fresh login or agent
session. Do not use another host or privilege changes to bypass it.

## Run a command

Use the machine ID returned by `sw host runtime machines`.

```sh
sw host runtime exec "$machine_id" -- /usr/bin/id
sw host runtime exec "$machine_id" --ping
sw host runtime exec "$machine_id" --dir /home/developer/stack \
  --env EXAMPLE=value --unset-env REMOVED -- /usr/bin/env
sw host runtime exec "$machine_id" --tty -- /bin/bash -l
```

Without `--user`, the runtime selects the defined guest account. An explicit
`--user root` selects root inside that guest. It does not select a host user.
The example directory assumes a `developer` image. Use the actual account and
working directory recorded for the machine.

Arguments after `--` remain an argument vector. The runtime does not rebuild
them as a host shell command. Directory and selected environment values belong
to the guest. The host process environment is not forwarded automatically.
`--sensitive-arg` and `--public-env` carry the existing command metadata.
Keep credentials in private files rather than command-line arguments.

Stdin, stdout and stderr carry binary data. Output can arrive before stdin ends.
Commands retain their guest exit code. A connection loss before the exit frame
is an error, even when output already arrived. The caller must inspect an
uncertain command's effects before explicitly retrying it.

`--tty` allocates a guest PTY and forwards terminal size changes. Existing
signal and cancellation handling remains part of the guest protocol.
A disconnect ends foreground work. Detached work follows the guest agent's
existing session rules. Restarting management closes command streams while
the independently supervised VMM remains alive.

The [file delivery command](files.md) now uses this stream for
checked, atomic uploads beneath the ordinary guest account's home. It needs a
current receiver in the bootstrap companion. Directory delivery uses the same
stream with checked archive extraction and atomic replacement. Downloads and
normal backend integration remain outstanding.

## Bind execution to the selected guest

The service reads the current launch generation without retaining a lifecycle
lock for the command's duration. The native driver checks its unit invocation,
live process handle, VMM API identity and Unix peer before opening vsock.
Unique generation sockets prevent a connection from moving to a later boot.

The proxy inserts the recorded guest boot ID into the request. A caller cannot
replace that binding. The guest agent checks it before acknowledging the
request or starting a command. The proxy also checks the returned identity.
Missing or changed identities fail without a host command fallback.

This requires a guest agent built with the boot-binding check. Earlier protocol
1 agents reject the added request field before execution. They do not silently
accept an unbound command. Rebuild and check the
[bootstrap image](../../../clients/cli/pkg/assets/runtime/image/README.md) with the current
agent before qualifying this path. A successful older canary ping alone does
not establish support for boot-bound execution.

## Transport and privacy

Full-duplex HTTP over the existing Unix socket carries the bounded guest frames.
There is no public TCP listener or HTTP proxy fallback. The service retains
normal HTTP connection ownership, so shutdown can interrupt blocked input and
output before registry ownership ends. The daemon limits concurrent streams.

The client sends each HTTP chunk with its framing in one transport write. A
short operation such as ping can finish as soon as its payload arrives; sending
the trailing chunk bytes separately could race that completion and report a
broken pipe for an otherwise complete request. Request EOF uses the same rule.
Transport failures still reach the caller, and commands are never retried
automatically.

Command arguments, environment, input and output stay in the stream. The proxy
does not store them in the registry or append them to ordinary operation logs.
It does not accept a host executable, host directory or vsock path from the
caller. Long commands have no fixed execution timeout after readiness. Their
context, disconnect and explicit guest signals control cancellation.

The hidden `sw internal guest-exec --machine ID` transport uses the same API.
Its explicit `--vsock` mode remains a private diagnostic tool. It grants no host
privilege and is not a substitute for runtime access.

## Evidence and remaining work

Tests drive the real Unix HTTP API with independent protocol peers. They check
streaming, metadata fidelity, exit status, unavailable targets and shutdown.
Agent tests run real test processes through the proxy and prove that a wrong
boot ID prevents command creation. They also cover binary duplex traffic and
foreground cancellation. Command payloads leave lifecycle records unchanged.
The chunk writer also has a controlled peer-completion regression, including
binary payloads, request EOF and transport errors. Repeated Unix API checks
exercise the original admitted-ping failure alongside duplex and shutdown.

These are unprivileged component checks. Native KVM execution and normal Somewhere
backend integration remain unqualified or incomplete. Networking, file-copy
workflows, SSH/editors, application parity and all
conversion gates remain
outstanding. Incus remains the current Linux provider until those gates pass.
