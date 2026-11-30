# Guest control protocol

`sw-guestd` runs as a root service under the guest's existing init. It refuses PID 1 and the host vsock context. It listens on vsock port 1024 and admits only the host CID. It has no TCP listener.

The host runtime must resolve a VM's vsock socket from its own registry and check the owning VM unit. Keep that socket and its parent directories private to the runtime. The `Dial` function performs Firecracker's `CONNECT` exchange. It does not establish socket ownership or select a machine. The hidden `forge internal guest-exec` diagnostic accepts an explicit socket and grants no extra host privileges.

The guest remains a systemd machine. This agent does not replace init, the Forge guest companion, SSH, PostgreSQL or application supervisors. Guest image integration and live KVM verification remain outstanding.

## Requests and streams

Each connection carries one operation. Its first frame contains a JSON `Request` with protocol version 1. Supported methods are `ping` and `exec`.

`ping` reports the control protocol, agent version and kernel boot ID. It does not execute a command. Application readiness still requires application probes.

`exec` requires an explicit guest user and argument vector. It preserves the working directory and resolves executable names through the selected guest PATH. The child receives login defaults plus the requested environment. Unset keys take precedence. An empty environment never inherits the agent's environment.

Sensitive-argument indices and public-environment names travel with the request. The agent does not log or persist requests, environment values or stdin. A future host operation journal must retain only operation metadata. It must not serialise the command envelope. Ordinary command output still goes to its caller.

Every frame has a one-byte tag followed by a four-byte unsigned payload length in network byte order. The payload limit is 65,536 bytes. Check the length before allocating the payload. JSON metadata occupies one frame. Binary input and output use multiple frames without text encoding.

| Tag | Direction | Contents |
| --- | --- | --- |
| 1 | Host to guest | Request JSON |
| 2 | Host to guest | Binary stdin |
| 3 | Host to guest | End of stdin |
| 4 | Guest to host | Binary stdout |
| 5 | Guest to host | Binary stderr |
| 6 | Guest to host | JSON process exit code, from 0 to 255 |
| 7 | Guest to host | Readiness JSON |
| 8 | Guest to host | Protocol failure text |
| 9 | Host to guest | Terminal dimensions JSON |
| 10 | Host to guest | `INT`, `TERM`, `HUP` or `QUIT` |

Connection setup and the initial handshake have five-second deadlines. Long commands use the caller's context. A nonzero process exit returns a result. A connection lost before the exit frame returns a transport error. Do not retry an interrupted command automatically because it may already have changed data.

## Protocol version 2

The Rust agent also serves protocol version 2: a request with `"protocol": 2` and `"method": "session"` opens one persistent connection that multiplexes typed workspace calls, which a non-root worker per guest user runs. The `sw-machined` proxy in this package forwards a session: it binds the request to the recorded boot, checks that the guest's readiness names protocol 2, the same boot and a version, passes the guest's capabilities to the client, and then copies the multiplexed frames in both directions without reading them. A guest that serves version 1 only refuses the session with `unsupported guest protocol or method`, which the proxy forwards unchanged so the host falls back to version 1. The Go client and the Go test agent speak version 1 only. See the [Rust agent](../../../guest/sw-guestd/README.md#protocol-version-2) and the [fast agent workspace plan](../../../docs/cli/exec.md).

## Terminals and cancellation

PTY requests create a guest terminal with the supplied dimensions. Terminal output combines stdout and stderr, as a local terminal does. Resize frames update the terminal and let the kernel notify its foreground process group. Raw host input preserves terminal control characters.

Explicit signal frames address only the command's guest process group. Client cancellation or disconnection sends SIGTERM to that foreground group, then SIGKILL to whatever remains after ten seconds. The agent reaps the direct child and finishes the connection only after the group is empty or killed. A command that exits on its own leaves its group alone. Processes that explicitly detach into another session survive. Redirect their terminal descriptors when they need to outlive a terminal session.

Stdin readers belong to their caller. Release a blocking reader when an operation ends. The CLI exits after each operation. A long-running host handler must close its request stream on disconnection.

The [Linux checks](agent_linux_test.go) run real processes over local connections. They cover binary streams, selected PATH and environment, exit status, cancellation, detached work, signals and terminal resizing. The CLI has a separate wire-peer check for flag and stream delivery. These checks do not prove guest kernel support, image correctness or VM lifecycle recovery.
