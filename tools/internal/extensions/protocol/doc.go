// Package protocol is the extension host protocol (capabilities.md, "Module lifecycle"):
// framed, versioned JSON-RPC 2.0 between forged and a bundle's supervised subprocess, over
// the process's stdin and stdout as private pipes. Each frame is one JSON document on one
// line, split only on LF, at most MaxFrameBytes long; JSON's own string escapes keep LF
// out of a document, so a frame never holds one. Both sides speak it through a Conn, the
// host in internal/extensions and a bundle's process through the same type.
//
// The methods, by who sends them:
//
//   - hello (host to process, first): the host names the protocol versions it speaks;
//     the process answers the one it speaks, the digest of the bundle manifest it serves
//     and the capability IDs it provides. The host refuses any mismatch with the manifest
//     it loaded before the process runs anything.
//   - probe (host to process): the Ready hook's check, answered ready or not with a reason.
//   - invoke (host to process): one run of a capability for one Operation, with its
//     arguments, the Generations the Operation pinned and its deadline. It answers the result's data and summary, or a typed
//     error of the contract's ErrorDetail shape. Members the process names in spill are
//     bulk text the host retains as kernel artifacts (fixtures decision 25).
//   - cancel (host to process, notification): stop the invocation of an Operation, sent
//     only at the phases its capability's manifest declares.
//   - progress (process to host, notification): a stage and step counts of an invocation
//     in flight, which become the Operation's progress entries.
//   - ask (process to host): an interaction request from the invocation in flight of an
//     Operation: the interaction block's kind, subject, purpose, place, account and secret
//     path, and how long the person has. The host raises it as the Operation's interaction
//     (kernel.OperationContext.Interact), so the Operation waits on attempt:<n> and the
//     decisions View lists it, and answers it on stdin once the person's answer Intent,
//     keyed by the attempt, wakes it: outcome answered. An Operation that ends first,
//     cancelled or failed at the ask's deadline, answers it with that terminal state and
//     its typed error, so the process can finish; its invocation's answer is then
//     discarded. An ask is valid only during the invocation that raised it, one at a time;
//     any other is refused SW_INTERACTION_INVALID.
//
// The readings picked where the plan is open:
//
//   - The protocol version is capability.HostProtocol, the integer a manifest's host
//     protocol range names, so one number says what both the manifest and the process speak.
//   - Request IDs are integers each side numbers on its own; a response names the request's.
//   - A frame that is not JSON-RPC 2.0, or longer than MaxFrameBytes, is a protocol
//     violation: the reader stops and the connection is broken. The host then treats the
//     process as it treats an exit, since it can no longer trust what the process says.
//   - Writes go through one bounded queue per connection, so a peer that stops reading its
//     input makes the next send fail at once instead of blocking the caller.
//   - An ask's answer carries no value: the kernel's interaction answer carries only a
//     one-time code, and the code paths, stdin_once and request_body_once, are not built
//     for a process. So an ask names secret path none or stays_with_tool and a kind whose
//     answer is the person acting, never input or select. A person refuses by cancelling
//     the Operation: an interaction has no reject reply.
//   - An ask's expiry is at most the invocation's deadline, which bounds the person's
//     answer as it bounds the run: a capability that asks declares a timeout_seconds long
//     enough for both.
package protocol
