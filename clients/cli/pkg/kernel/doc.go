// Package kernel is the kernel's vocabulary as Forge's Go clients speak it: the CLI, the
// evaluation harness and the gate package that drives the Rust forged. It holds what a
// client sends and reads over forged's socket beside the generated contract types: the one
// digest form and its canonical JSON, the ID scheme and the cursor, the Generation tuple,
// the kernel's own capability names with their input schemas, the typed errors and the
// actions they offer, the policy layers and saved approvals forge daemon install writes,
// the View and row shapes, and the provider shapes the CLI's in-process machine path uses.
//
// The kernel itself, its log, store and invocation pipeline, is the Rust forged
// (core/kernel); nothing here runs an Operation or keeps a store.
package kernel
