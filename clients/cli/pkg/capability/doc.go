// Package capability is the bundle manifest, its validation and the binding of a
// capability to a provider instance (capabilities.md, "Registration and discovery"). It
// holds data and pure functions over it: no daemon, no store, no transport. The kernel's
// registry loads what a valid manifest declares (kernel.Bundle), internal/extensions runs a
// bundle's lifecycle through the daemon's own Operations, and core generates the compiled
// built-in bundle's manifest from the registrations its composition root makes.
//
// A bundle is immutable: its digest is the RFC 8785 digest of its manifest
// (kernel.DigestOf), so any change to what it declares is another bundle Generation. The
// schemas its capabilities name are identified by digest and shipped beside the manifest;
// the manifest names them and never embeds them.
//
// The readings picked where the plan is open:
//
//   - A capability ID is globally namespaced, the contract's Capability pattern narrowed:
//     a lowercase namespace of letters and digits, then dot-separated segments of letters,
//     digits and hyphens, ending in .vN with N from 1. kernel. and run. are reserved: the kernel's own capabilities ship only in the
//     compiled built-in bundle, and run-scoped ones never have a bundle (fixtures decision
//     24).
//   - The host protocol is one integer, HostProtocol, that this build speaks. A manifest
//     names the inclusive range it was built for, and a range that excludes this build is
//     refused before anything is constructed. Platforms are GOOS/GOARCH pairs, or "any".
//   - The configuration schema, each capability's input, output and error schemas are
//     digests a schema source resolves (Schemas): the bundle's own documents beside the
//     registry's. A digest no source holds is refused, and so is a document whose digest
//     is not the one named.
//   - Examples are bounded: at most MaxExamples per capability, each within the
//     capability's max_result_bytes, and each example's arguments must validate against its
//     input schema. Schemas are validated without fetching remote references, within
//     SchemaLimits.
//   - Cancellation phases say where a cancel is honoured: before_effect and waiting always,
//     during_effect only for a repeatable read, whose run the kernel interrupts. The
//     concurrency scope is lease, serialised by the declared Leases, or none. A timeout of
//     zero declares none; the kernel records the declared timeout, and the module's host
//     enforces it: the external host bounds the process's call, and a compiled handler
//     runs under a context with that deadline (internal/extensions).
//   - A binding resolves a capability to a provider instance: the instance an Intent
//     names, else the one instance bound, else the instance configured as the default. Two
//     or more candidates with no default is an ambiguous binding, a typed refusal that
//     names them; the first registered never wins. A placement Decision as a binding source
//     arrives with composition.
package capability
