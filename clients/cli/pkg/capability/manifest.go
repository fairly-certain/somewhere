package capability

import (
	"encoding/json"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
)

// HostProtocol is the extension host protocol this build speaks. A manifest's host
// protocol range must include it.
const HostProtocol = 1

// MaxExamples is how many invocation examples one capability may declare.
const MaxExamples = 3

// HostKind is how a bundle's code runs: compiled into the daemon, as a supervised
// subprocess, or as a WASI component for pure work.
type HostKind string

// The host kinds.
const (
	HostCompiled   HostKind = "compiled"
	HostSubprocess HostKind = "subprocess"
	HostComponent  HostKind = "component"
)

// The cancellation phases a capability honours a cancel in.
const (
	PhaseBeforeEffect = "before_effect"
	PhaseWaiting      = "waiting"
	PhaseDuringEffect = "during_effect"
)

// The concurrency scopes: serialised by the declared Leases, or not at all.
const (
	ConcurrencyLease = "lease"
	ConcurrencyNone  = "none"
)

// AnyPlatform is the platform a manifest names to run on every host.
const AnyPlatform = "any"

// Manifest is a bundle's manifest (capabilities.md, "Registration and discovery"). Its
// digest is the bundle's identity and Generation.
type Manifest struct {
	// Bundle is the bundle's ID, a lowercase name such as forge-test-connector.
	Bundle    string `json:"bundle"`
	Version   string `json:"version"`
	Publisher string `json:"publisher"`
	// HostProtocol is the inclusive range of host protocols the bundle was built for.
	HostProtocol ProtocolRange `json:"host_protocol"`
	// Platforms are the GOOS/GOARCH pairs it runs on, or "any".
	Platforms []string `json:"platforms"`
	Host      HostKind `json:"host"`
	// Provides are the capability versions it provides; Requires those it needs ready
	// before it starts and while its Operations run; Optional those it uses when present.
	Provides []Provided    `json:"provides"`
	Requires []Requirement `json:"requires"`
	Optional []Requirement `json:"optional"`
	// Configuration is the digest of its configuration's JSON Schema.
	Configuration kernel.Digest `json:"configuration"`
	// Permissions, Network, Secrets and Devices are what it is granted: the permissions it
	// requires, the network destinations it reaches itself, the devices it may access, and
	// secrets, always empty since K3 (F143): a bundle holds no secret. Empty is none.
	Permissions []string `json:"permissions"`
	Network     []string `json:"network"`
	Secrets     []string `json:"secrets"`
	Devices     []string `json:"devices"`
	// Destinations are the HTTPS services its process reaches through the broker, which
	// adds each one's credential (K3), in the contract's BundleDestination shape.
	Destinations []json.RawMessage `json:"destinations,omitempty"`
	// Limits is what one module of the bundle runs at once; nil is the daemon's default.
	Limits *Limits `json:"limits,omitempty"`
}

// Limits is a manifest's call limit (K2): how many calls one module's process runs at once,
// 1 to 64. A call past it waits in arrival order up to its deadline. MemoryMiB, CPUPercent
// and Tasks bound the process's box (K4); zero is the daemon's default.
type Limits struct {
	InFlight   int `json:"in_flight"`
	MemoryMiB  int `json:"memory_mib,omitempty"`
	CPUPercent int `json:"cpu_percent,omitempty"`
	Tasks      int `json:"tasks,omitempty"`
}

// ProtocolRange is an inclusive range of host protocol versions.
type ProtocolRange struct {
	Min int `json:"min"`
	Max int `json:"max"`
}

// Requirement names one capability version a bundle requires or uses.
type Requirement struct {
	Capability string `json:"capability"`
}

// Provided is what a manifest declares of one capability it provides.
type Provided struct {
	Capability string             `json:"capability"`
	Summary    string             `json:"summary"`
	SchemaIn   kernel.Digest      `json:"schema_in"`
	SchemaOut  kernel.Digest      `json:"schema_out"`
	Error      kernel.Digest      `json:"error_schema"`
	MaxResult  int                `json:"max_result_bytes"`
	Effect     kernel.EffectClass `json:"effect"`
	WhenBusy   kernel.WhenBusy    `json:"when_busy"`
	// Steerable are the argument members a steer or queue may replace, named when
	// when_busy is steer or queue.
	Steerable []string `json:"steerable,omitempty"`
	// RestartLimit lowers the kernel's default restart limit; zero keeps the default.
	RestartLimit   int                   `json:"restart_limit,omitempty"`
	Cancellation   []string              `json:"cancellation"`
	Concurrency    string                `json:"concurrency"`
	TimeoutSeconds int                   `json:"timeout_seconds"`
	Leases         []LeaseSpec           `json:"leases"`
	Compensates    string                `json:"compensates,omitempty"`
	Callers        []string              `json:"callers"`
	Presentation   Presentation          `json:"presentation"`
	Selection      kernel.Selection      `json:"selection"`
	Prerequisites  []kernel.Prerequisite `json:"prerequisites"`
	Examples       []kernel.Example      `json:"examples"`
}

// LeaseSpec is one Lease a capability takes: its kind and mode, what it names and whether
// a held resource makes the Operation wait rather than be refused.
type LeaseSpec struct {
	Kind  kernel.LeaseResourceKind `json:"kind"`
	Mode  kernel.LeaseMode         `json:"mode"`
	Names string                   `json:"names,omitempty"`
	Waits bool                     `json:"waits,omitempty"`
}

// Presentation is a capability's presentation hints: a compiled-client renderer, or null
// to render from the schema.
type Presentation struct {
	Renderer *string `json:"renderer"`
	Form     string  `json:"form"`
}

// Digest is the bundle's digest: the RFC 8785 digest of its manifest.
func (m Manifest) Digest() (kernel.Digest, error) { return kernel.DigestOf(m) }

// Ref is the bundle as the registry View names it, id@version.
func (m Manifest) Ref() string { return m.Bundle + "@" + m.Version }

// Capability is the provided capability by ID.
func (m Manifest) Capability(id string) (Provided, bool) {
	for _, p := range m.Provides {
		if p.Capability == id {
			return p, true
		}
	}
	return Provided{}, false
}

// Schemas resolves schema documents by digest: the bundle's own, then each further source
// in order, such as the registry's.
type Schemas struct {
	Own     map[kernel.Digest]json.RawMessage
	Sources []func(kernel.Digest) (json.RawMessage, bool)
}

// Lookup is the document a digest names.
func (s Schemas) Lookup(digest kernel.Digest) (json.RawMessage, bool) {
	if document, ok := s.Own[digest]; ok {
		return document, true
	}
	for _, source := range s.Sources {
		if document, ok := source(digest); ok {
			return document, true
		}
	}
	return nil, false
}
