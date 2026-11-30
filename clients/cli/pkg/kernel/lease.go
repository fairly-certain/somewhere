package kernel

// LeaseResourceKind is what a Lease is held on.
type LeaseResourceKind string

// The Lease resource kinds.
const (
	LeaseWorkspace LeaseResourceKind = "workspace"
	LeaseDevice    LeaseResourceKind = "device"
	LeaseWorkflow  LeaseResourceKind = "workflow"
	LeaseResource  LeaseResourceKind = "resource"
)

// LeaseMode is how the holder uses the resource.
type LeaseMode string

// The Lease modes.
const (
	ModeExclusiveWrite LeaseMode = "exclusive_write"
	ModeCompatibleRead LeaseMode = "compatible_read"
	ModeOwner          LeaseMode = "owner"
)
