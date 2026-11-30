package machined

import (
	"slices"

	"github.com/fairly-certain/somewhere/runtime/internal/runtimeimage"
)

// MissingApplicationCapabilities describes the normal application workflow,
// independently of registry version. A newer compatible service may add fields.
func (s Status) MissingApplicationCapabilities() []string {
	var missing []string
	for _, capability := range []string{publishedCloneCapability, applicationRestoreCapability, basePublicationCapability, publicBuildCapability, publicDataCapability, reusableImageCapability, completeVerificationCapability, generationCloneCapability, coldMachineCapability, suspensionCapability, resumeCapability, machineDestructionCapability, guestExecutionCapability, guestIdentityCapability, machineObservationCapability, storageCapability, networkCapability, networkServicesCapability, networkFirewallCapability, networkResolverCapability} {
		if !slices.Contains(s.Capabilities, capability) {
			missing = append(missing, capability)
		}
	}
	return missing
}

// SupportsApplicationInventory covers every endpoint used to distinguish real
// application machines from technical guests and unpublished verification clones.
func (s Status) SupportsApplicationInventory() bool {
	return s.Protocol == ProtocolVersion && slices.Contains(s.Capabilities, publishedCloneCapability) && slices.Contains(s.Capabilities, generationCloneCapability) && slices.Contains(s.Capabilities, machineObservationCapability) && slices.Contains(s.Capabilities, basePublicationCapability) && slices.Contains(s.Capabilities, applicationRestoreCapability)
}

// ArtifactSelection is explicit configuration, not an inferred first artifact.
type ArtifactSelection struct {
	ImageSHA256, KernelSHA256, VMMSHA256 string
	Architecture                         string
}

// Imported reports matching retained receipts. It does not reread native bytes
// or prove that an image, kernel or VMM has booted successfully.
func (s ArtifactSelection) Imported(artifacts []Artifact) bool {
	if s.Architecture != "amd64" && s.Architecture != "arm64" {
		return false
	}
	for kind, digest := range map[runtimeimage.Kind]string{runtimeimage.ImageKind: s.ImageSHA256, runtimeimage.KernelKind: s.KernelSHA256, runtimeimage.VMMKind: s.VMMSHA256} {
		if !artifactDigestPattern.MatchString(digest) || !slices.ContainsFunc(artifacts, func(a Artifact) bool {
			return a.Description.Kind == kind && a.Description.ManifestSHA256 == digest && a.Description.Architecture == s.Architecture
		}) {
			return false
		}
	}
	return true
}

// PoolOnline requires a fresh matching observation from StorageStatus. Free
// space and a safe conversion peak budget are separate from pool health.
func (s StorageStatus) PoolOnline() bool {
	return s.Store != nil && s.Store.Stage == "ready" && s.Store.GUID != "" && s.Store.ErrorCode == "" && s.ErrorCode == "" && s.Observation != nil && s.Observation.GUID == s.Store.GUID && s.Observation.Health == "ONLINE"
}

// ConfiguredForBoot checks retained setup evidence, not live packet forwarding
// or current DHCP/DNS process health. Startup performs native ownership checks.
func (n NetworkInventory) ConfiguredForBoot(gateway, boot string) bool {
	t, s, f, r := n.Topology, n.Service, n.Firewall, n.Resolver
	return t != nil && s != nil && f != nil && r != nil && gateway != "" && boot != "" && t.ID != "" && t.Stage == "topology-ready" && t.Gateway == gateway && t.HostBootID == boot && t.ErrorCode == "" &&
		s.Stage == "ready" && s.NetworkID == t.ID && s.HostBootID == boot && s.ErrorCode == "" && s.ConfigSHA256 != "" && s.ConfigSHA256 == s.Observation.ConfigSHA256 &&
		f.Stage == "ready" && f.NetworkID == t.ID && f.HostBootID == boot && f.ErrorCode == "" && f.DesiredSHA256 != "" && f.DesiredSHA256 == f.ObservedSHA256 &&
		r.Stage == "ready" && r.Plan.NetworkID == t.ID && r.Plan.HostBootID == boot && r.Plan.Gateway == gateway && r.Plan.Domain == "forge.test" && r.ErrorCode == "" && r.Plan.DNSGeneration != "" && r.Plan.DNSGeneration == r.Observation.DNSGeneration
}
