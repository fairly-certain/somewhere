package machined

import (
	"context"
	"encoding/json"
	"errors"
	"time"
)

type SnapshotFile struct {
	SHA256        string `json:"sha256" yaml:"sha256"`
	Bytes         int64  `json:"bytes" yaml:"bytes"`
	PhysicalBytes uint64 `json:"physical_bytes" yaml:"physical_bytes"`
	Device        uint64 `json:"device" yaml:"device"`
	Inode         uint64 `json:"inode" yaml:"inode"`
}

type SnapshotCompatibility struct {
	StorageSHA256 string `json:"storage_sha256,omitempty" yaml:"storage_sha256,omitempty"`
	Architecture  string `json:"architecture" yaml:"architecture"`
	HostKernel    string `json:"host_kernel" yaml:"host_kernel"`
	CPUSHA256     string `json:"cpu_sha256" yaml:"cpu_sha256"`
	VMMSHA256     string `json:"vmm_sha256" yaml:"vmm_sha256"`
	KernelSHA256  string `json:"kernel_sha256" yaml:"kernel_sha256"`
	ConfigSHA256  string `json:"config_sha256" yaml:"config_sha256"`
	DevicesSHA256 string `json:"devices_sha256" yaml:"devices_sha256"`
	GuestProtocol int    `json:"guest_protocol" yaml:"guest_protocol"`
	GuestBootID   string `json:"guest_boot_id" yaml:"guest_boot_id"`
	MemoryBytes   int64  `json:"memory_bytes" yaml:"memory_bytes"`
}

type SnapshotArtifacts struct {
	Format        int                   `json:"format" yaml:"format"`
	SuspensionID  string                `json:"suspension_id" yaml:"suspension_id"`
	ID            string                `json:"id" yaml:"id"`
	MachineID     string                `json:"machine_id" yaml:"machine_id"`
	SourceID      string                `json:"source_id" yaml:"source_id"`
	HostBootID    string                `json:"host_boot_id" yaml:"host_boot_id"`
	InvocationID  string                `json:"invocation_id" yaml:"invocation_id"`
	PID           uint32                `json:"pid" yaml:"pid"`
	Compatibility SnapshotCompatibility `json:"compatibility" yaml:"compatibility"`
	Memory        SnapshotFile          `json:"memory" yaml:"memory"`
	State         SnapshotFile          `json:"state" yaml:"state"`
	CapturedAt    time.Time             `json:"captured_at" yaml:"captured_at"`
}

func validateSnapshotArtifacts(item SnapshotArtifacts) error {
	c := item.Compatibility
	if item.Format != 1 && item.Format != 2 || item.Format == 1 && c.StorageSHA256 != "" || item.Format == 2 && !artifactDigestPattern.MatchString(c.StorageSHA256) || !importIDPattern.MatchString(item.SuspensionID) || !importIDPattern.MatchString(item.ID) || !importIDPattern.MatchString(item.MachineID) || !importIDPattern.MatchString(item.SourceID) || !bootIDPattern.MatchString(item.HostBootID) || !importIDPattern.MatchString(item.InvocationID) || item.PID == 0 || item.CapturedAt.IsZero() || c.Architecture != "amd64" && c.Architecture != "arm64" || c.HostKernel == "" || !bootIDPattern.MatchString(c.GuestBootID) || c.GuestProtocol <= 0 || c.MemoryBytes <= 0 || c.MemoryBytes > 1<<50 || item.Memory.Bytes != c.MemoryBytes || item.State.Bytes <= 0 || item.State.Bytes > 64<<20 {
		return ErrSuspension
	}
	for _, hash := range []string{c.CPUSHA256, c.VMMSHA256, c.KernelSHA256, c.ConfigSHA256, c.DevicesSHA256, item.Memory.SHA256, item.State.SHA256} {
		if !artifactDigestPattern.MatchString(hash) {
			return ErrSuspension
		}
	}
	for _, file := range []SnapshotFile{item.Memory, item.State} {
		if file.Inode == 0 || file.PhysicalBytes > 1<<50 {
			return ErrSuspension
		}
	}
	return nil
}

type snapshotHost interface {
	ResumeSource(context.Context, LaunchAttempt) error
	Capture(context.Context, LaunchAttempt, MemoryCapture, []LaunchAttempt) (SnapshotArtifacts, error)
	Verify(context.Context, LaunchAttempt, SnapshotArtifacts) error
	Terminate(context.Context, LaunchAttempt, SnapshotArtifacts) (ProcessRetirementProof, error)
}

func snapshotArtifactsForSource(source LaunchAttempt, item SnapshotArtifacts) error {
	if source.Plan.StorageLayout == nil && item.Format != 1 || source.Plan.StorageLayout != nil && (item.Format != 2 || item.Compatibility.StorageSHA256 != layoutDigest(source.Plan.StorageLayout)) {
		return ErrSuspension
	}
	if validateSnapshotArtifacts(item) != nil || item.MachineID != source.MachineID || item.SourceID != source.ID || item.HostBootID != source.HostBootID || item.InvocationID != source.Process.InvocationID || item.PID != source.Process.PID || item.Compatibility.VMMSHA256 != source.Plan.VMM.ManifestSHA256 || item.Compatibility.KernelSHA256 != source.Plan.Kernel.ManifestSHA256 || item.Compatibility.GuestBootID != source.Process.GuestBootID || item.Compatibility.GuestProtocol != source.Process.GuestProtocol || item.Compatibility.MemoryBytes != int64(source.Plan.Spec.MemoryMiB)<<20 {
		return ErrSuspension
	}
	raw, err := json.Marshal(source.Plan.BootConfig)
	if err != nil || digest(raw) != item.Compatibility.ConfigSHA256 {
		return errors.Join(ErrSuspension, err)
	}
	return nil
}
