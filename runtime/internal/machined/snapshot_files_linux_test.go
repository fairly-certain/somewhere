package machined

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestPrivateSnapshotFilesBindNativeReceiptAndRefuseAliasesReplacementAndCorruption(t *testing.T) {
	t.Parallel()
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	native := nativeSnapshots{nativeLauncher: nativeLauncher{directory: directory}}
	uid, gid, err := snapshotFileOwner()
	if err != nil {
		t.Fatal(err)
	}
	source := LaunchAttempt{ID: strings.Repeat("a", 32), MachineID: strings.Repeat("b", 32), HostBootID: "11111111-2222-3333-4444-555555555555", Plan: LaunchReview{Identity: HostIdentity{UID: uid, GID: gid}, Spec: MachineSpec{MemoryMiB: 1}, BootConfig: map[string]any{"machine-config": map[string]any{"mem_size_mib": 1}}}, Process: LaunchObservation{PID: 501, InvocationID: strings.Repeat("c", 32), GuestProtocol: 1, GuestBootID: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}}
	source.Plan.VMM.ManifestSHA256 = strings.Repeat("d", 64)
	source.Plan.Kernel.ManifestSHA256 = strings.Repeat("e", 64)
	captureID := strings.Repeat("f", 32)
	target, err := native.captureDirectory(captureID)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = target.Close() }()
	scratchPath := t.TempDir()
	scratch, err := os.OpenRoot(scratchPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = scratch.Close() }()
	memoryBytes := bytes.Repeat([]byte{0xa5}, 1<<20)
	stateBytes := []byte("device state file fixture")
	if err := scratch.WriteFile(captureMemoryName(captureID), memoryBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := scratch.WriteFile(captureStateName(captureID), stateBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	memory, err := sealSnapshotFile(t.Context(), scratch, captureMemoryName(captureID), target, "memory", source.Plan.Identity, 1<<20, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	state, err := sealSnapshotFile(t.Context(), scratch, captureStateName(captureID), target, "state", source.Plan.Identity, 1, 64<<20)
	if err != nil {
		t.Fatal(err)
	}
	if memory.SHA256 != digest(memoryBytes) || state.SHA256 != digest(stateBytes) {
		t.Fatal("sealed snapshot bytes changed")
	}
	config, _ := json.Marshal(source.Plan.BootConfig)
	artifacts := SnapshotArtifacts{Format: 1, SuspensionID: strings.Repeat("9", 32), ID: captureID, MachineID: source.MachineID, SourceID: source.ID, HostBootID: source.HostBootID, InvocationID: source.Process.InvocationID, PID: source.Process.PID, Memory: memory, State: state, CapturedAt: time.Now().UTC(), Compatibility: SnapshotCompatibility{Architecture: runtime.GOARCH, HostKernel: "file-owner-fixture", CPUSHA256: strings.Repeat("1", 64), VMMSHA256: source.Plan.VMM.ManifestSHA256, KernelSHA256: source.Plan.Kernel.ManifestSHA256, ConfigSHA256: digest(config), DevicesSHA256: strings.Repeat("2", 64), GuestProtocol: 1, GuestBootID: source.Process.GuestBootID, MemoryBytes: 1 << 20}}
	if err := writeSnapshotReceipt(target, artifacts); err != nil {
		t.Fatal(err)
	}
	recovered, err := readSnapshotReceipt(target)
	if err != nil || !reflect.DeepEqual(recovered, artifacts) {
		t.Fatal("native acknowledgement did not survive re-open", recovered, err)
	}
	if err := (nativeSnapshots{nativeLauncher: nativeLauncher{directory: directory}}).Verify(t.Context(), source, recovered); err != nil {
		t.Fatal(err)
	}
	if err := target.Link("memory", "memory-alias"); err != nil {
		t.Fatal(err)
	}
	if err := native.Verify(t.Context(), source, artifacts); err == nil {
		t.Fatal("RAM file with an extra alias accepted")
	}
	if err := target.Remove("memory-alias"); err != nil {
		t.Fatal(err)
	}
	if err := target.Chmod("memory", 0o600); err != nil {
		t.Fatal(err)
	}
	if err := native.Verify(t.Context(), source, artifacts); err == nil {
		t.Fatal("mutable RAM file accepted")
	}
	if err := target.Chmod("memory", 0o400); err != nil {
		t.Fatal(err)
	}
	if err := target.Rename("memory", "memory-retained"); err != nil {
		t.Fatal(err)
	}
	if err := target.Symlink("/etc/passwd", "memory"); err != nil {
		t.Fatal(err)
	}
	if err := native.Verify(t.Context(), source, artifacts); err == nil {
		t.Fatal("snapshot symlink followed")
	}
	if err := target.Remove("memory"); err != nil {
		t.Fatal(err)
	}
	if err := target.WriteFile("memory", memoryBytes, 0o400); err != nil {
		t.Fatal(err)
	}
	if err := native.Verify(t.Context(), source, artifacts); err == nil {
		t.Fatal("replacement inode with identical bytes accepted")
	}
	if err := target.Remove("memory"); err != nil {
		t.Fatal(err)
	}
	if err := target.Rename("memory-retained", "memory"); err != nil {
		t.Fatal(err)
	}
	if err := target.Chmod("memory", 0o600); err != nil {
		t.Fatal(err)
	}
	file, err := target.OpenFile("memory", os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteAt([]byte{0x5a}, 0); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if err := target.Chmod("memory", 0o400); err != nil {
		t.Fatal(err)
	}
	if err := native.Verify(t.Context(), source, artifacts); err == nil {
		t.Fatal("corrupted RAM bytes accepted")
	}
	if info, err := target.Stat("state"); err != nil || info.Mode().Perm() != 0o400 {
		t.Fatal("private device state permissions changed", info, err)
	}
}
