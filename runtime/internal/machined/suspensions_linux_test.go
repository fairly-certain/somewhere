package machined

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

type snapshotHostDouble struct {
	physical                        *launchHostDouble
	captures                        map[string]SnapshotArtifacts
	creates, terminations, verifies int
	beforeCapture                   func(MemoryCapture)
	failedCapture                   bool
	captureError                    error
}

func (h *snapshotHostDouble) Capture(_ context.Context, source LaunchAttempt, capture MemoryCapture, _ []LaunchAttempt) (SnapshotArtifacts, error) {
	if h.beforeCapture != nil {
		h.beforeCapture(capture)
	}
	if item, ok := h.captures[capture.ID]; ok {
		return item, nil
	}
	if h.failedCapture {
		h.failedCapture = false
		return SnapshotArtifacts{}, errors.New("partial private capture retained")
	}
	if h.captureError != nil {
		return SnapshotArtifacts{}, h.captureError
	}
	config, _ := json.Marshal(source.Plan.BootConfig)
	item := SnapshotArtifacts{Format: 1, SuspensionID: capture.SuspensionID, ID: capture.ID, MachineID: source.MachineID, SourceID: source.ID, HostBootID: source.HostBootID, InvocationID: source.Process.InvocationID, PID: source.Process.PID, CapturedAt: time.Now().UTC(), Compatibility: SnapshotCompatibility{Architecture: runtime.GOARCH, HostKernel: "fixture-kernel", CPUSHA256: strings.Repeat("1", 64), VMMSHA256: source.Plan.VMM.ManifestSHA256, KernelSHA256: source.Plan.Kernel.ManifestSHA256, ConfigSHA256: digest(config), DevicesSHA256: strings.Repeat("2", 64), GuestProtocol: source.Process.GuestProtocol, GuestBootID: source.Process.GuestBootID, MemoryBytes: int64(source.Plan.Spec.MemoryMiB) << 20}, Memory: SnapshotFile{SHA256: strings.Repeat("3", 64), Bytes: int64(source.Plan.Spec.MemoryMiB) << 20, Inode: 1, PhysicalBytes: 4096}, State: SnapshotFile{SHA256: strings.Repeat("4", 64), Bytes: 4096, Inode: 2, PhysicalBytes: 4096}}
	if source.Plan.StorageLayout != nil {
		raw, _ := json.Marshal(source.Plan.StorageLayout)
		item.Format = 2
		item.Compatibility.StorageSHA256 = fmt.Sprintf("%x", sha256.Sum256(raw))
	}
	if h.captures == nil {
		h.captures = map[string]SnapshotArtifacts{}
	}
	h.captures[capture.ID] = item
	h.creates++
	return item, nil
}
func (h *snapshotHostDouble) Verify(_ context.Context, source LaunchAttempt, item SnapshotArtifacts) error {
	h.verifies++
	if snapshotArtifactsForSource(source, item) != nil || !reflect.DeepEqual(h.captures[item.ID], item) {
		return ErrSuspension
	}
	return nil
}
func (h *snapshotHostDouble) Terminate(ctx context.Context, source LaunchAttempt, item SnapshotArtifacts) (ProcessRetirementProof, error) {
	if err := h.Verify(ctx, source, item); err != nil {
		return ProcessRetirementProof{}, err
	}
	h.terminations++
	return h.physical.Retire(ctx, source, true)
}

func TestSuspensionUnixPublishesDiskRAMPairOnlyAfterDurableCaptureAndInactiveSource(t *testing.T) {
	t.Parallel()
	r, machine, physical, network, dns, firewall, directory := networkedCanaryRegistry(t)
	defer func() { _ = r.Close() }()
	if _, err := r.StartMachine(t.Context(), machine.ID, strings.Repeat("a", 32), 123); err != nil {
		t.Fatal(err)
	}
	host := &snapshotHostDouble{physical: physical}
	r.snapshots = host
	identities, storage, disks, resolver := r.identities, r.storage, r.diskHost, r.resolver
	client := registryTestClient(t, r)
	request := strings.Repeat("b", 32)
	if _, _, err := r.reserveGuestControl(t.Context(), machine.ID, false); err != nil {
		t.Fatal(err)
	}
	if _, err := client.SuspendMachine(t.Context(), machine.ID, request); err == nil || host.creates != 0 {
		t.Fatal("capture crossed open guest stream", err)
	}
	r.releaseGuestControl(machine.ID)
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_suspend BEFORE INSERT ON machine_suspensions BEGIN SELECT RAISE(ABORT,'intent unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.SuspendMachine(t.Context(), machine.ID, request); err == nil || host.creates != 0 {
		t.Fatal("capture preceded committed exclusion", err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_suspend; CREATE TRIGGER deny_capture_ack BEFORE UPDATE ON memory_captures WHEN NEW.stage='ready' BEGIN SELECT RAISE(ABORT,'capture acknowledgement unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	host.beforeCapture = func(capture MemoryCapture) {
		var current, stage string
		if err := r.db.QueryRowContext(t.Context(), "SELECT suspension_id FROM machine_suspension_allocations WHERE machine_id=? AND state='held'", machine.ID).Scan(&current); err != nil || current != capture.SuspensionID {
			t.Error("native capture lacks durable machine exclusion", current, err)
		}
		if err := r.db.QueryRowContext(t.Context(), "SELECT stage FROM memory_captures WHERE id=?", capture.ID).Scan(&stage); err != nil || stage != "planned" {
			t.Error("native capture lacks its own committed attempt", stage, err)
		}
	}
	if _, err := client.SuspendMachine(t.Context(), machine.ID, request); err == nil || host.creates != 1 || physical.stops != 0 {
		t.Fatal("lost RAM acknowledgement stopped source or returned success", err)
	}
	pending, err := client.Suspensions(t.Context())
	if err != nil || len(pending) != 1 || pending[0].Stage != "capturing" || pending[0].Generation != nil {
		t.Fatal("unpaired RAM became a saved generation", pending, err)
	}
	if _, err := client.StartMachine(t.Context(), machine.ID, strings.Repeat("c", 32)); err == nil {
		t.Fatal("cold writer crossed capture exclusion")
	}
	if _, err := client.StopMachine(t.Context(), machine.ID, true); err == nil || physical.stops != 0 {
		t.Fatal("ordinary stop killed only RAM source", err)
	}
	client.Close()
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	r, err = OpenRegistry(t.Context(), directory)
	if err != nil {
		t.Fatal(err)
	}
	r.launcher, r.network, r.networkServices, r.firewall, r.identities, r.storage, r.diskHost, r.resolver, r.snapshots = physical, network, dns, firewall, identities, storage, disks, resolver, host
	host.beforeCapture = nil
	client = registryTestClient(t, r)
	defer client.Close()
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_capture_ack; CREATE TRIGGER deny_pair BEFORE INSERT ON saved_generations BEGIN SELECT RAISE(ABORT,'pair publication unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.SuspendMachine(t.Context(), machine.ID, request); err == nil || host.creates != 1 || physical.stops != 1 {
		t.Fatal("capture receipt did not recover or pair publication failure ignored", err)
	}
	var generations int
	if err := r.db.QueryRowContext(t.Context(), "SELECT count(*) FROM saved_generations").Scan(&generations); err != nil || generations != 0 {
		t.Fatal("failed publication leaked partial generation", generations, err)
	}
	pending, err = client.Suspensions(t.Context())
	if err != nil || pending[0].Stage != "checkpointing" || pending[0].Generation != nil {
		t.Fatal("failed pair transaction changed operation", pending, err)
	}
	cps, err := r.RootCheckpoints(t.Context())
	if err != nil || len(cps) != 1 || cps[0].Stage != "ready" {
		t.Fatal("disk checkpoint was not retained", cps, err)
	}
	if _, err := client.RestoreRoot(t.Context(), machine.ID, cps[0].ID, strings.Repeat("e", 32)); err == nil {
		t.Fatal("root overwrite crossed retained RAM state")
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_pair"); err != nil {
		t.Fatal(err)
	}
	complete, err := client.SuspendMachine(t.Context(), machine.ID, request)
	if err != nil || complete.Stage != "ready" || complete.Generation == nil || complete.Generation.Checkpoint != cps[0] || complete.Generation.Artifacts.ID != pending[0].CaptureID || host.creates != 1 || host.terminations != 1 {
		t.Fatal("exact RAM/disk pair did not publish", complete, err)
	}
	checks := host.verifies
	replay, err := client.SuspendMachine(t.Context(), machine.ID, request)
	if err != nil || !reflect.DeepEqual(replay, complete) || host.verifies != checks || host.creates != 1 || host.terminations != 1 {
		t.Fatal("completed suspension replay re-executed native work", replay, err)
	}
	observed, err := client.ObserveMachines(t.Context())
	if err != nil || len(observed.Machines) != 1 || observed.Machines[0].State != "suspended" || observed.Machines[0].Desired != "suspended" || observed.Totals.JournalReservationBytes != 0 || observed.Totals.SavedStateBytes != uint64(machine.Spec.MemoryMiB)<<20+4096 || observed.Totals.SavedStatePhysicalBytes != 8192 {
		t.Fatal("saved storage confused with active RAM", observed, err)
	}
}

func TestSuspensionRetriesRetainIncompleteCaptureAndAllocateAnotherAttempt(t *testing.T) {
	t.Parallel()
	r, machine, physical, _, _, _, _ := networkedCanaryRegistry(t)
	defer func() { _ = r.Close() }()
	if _, err := r.StartMachine(t.Context(), machine.ID, strings.Repeat("a", 32), 123); err != nil {
		t.Fatal(err)
	}
	host := &snapshotHostDouble{physical: physical, failedCapture: true}
	r.snapshots = host
	request := strings.Repeat("b", 32)
	pending, err := r.SuspendMachine(t.Context(), machine.ID, request, 123)
	if err == nil || pending.Stage != "capturing" || physical.stops != 0 {
		t.Fatal("failed capture lost original execution", pending, err)
	}
	var stage string
	if err := r.db.QueryRowContext(t.Context(), "SELECT stage FROM memory_captures WHERE id=?", pending.CaptureID).Scan(&stage); err != nil || stage != "incomplete" {
		t.Fatal("partial attempt not retained", stage, err)
	}
	ready, err := r.SuspendMachine(t.Context(), machine.ID, request, 123)
	if err != nil || ready.Stage != "ready" || ready.ID != pending.ID || ready.CaptureID == pending.CaptureID {
		t.Fatal("retry overwrote uncertain RAM capture", ready, err)
	}
	var attempts int
	if err := r.db.QueryRowContext(t.Context(), "SELECT count(*) FROM memory_captures WHERE suspension_id=?", ready.ID).Scan(&attempts); err != nil || attempts != 2 {
		t.Fatal("capture history lost", attempts, err)
	}
}

func TestSuspensionRefusalRecordsAndReturnsItsCause(t *testing.T) {
	t.Parallel()
	r, machine, physical, _, _, _, _ := networkedCanaryRegistry(t)
	defer func() { _ = r.Close() }()
	client := registryTestClient(t, r)
	defer client.Close()
	if _, err := client.StartMachine(t.Context(), machine.ID, strings.Repeat("a", 32)); err != nil {
		t.Fatal(err)
	}
	// The native capture returns admitMemory's refusal with its numbers.
	refusal := memoryRefusal(3<<30, 0, []memoryCommitment{{Machine: machine.Spec.Name, Stage: "running", Limit: 11 << 30, Current: 10 << 30, Measured: true}})
	host := &snapshotHostDouble{physical: physical, captureError: refusal}
	r.snapshots = host
	r.launcher = &observationHost{launchHostDouble: physical}
	request := strings.Repeat("b", 32)
	detail := "capture guest memory: " + refusal.Error()
	want := "host runtime machine-suspension-incomplete: " + ErrSuspension.Error() + ": " + detail
	if _, err := client.SuspendMachine(t.Context(), machine.ID, request); err == nil || err.Error() != want {
		t.Fatalf("refused suspension reply = %v, want %q", err, want)
	}
	pending, err := client.Suspensions(t.Context())
	if err != nil || len(pending) != 1 || pending[0].Stage != "capturing" || pending[0].ErrorCode != "machine-suspension-incomplete" || pending[0].ErrorDetail != detail {
		t.Fatal("refused suspension lost its cause", pending, err)
	}
	observed, err := client.ObserveMachines(t.Context())
	if err != nil || len(observed.Machines) != 1 {
		t.Fatal(observed, err)
	}
	item := observed.Machines[0]
	if item.State != "suspending" || item.Reason != "suspension-capturing" || item.ErrorCode != "machine-suspension-incomplete" || item.MemoryCurrentBytes == nil || *item.MemoryCurrentBytes != 321<<20 || observed.Totals.MeasuredMemoryBytes != 321<<20 || observed.Totals.UnknownMemoryCount != 0 {
		t.Fatal("capturing machine lost its measured memory", item, observed.Totals)
	}
	if item.JournalReservationBytes != item.MemoryLimitBytes+uint64(machine.Spec.MemoryMiB)<<20 {
		t.Fatal("capturing machine's reservation changed", item)
	}
	host.captureError = nil
	ready, err := client.SuspendMachine(t.Context(), machine.ID, request)
	if err != nil || ready.Stage != "ready" || ready.ErrorCode != "" || ready.ErrorDetail != "" {
		t.Fatal("a successful retry kept the earlier refusal", ready, err)
	}
}

func (h *snapshotHostDouble) ResumeSource(context.Context, LaunchAttempt) error { return nil }

type snapshotDebtAdmissionHost struct {
	*launchHostDouble
	source   string
	debt     uint64
	observed bool
}

func (h *snapshotDebtAdmissionHost) Admit(_ context.Context, _ MachineSpec, attempts []LaunchAttempt) (string, error) {
	for _, item := range attempts {
		if item.ID == h.source && item.SnapshotReservationBytes == h.debt {
			h.observed = true
			return "", ErrLaunchMemory
		}
	}
	return "", errors.New("missing committed snapshot memory debt")
}
func TestSuspensionAbandonmentRetainsMemoryDebtUntilSourceExits(t *testing.T) {
	t.Parallel()
	r, machine, physical, _, _, _, _ := networkedCanaryRegistry(t)
	defer func() { _ = r.Close() }()
	source, err := r.StartMachine(t.Context(), machine.ID, strings.Repeat("a", 32), 123)
	if err != nil {
		t.Fatal(err)
	}
	host := &snapshotHostDouble{physical: physical, failedCapture: true}
	r.snapshots = host
	client := registryTestClient(t, r)
	defer client.Close()
	request := strings.Repeat("b", 32)
	if _, err := client.SuspendMachine(t.Context(), machine.ID, request); err == nil {
		t.Fatal("failed capture acknowledged")
	}
	pending, err := client.Suspensions(t.Context())
	if err != nil || len(pending) != 1 {
		t.Fatal(pending, err)
	}
	debt := uint64(machine.Spec.MemoryMiB) << 20
	other, err := client.DefineMachine(t.Context(), coldDefinition(machine, "snapshot-debt-other", strings.Repeat("c", 32)))
	if err != nil {
		t.Fatal(err)
	}
	admission := &snapshotDebtAdmissionHost{launchHostDouble: physical, source: source.ID, debt: debt}
	r.launcher = admission
	if _, err := client.StartMachine(t.Context(), other.Machine.ID, strings.Repeat("d", 32)); err == nil || !admission.observed {
		t.Fatal("ordinary start ignored committed capture memory debt", err)
	}
	r.launcher = physical
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_release BEFORE UPDATE ON machine_suspension_allocations WHEN NEW.state='released' BEGIN SELECT RAISE(ABORT,'abandon acknowledgement unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.AbandonSuspension(t.Context(), pending[0].ID); err == nil {
		t.Fatal("failed abandonment publication acknowledged")
	}
	current, err := client.Suspensions(t.Context())
	if err != nil || current[0].Stage != "abandoning" {
		t.Fatal("lost source-resume reply lost writer exclusion", current, err)
	}
	if _, err := client.StopMachine(t.Context(), machine.ID, true); err == nil {
		t.Fatal("unacknowledged abandonment released writer exclusion")
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_release"); err != nil {
		t.Fatal(err)
	}
	complete, err := client.AbandonSuspension(t.Context(), pending[0].ID)
	if err != nil || complete.Stage != "abandoned" {
		t.Fatal(complete, err)
	}
	if _, err := client.SuspendMachine(t.Context(), machine.ID, request); err == nil {
		t.Fatal("abandoned RAM capture became resumable")
	}
	observed, err := client.ObserveMachines(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, item := range observed.Machines {
		if item.Machine.ID == machine.ID {
			found = true
			if item.SnapshotReservationBytes != debt || item.Suspension != nil || item.State != "running" {
				t.Fatal("live source lost capture debt", item)
			}
		}
	}
	if !found {
		t.Fatal("source missing")
	}
	if _, err := client.StopMachine(t.Context(), machine.ID, true); err != nil {
		t.Fatal("explicit source stop blocked after abandonment", err)
	}
	observed, err = client.ObserveMachines(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range observed.Machines {
		if item.Machine.ID == machine.ID && item.SnapshotReservationBytes != 0 {
			t.Fatal("exited source retained RAM reservation", item)
		}
	}
	if held, err := client.ReserveMachineDestruction(t.Context(), machine.ID, strings.Repeat("e", 32)); err != nil || held.Stage != "held" {
		t.Fatal("settled abandonment could not reserve checked destruction", held, err)
	}
	if memory, err := client.MemoryCleanups(t.Context()); err != nil || len(memory) != 0 {
		t.Fatal("reservation alone released retained memory", memory, err)
	}
}
