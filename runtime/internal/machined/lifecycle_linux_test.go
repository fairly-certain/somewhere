package machined

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/runtimeimage"
)

// The journal, definitions, leases and Unix protocol are real. This boundary
// doubles native byte verification, physical preparation and process effects.
// Approved-byte verification and actual Unix peer checks have separate owners.
type launchHostDouble struct {
	admissionBoot                                  string
	verifyArtifacts                                func(context.Context, []runtimeimage.Description) error
	mu                                             sync.Mutex
	prepared                                       map[string]bool
	processes                                      map[string]LaunchObservation
	preparations, activations, stops, observations int
	failStart, denyAdmission, failObservation      bool
	admissionError                                 error
	forced                                         bool
	hook                                           func(string, LaunchAttempt)
	storageSerials                                 func(int) []string
	storageSerialReads                             int
}

func (h *launchHostDouble) StorageSerials(_ context.Context, attempt LaunchAttempt) ([]string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	p, ok := h.processes[attempt.ID]
	if !ok || !p.ControlReady || p.Inactive || p.InvocationID != attempt.Process.InvocationID || p.GuestBootID != attempt.Process.GuestBootID || len(p.InvocationID) < 8 {
		return nil, ErrLaunchConflict
	}
	h.storageSerialReads++
	if h.storageSerials != nil {
		return h.storageSerials(h.storageSerialReads), nil
	}
	boot, err := strconv.ParseUint(p.InvocationID[len(p.InvocationID)-8:], 16, 32)
	if err != nil {
		return nil, err
	}
	count := 1
	if attempt.Plan.StorageLayout != nil {
		count = len(attempt.Plan.StorageLayout.Storage.Volumes)
	}
	var serials []string
	for i := range count {
		serials = append(serials, fmt.Sprintf("%d%02d", boot, i))
	}
	return serials, nil
}

func (h *launchHostDouble) VerifyArtifacts(ctx context.Context, descriptions []runtimeimage.Description) error {
	if h.verifyArtifacts != nil {
		return h.verifyArtifacts(ctx, descriptions)
	}
	return nil
}
func (h *launchHostDouble) Admit(_ context.Context, _ MachineSpec, _ []LaunchAttempt) (string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.admissionError != nil {
		return "", h.admissionError
	}
	if h.denyAdmission {
		return "", ErrLaunchMemory
	}
	if h.admissionBoot != "" {
		return h.admissionBoot, nil
	}
	return "11111111-2222-3333-4444-555555555555", nil
}
func (h *launchHostDouble) Prepare(_ context.Context, attempt LaunchAttempt) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.hook != nil {
		h.hook("prepare", attempt)
	}
	if h.prepared == nil {
		h.prepared = make(map[string]bool)
	}
	if !h.prepared[attempt.ID] {
		h.prepared[attempt.ID] = true
		h.preparations++
	}
	return nil
}
func (h *launchHostDouble) Start(_ context.Context, attempt LaunchAttempt) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.hook != nil {
		h.hook("start", attempt)
	}
	if h.processes == nil {
		h.processes = make(map[string]LaunchObservation)
	}
	h.activations++
	h.processes[attempt.ID] = LaunchObservation{ControlReady: true, PID: 501, InvocationID: fmt.Sprintf("%032x", 1000+h.activations), GuestBootID: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", GuestVersion: "test-agent", GuestProtocol: 1}
	if h.failStart {
		h.failStart = false
		return errors.New("lost activation reply after start")
	}
	return nil
}
func (h *launchHostDouble) Observe(_ context.Context, attempt LaunchAttempt) (LaunchObservation, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.observations++
	if h.failObservation {
		return LaunchObservation{}, errors.New("unit observation temporarily unavailable")
	}
	observation, ok := h.processes[attempt.ID]
	if !ok {
		return LaunchObservation{Inactive: true, Reason: "unit-inactive"}, nil
	}
	return observation, nil
}
func (h *launchHostDouble) Stop(_ context.Context, attempt LaunchAttempt, force bool) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.hook != nil {
		h.hook("stop", attempt)
	}
	h.stops++
	h.forced = force
	delete(h.processes, attempt.ID)
	return nil
}

func canaryRegistry(t *testing.T) (*Registry, Machine, *launchHostDouble, *diskHostDouble, string) {
	t.Helper()
	r, machine, _, disks, state := diskRegistry(t)
	r.identities = &identityHostDouble{}
	host := &launchHostDouble{}
	r.launcher = host
	if _, err := r.PrepareRootDisk(t.Context(), machine.ID, 123); err != nil {
		_ = r.Close()
		t.Fatal(err)
	}
	if _, err := r.PrepareHostIdentity(t.Context(), machine.ID, 123); err != nil {
		_ = r.Close()
		t.Fatal(err)
	}
	return r, machine, host, disks, state
}

func TestCanaryCrash(t *testing.T) {
	t.Parallel()
	for _, failure := range []string{"intent", "prepared", "starting", "activation-reply", "running"} {
		t.Run(failure, func(t *testing.T) {
			t.Parallel()
			r, machine, host, disks, state := canaryRegistry(t)
			defer func() { _ = r.Close() }()
			before, err := r.DiskInventory(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			host.hook = func(action string, attempt LaunchAttempt) {
				items, err := r.Launches(t.Context())
				if err != nil || len(items) != 1 || items[0].ID != attempt.ID {
					t.Fatalf("native effect without durable launch: %+v %v", items, err)
				}
				want := map[string]string{"prepare": "planned", "start": "starting"}[action]
				if items[0].Stage != want {
					t.Fatalf("%s before %s publication: %+v", action, want, items[0])
				}
			}
			if failure == "activation-reply" {
				host.failStart = true
			} else {
				statement := "CREATE TRIGGER fail_launch BEFORE UPDATE ON launch_attempts WHEN NEW.stage='" + failure + "' BEGIN SELECT RAISE(ABORT,'publication unavailable'); END"
				if failure == "intent" {
					statement = "CREATE TRIGGER fail_launch BEFORE INSERT ON launch_attempts BEGIN SELECT RAISE(ABORT,'intent unavailable'); END"
				}
				if _, err := r.db.ExecContext(t.Context(), statement); err != nil {
					t.Fatal(err)
				}
			}
			requestID := strings.Repeat("c", 32)
			if _, err := r.StartBootstrapCanary(t.Context(), machine.ID, requestID, 456, false); err == nil {
				t.Fatal("interrupted operation reported ready")
			}
			retained, err := r.Launches(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			var originalID string
			if failure == "intent" {
				if len(retained) != 0 || host.preparations != 0 || host.activations != 0 {
					t.Fatalf("host effect without committed intent: %+v", retained)
				}
			} else {
				if len(retained) != 1 || retained[0].ActorUID != 456 || retained[0].Plan.Spec != machine.Spec {
					t.Fatalf("lost launch reservation: %+v", retained)
				}
				originalID = retained[0].ID
				if failure == "prepared" || failure == "starting" {
					if host.activations != 0 {
						t.Fatal("activated before starting intent committed")
					}
				} else if host.activations != 1 {
					t.Fatal("expected exactly one physical activation")
				}
			}
			if failure != "activation-reply" {
				if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER fail_launch"); err != nil {
					t.Fatal(err)
				}
			}
			identities, storage := r.identities, r.storage
			if err := r.Close(); err != nil {
				t.Fatal(err)
			}
			r, err = OpenRegistry(t.Context(), state)
			if err != nil {
				t.Fatal(err)
			}
			r.launcher, r.diskHost, r.identities, r.storage = host, disks, identities, storage
			ready, err := r.StartBootstrapCanary(t.Context(), machine.ID, requestID, 456, false)
			if err != nil || ready.Stage != "running" || ready.Process.GuestBootID == "" || (ready.Process.InvocationID == ready.ID || ready.Process.InvocationID != host.processes[ready.ID].InvocationID) || host.activations != 1 || host.preparations != 1 || originalID != "" && ready.ID != originalID {
				t.Fatalf("recovered launch: %+v %v, preparations %d activations %d", ready, err, host.preparations, host.activations)
			}
			after, err := r.DiskInventory(t.Context())
			if err != nil || !reflect.DeepEqual(before, after) {
				t.Fatalf("launch changed disk records: %+v %v", after, err)
			}
		})
	}
}

func TestCanaryOwnership(t *testing.T) {
	t.Parallel()
	r, machine, host, _, _ := canaryRegistry(t)
	defer func() { _ = r.Close() }()
	request := strings.Repeat("b", 32)
	first, err := r.StartBootstrapCanary(t.Context(), machine.ID, request, 123, false)
	if err != nil {
		t.Fatal(err)
	}
	var callers sync.WaitGroup
	for range 8 {
		callers.Go(func() {
			retry, err := r.StartBootstrapCanary(t.Context(), machine.ID, request, 123, false)
			if err != nil || retry.ID != first.ID || retry.Stage != "running" {
				t.Errorf("concurrent retry: %+v %v", retry, err)
			}
		})
	}
	callers.Wait()
	if host.activations != 1 {
		t.Fatal("duplicate activation")
	}
	// An agent outage must not erase the last verified guest boot identity.
	host.mu.Lock()
	originalProcess := host.processes[first.ID]
	unready := originalProcess
	unready.ControlReady = false
	unready.GuestBootID, unready.GuestVersion, unready.GuestProtocol = "", "", 0
	host.processes[first.ID] = unready
	host.mu.Unlock()
	if err := r.ReconcileLaunches(t.Context()); err != nil {
		t.Fatal(err)
	}
	retained, err := r.Launches(t.Context())
	if err != nil || (retained[0].Process.GuestBootID != originalProcess.GuestBootID || retained[0].Process.ControlReady) {
		t.Fatalf("agent outage erased verified guest identity: %+v %v", retained, err)
	}
	host.mu.Lock()
	host.processes[first.ID] = originalProcess
	host.mu.Unlock()
	if _, err := r.StartBootstrapCanary(t.Context(), machine.ID, strings.Repeat("d", 32), 123, false); !errors.Is(err, ErrLaunchConflict) {
		t.Fatalf("second writer admitted: %v", err)
	}
	for _, failure := range []string{"unreachable", "different-unit", "different-guest"} {
		host.mu.Lock()
		original := host.processes[first.ID]
		host.failObservation = failure == "unreachable"
		changed := original
		if failure == "different-unit" {
			changed.InvocationID = strings.Repeat("f", 32)
		}
		if failure == "different-guest" {
			changed.GuestBootID = "new-guest"
		}
		host.processes[first.ID] = changed
		host.mu.Unlock()
		if err := r.ReconcileLaunches(t.Context()); err == nil {
			t.Fatalf("accepted %s process", failure)
		}
		if _, err := r.StartBootstrapCanary(t.Context(), machine.ID, strings.Repeat("e", 32), 123, false); !errors.Is(err, ErrLaunchConflict) {
			t.Fatalf("released writer lease after %s: %v", failure, err)
		}
		host.mu.Lock()
		host.failObservation = false
		host.processes[first.ID] = original
		host.mu.Unlock()
	}
	if err := r.ReconcileLaunches(t.Context()); err != nil {
		t.Fatal(err)
	}
	if host.activations != 1 {
		t.Fatal("reconciliation activated a VMM")
	}
	host.hook = func(action string, attempt LaunchAttempt) {
		if action != "stop" {
			t.Fatal("unexpected mutation after initial boot")
		}
		items, err := r.Launches(t.Context())
		if err != nil || items[0].Desired != "stopped" || items[0].Stage != "stopping" || !items[0].ForcedStop || items[0].StopActorUID != 789 {
			t.Fatalf("stop preceded durable intent: %+v %v", items, err)
		}
	}
	stopped, err := r.StopBootstrapCanary(t.Context(), machine.ID, true, 789)
	if err != nil || stopped.Stage != "stopped" || !host.forced || host.stops != 1 {
		t.Fatalf("owned stop: %+v %v", stopped, err)
	}
	host.hook = nil
	second, err := r.StartBootstrapCanary(t.Context(), machine.ID, strings.Repeat("e", 32), 123, false)
	if err != nil || second.ID == first.ID || second.Plan.UnitName == first.Plan.UnitName || second.Plan.JailRoot == first.Plan.JailRoot || host.activations != 2 {
		t.Fatalf("new boot generation: %+v %v", second, err)
	}
	if _, err := r.StopBootstrapCanary(t.Context(), machine.ID, false, 123); err != nil || host.forced {
		t.Fatalf("graceful stop used force: %v", err)
	}
}

func TestCanaryAdmissionAndPassiveReads(t *testing.T) {
	t.Parallel()
	r, machine, host, disks, _ := canaryRegistry(t)
	defer func() { _ = r.Close() }()
	client := registryTestClient(t, r)
	host.denyAdmission = true
	if _, err := client.StartBootstrapCanary(t.Context(), machine.ID, strings.Repeat("d", 32), false); err == nil || !strings.Contains(err.Error(), "launch-memory-unavailable") {
		t.Fatal("memory refusal lost its actionable classification", err)
	}
	items, err := client.Launches(t.Context())
	if err != nil || len(items) != 0 || host.preparations != 0 || host.activations != 0 {
		t.Fatalf("admission mutated launch state: %+v %v", items, err)
	}
	host.denyAdmission = false
	root, err := r.rootDisk(t.Context(), machine.ID)
	if err != nil {
		t.Fatal(err)
	}
	physical := disks.roots[root.ID]
	physical.GUID = "999999"
	disks.roots[root.ID] = physical
	if _, err := client.StartBootstrapCanary(t.Context(), machine.ID, strings.Repeat("d", 32), false); err == nil {
		t.Fatal("accepted replaced root volume")
	}
	physical.GUID = root.GUID
	disks.roots[root.ID] = physical
	ready, err := client.StartBootstrapCanary(t.Context(), machine.ID, strings.Repeat("d", 32), false)
	if err != nil || ready.ActorUID != uint32(os.Getuid()) || ready.Stage != "running" {
		t.Fatalf("Unix start: %+v %v", ready, err)
	}
	probes := host.observations
	if _, err := client.Launches(t.Context()); err != nil {
		t.Fatal(err)
	}
	if host.observations != probes || host.activations != 1 {
		t.Fatal("passive inventory probed or woke a guest")
	}
	if _, err := client.StopBootstrapCanary(t.Context(), machine.ID, false); err != nil {
		t.Fatal(err)
	}
	var stage string
	if err := r.db.QueryRowContext(t.Context(), "SELECT stage FROM launch_attempts WHERE id=?", ready.ID).Scan(&stage); err != nil || stage != "stopped" {
		t.Fatalf("Unix stop not committed: %s %v", stage, err)
	}
}

func TestCanaryInterruptedActivationIsObserved(t *testing.T) {
	t.Parallel()
	r, machine, host, _, _ := canaryRegistry(t)
	defer func() { _ = r.Close() }()
	host.failStart = true
	if _, err := r.StartBootstrapCanary(t.Context(), machine.ID, strings.Repeat("b", 32), 123, false); err == nil {
		t.Fatal("lost reply reported success")
	}
	for _, reason := range []string{"unit-inactive", "host-rebooted"} {
		items, err := r.Launches(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		active := items[len(items)-1]
		for _, item := range items {
			if !launchTerminal(item.Stage) {
				active = item
			}
		}
		host.mu.Lock()
		host.processes[active.ID] = LaunchObservation{Inactive: true, Reason: reason}
		host.mu.Unlock()
		if err := r.ReconcileLaunches(t.Context()); err != nil {
			t.Fatal(err)
		}
		items, err = r.Launches(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		for _, item := range items {
			if item.ID == active.ID && (item.Stage != "exited" || item.Process.Reason != reason) {
				t.Fatalf("inactive outcome not committed: %+v", item)
			}
		}
		if reason == "unit-inactive" {
			if _, err := r.StartBootstrapCanary(t.Context(), machine.ID, fmt.Sprintf("%032x", 2), 123, false); err != nil {
				t.Fatal(err)
			}
		}
	}
	if host.activations != 2 {
		t.Fatal("reconciliation started another guest")
	}
}

func TestCanaryAdmissionLostBeforeActivation(t *testing.T) {
	t.Parallel()
	r, machine, host, _, _ := canaryRegistry(t)
	defer func() { _ = r.Close() }()
	host.hook = func(action string, _ LaunchAttempt) {
		if action == "prepare" {
			host.denyAdmission = true
		}
	}
	if _, err := r.StartBootstrapCanary(t.Context(), machine.ID, strings.Repeat("e", 32), 123, false); err == nil {
		t.Fatal("activated after memory admission became unavailable")
	}
	items, err := r.Launches(t.Context())
	if err != nil || len(items) != 1 || items[0].Stage != "prepared" || host.preparations != 1 || host.activations != 0 {
		t.Fatalf("lost admission did not retain prepared intent: %v %v", items, err)
	}
	host.hook = nil
	stopped, err := r.StopBootstrapCanary(t.Context(), machine.ID, false, 123)
	if err != nil || stopped.Stage != "stopped" || host.stops != 0 {
		t.Fatalf("cancelling a prestart reservation sent a stop: %s %v", stopped.Stage, err)
	}
}

func (h *launchHostDouble) OpenControl(context.Context, LaunchAttempt) (net.Conn, error) {
	return nil, errors.New("no guest stream in lifecycle-only fixture")
}

func (*launchHostDouble) Supervisor(context.Context) (string, error) { return os.Executable() }
func (*launchHostDouble) BootLog(_ context.Context, a LaunchAttempt) (BootLog, error) {
	return BootLog{AttemptID: a.ID, MachineID: a.MachineID, LimitBytes: bootLogLimit, CaptureState: "unavailable"}, nil
}

func (h *launchHostDouble) ExitStatus(_ context.Context, attempt LaunchAttempt) (ExitStatus, error) {
	return ExitStatus{AttemptID: attempt.ID, MachineID: attempt.MachineID}, nil
}

func (h *launchHostDouble) Retire(ctx context.Context, attempt LaunchAttempt, force bool) (ProcessRetirementProof, error) {
	observed, err := h.Observe(ctx, attempt)
	if err != nil {
		return ProcessRetirementProof{}, err
	}
	if !observed.Inactive {
		if err := h.Stop(ctx, attempt, force); err != nil {
			return ProcessRetirementProof{}, err
		}
	}
	observed, err = h.Observe(ctx, attempt)
	if err != nil || !observed.Inactive {
		return ProcessRetirementProof{}, errors.Join(ErrMachineDestruction, err)
	}
	return ProcessRetirementProof{AttemptID: attempt.ID, MachineID: attempt.MachineID, AttemptHostBootID: attempt.HostBootID, HostBootID: attempt.HostBootID, UnitName: launchUnitName(attempt), UnitState: "inactive", CgroupState: "empty", ObservedAt: time.Now().UTC()}, nil
}

func (*launchHostDouble) ReviewFiles(_ context.Context, a LaunchAttempt) (LaunchFileCleanup, error) {
	return LaunchFileCleanup{AttemptID: a.ID, MachineID: a.MachineID, HostBootID: a.HostBootID, Jail: []CleanupFileIdentity{}, Retained: []CleanupFileIdentity{}}, nil
}
func (*launchHostDouble) RemoveFiles(context.Context, LaunchAttempt, LaunchFileCleanup) error {
	return nil
}
