package machined

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/fairly-certain/somewhere/runtime/internal/runtimeimage"
)

// Physical API state is doubled; all ownership, grants and acknowledgements use
// the real Unix service and SQLite, including transactional failure injection.
type resumeHostDouble struct {
	physical                                 *launchHostDouble
	states                                   map[string]string
	files                                    map[string]ResumeFiles
	checks, copies, loads, runs, inspections int
	compatibilityError                       bool
	preflightError                           error
	failRunReply                             bool
	failClockReply                           bool
	clocks                                   int
	hook                                     func(string, LaunchAttempt)
}

func (h *resumeHostDouble) Preflight(_ context.Context, _ LaunchAttempt, _ SavedGeneration, a LaunchAttempt, _ []LaunchAttempt) error {
	h.checks++
	if h.hook != nil {
		h.hook("preflight", a)
	}
	if h.compatibilityError {
		return errors.New("CPU or VMM compatibility changed")
	}
	return h.preflightError
}
func (h *resumeHostDouble) PrepareFiles(_ context.Context, g SavedGeneration, a LaunchAttempt) (ResumeFiles, error) {
	if h.files == nil {
		h.files = map[string]ResumeFiles{}
	}
	if files, ok := h.files[a.ID]; ok {
		return files, nil
	}
	if h.hook != nil {
		h.hook("copy", a)
	}
	files := ResumeFiles{GenerationID: g.ID, AttemptID: a.ID, Memory: g.Artifacts.Memory, State: g.Artifacts.State}
	files.Memory.Inode += 100
	files.State.Inode += 100
	h.files[a.ID] = files
	h.copies++
	return files, nil
}
func (h *resumeHostDouble) Inspect(ctx context.Context, a LaunchAttempt) (resumeVMM, error) {
	h.inspections++
	observed, err := h.physical.Observe(ctx, a)
	if err != nil {
		return resumeVMM{}, err
	}
	if observed.Inactive {
		return resumeVMM{State: "inactive"}, nil
	}
	state := h.states[a.ID]
	if state == "" {
		state = "Not started"
	}
	observed.ControlReady = false
	return resumeVMM{State: state, Process: observed}, nil
}
func (h *resumeHostDouble) LoadPaused(_ context.Context, g SavedGeneration, a LaunchAttempt, files ResumeFiles) error {
	if validateResumeFiles(files, g, a.ID) != nil {
		return ErrResume
	}
	if h.states == nil {
		h.states = map[string]string{}
	}
	if h.states[a.ID] == "Paused" {
		return nil
	}
	if h.states[a.ID] != "" {
		return ErrResume
	}
	if h.hook != nil {
		h.hook("load", a)
	}
	// Loading RAM restores the captured guest boot identity. A fresh VMM
	// process does not imply a cold guest boot.
	h.physical.mu.Lock()
	process, ok := h.physical.processes[a.ID]
	if ok {
		process.GuestBootID = g.Artifacts.Compatibility.GuestBootID
		h.physical.processes[a.ID] = process
	}
	h.physical.mu.Unlock()
	if !ok {
		return ErrResume
	}
	h.states[a.ID] = "Paused"
	h.loads++
	return nil
}
func (h *resumeHostDouble) Run(_ context.Context, a LaunchAttempt) error {
	if h.states[a.ID] == "Running" {
		return nil
	}
	if h.states[a.ID] != "Paused" {
		return ErrResume
	}
	if h.hook != nil {
		h.hook("run", a)
	}
	h.states[a.ID] = "Running"
	h.runs++
	if h.failRunReply {
		h.failRunReply = false
		return errors.New("lost CPU run reply")
	}
	return nil
}

func (h *resumeHostDouble) SyncClock(_ context.Context, a LaunchAttempt) (ResumeClock, error) {
	h.clocks++
	if h.failClockReply {
		h.failClockReply = false
		return ResumeClock{}, errors.New("lost guest clock acknowledgement")
	}
	now := time.Now().UTC()
	return ResumeClock{AttemptID: a.ID, GuestBootID: a.Process.GuestBootID, ClockSource: "fixture", TargetUnixNS: now.UnixNano(), ObservedUnixNS: now.UnixNano(), HostBefore: now, HostAfter: now}, nil
}

func TestResumeUnixRetainsPairAndOneExecutionAuthorityAcrossLostRepliesAndRestart(t *testing.T) {
	t.Parallel()
	r, machine, physical, network, dns, firewall, directory := networkedCanaryRegistry(t)
	defer func() { _ = r.Close() }()
	client := registryTestClient(t, r)
	if _, err := client.StartMachine(t.Context(), machine.ID, strings.Repeat("1", 32)); err != nil {
		t.Fatal(err)
	}
	capture := &snapshotHostDouble{physical: physical}
	r.snapshots = capture
	suspended, err := client.SuspendMachine(t.Context(), machine.ID, strings.Repeat("2", 32))
	if err != nil {
		t.Fatal(err)
	}
	host := &resumeHostDouble{physical: physical}
	r.restorer = host
	storage, disks, identities, resolver := r.storage, r.diskHost, r.identities, r.resolver
	request := strings.Repeat("3", 32)
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_resume BEFORE INSERT ON machine_resumes BEGIN SELECT RAISE(ABORT,'resume intent unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ResumeMachine(t.Context(), machine.ID, request); err == nil || host.checks != 0 || physical.activations != 1 {
		t.Fatal("resume effects preceded committed generation ownership", err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_resume"); err != nil {
		t.Fatal(err)
	}
	host.compatibilityError = true
	if _, err := client.ResumeMachine(t.Context(), machine.ID, request); err == nil || host.copies != 0 || physical.activations != 1 {
		t.Fatal("incompatible resume changed the retained source", err)
	}
	operations, err := client.Resumes(t.Context())
	if err != nil || len(operations) != 1 || operations[0].Stage != "planned" {
		t.Fatal(operations, err)
	}
	operation := operations[0]
	host.compatibilityError = false
	disks.(*diskHostDouble).fail = "saved-root"
	if _, err := client.ResumeMachine(t.Context(), machine.ID, request); err == nil || host.copies != 0 {
		t.Fatal("changed root loaded retained RAM", err)
	}
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_load_ack BEFORE UPDATE ON machine_resumes WHEN NEW.stage='loaded' BEGIN SELECT RAISE(ABORT,'load acknowledgement unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	host.hook = func(phase string, a LaunchAttempt) {
		var stage, held, attempt string
		if err := r.db.QueryRowContext(t.Context(), "SELECT stage,attempt_id FROM machine_resumes WHERE id=?", operation.ID).Scan(&stage, &attempt); err != nil || attempt != a.ID {
			t.Error("native restore lacks committed attempt", phase, err)
		}
		if err := r.db.QueryRowContext(t.Context(), "SELECT state FROM machine_suspension_allocations WHERE machine_id=? AND suspension_id=?", machine.ID, suspended.ID).Scan(&held); err != nil || held != "held" {
			t.Error("native restore lacks writer exclusion", phase, err)
		}
		if phase == "load" && stage != "loading" {
			t.Error("RAM load preceded its bound process intent", stage)
		}
		if phase == "run" {
			var count int
			if err := r.db.QueryRowContext(t.Context(), "SELECT count(*) FROM machine_resume_authorities WHERE generation_id=? AND resume_id=? AND attempt_id=?", suspended.ID, operation.ID, a.ID).Scan(&count); err != nil || count != 1 || stage != "executing" {
				t.Error("CPU run lacks committed unique authority", stage, count, err)
			}
		}
	}
	if _, err := client.ResumeMachine(t.Context(), machine.ID, request); err == nil || host.loads != 1 || host.runs != 0 || host.copies != 1 || physical.activations != 2 {
		t.Fatal("lost load acknowledgement repeated or ran CPUs", err)
	}
	pending, err := client.Resumes(t.Context())
	if err != nil || pending[0].Stage != "loading" || pending[0].AttemptID != operation.AttemptID {
		t.Fatal(pending, err)
	}

	var beforeReconcile []byte
	if err := r.db.QueryRowContext(t.Context(), "SELECT record FROM launch_attempts WHERE id=?", operation.AttemptID).Scan(&beforeReconcile); err != nil {
		t.Fatal(err)
	}
	contacts := physical.observations
	if err := r.ReconcileLaunches(t.Context()); err != nil {
		t.Fatal("background reconciliation entered a retained restoration", err)
	}
	var afterReconcile []byte
	if err := r.db.QueryRowContext(t.Context(), "SELECT record FROM launch_attempts WHERE id=?", operation.AttemptID).Scan(&afterReconcile); err != nil || !reflect.DeepEqual(beforeReconcile, afterReconcile) || physical.observations != contacts {
		t.Fatal("background reconciliation touched an owned suspended restoration", err)
	}
	client.Close()
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	r, err = OpenRegistry(t.Context(), directory)
	if err != nil {
		t.Fatal(err)
	}
	r.launcher, r.network, r.networkServices, r.firewall, r.storage, r.diskHost, r.identities, r.resolver, r.snapshots, r.restorer = physical, network, dns, firewall, storage, disks, identities, resolver, capture, host
	client = registryTestClient(t, r)
	defer client.Close()
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_load_ack; CREATE TRIGGER deny_authority BEFORE INSERT ON machine_resume_authorities BEGIN SELECT RAISE(ABORT,'run authority unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ResumeMachine(t.Context(), machine.ID, request); err == nil || host.loads != 1 || host.runs != 0 {
		t.Fatal("CPU execution crossed a failed authority commit", err)
	}
	observed, err := client.ObserveMachines(t.Context())
	if err != nil || len(observed.Machines) != 1 || observed.Machines[0].State != "resuming" || observed.Machines[0].PhysicalState != "paused" || observed.Machines[0].Resume.Stage != "loaded" || observed.Machines[0].SnapshotReservationBytes != uint64(machine.Spec.MemoryMiB)<<20 {
		t.Fatal("paused restore observation woke or hid the source", observed, err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_authority"); err != nil {
		t.Fatal(err)
	}
	host.failRunReply = true
	if _, err := client.ResumeMachine(t.Context(), machine.ID, request); err == nil || host.loads != 1 || host.runs != 1 {
		t.Fatal("uncertain execution reply was acknowledged", err)
	}
	if _, err := client.StopMachine(t.Context(), machine.ID, true); err == nil {
		t.Fatal("unacknowledged resume released the writer exclusion")
	}
	host.failClockReply = true
	if _, err := client.ResumeMachine(t.Context(), machine.ID, request); err == nil || host.loads != 1 || host.runs != 1 {
		t.Fatal("unverified guest clock released restoration", err)
	}
	clockPending, err := client.Resumes(t.Context())
	if err != nil || clockPending[0].Stage != "executing" || !clockPending[0].ClockRequired || clockPending[0].Clock != nil {
		t.Fatal("unverified clock became a completion", clockPending, err)
	}
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_resume_ready BEFORE UPDATE ON machine_resumes WHEN NEW.stage='ready' BEGIN SELECT RAISE(ABORT,'resume publication unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ResumeMachine(t.Context(), machine.ID, request); err == nil || host.loads != 1 || host.runs != 1 {
		t.Fatal("lost execution reply reloaded or reran saved RAM", err)
	}
	var held string
	if err := r.db.QueryRowContext(t.Context(), "SELECT state FROM machine_suspension_allocations WHERE machine_id=?", machine.ID).Scan(&held); err != nil || held != "held" {
		t.Fatal("failed final transaction released exclusion", held, err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_resume_ready"); err != nil {
		t.Fatal(err)
	}
	ready, err := client.ResumeMachine(t.Context(), machine.ID, request)
	if err != nil || ready.Stage != "ready" || ready.Clock == nil || !ready.ClockRequired || ready.AttemptID != operation.AttemptID || ready.GenerationID != suspended.ID || host.loads != 1 || host.runs != 1 || physical.activations != 2 {
		t.Fatal("same process did not complete restoration", ready, err)
	}
	observed, err = client.ObserveMachines(t.Context())
	saved := uint64(suspended.Generation.Artifacts.Memory.Bytes + suspended.Generation.Artifacts.State.Bytes)
	if err != nil || observed.Machines[0].State != "running" || observed.Machines[0].Suspension != nil || observed.Machines[0].SnapshotReservationBytes != 0 || observed.Totals.SavedStateBytes != 2*saved {
		t.Fatal("consumed RAM or immutable mapping vanished from reporting", observed, err)
	}
	if _, err := client.ResumeMachine(t.Context(), machine.ID, strings.Repeat("4", 32)); err == nil || host.loads != 1 {
		t.Fatal("another request executed a consumed RAM generation")
	}
	next, err := client.SuspendMachine(t.Context(), machine.ID, strings.Repeat("5", 32))
	if err != nil || next.ID == suspended.ID {
		t.Fatal(next, err)
	}
	checks, loads, runs, inspections := host.checks, host.loads, host.runs, host.inspections
	replay, err := client.ResumeMachine(t.Context(), machine.ID, request)
	if err != nil || !reflect.DeepEqual(replay, ready) || host.checks != checks || host.loads != loads || host.runs != runs || host.inspections != inspections {
		t.Fatal("historical resume retry inspected or executed a newer generation", err)
	}
	if err := r.db.QueryRowContext(t.Context(), "SELECT suspension_id FROM machine_suspension_allocations WHERE machine_id=? AND state='held'", machine.ID).Scan(&held); err != nil || held != next.ID {
		t.Fatal("old resume released a newer suspension", held, err)
	}
}

func TestResumeAfterPossibleExecutionNeverLoadsAnotherProcess(t *testing.T) {
	t.Parallel()
	r, machine, physical, _, _, _, _ := networkedCanaryRegistry(t)
	defer func() { _ = r.Close() }()
	client := registryTestClient(t, r)
	defer client.Close()
	if _, err := client.StartMachine(t.Context(), machine.ID, strings.Repeat("a", 32)); err != nil {
		t.Fatal(err)
	}
	r.snapshots = &snapshotHostDouble{physical: physical}
	saved, err := client.SuspendMachine(t.Context(), machine.ID, strings.Repeat("b", 32))
	if err != nil {
		t.Fatal(err)
	}
	host := &resumeHostDouble{physical: physical, failRunReply: true}
	r.restorer = host
	request := strings.Repeat("c", 32)
	if _, err := client.ResumeMachine(t.Context(), machine.ID, request); err == nil || host.runs != 1 {
		t.Fatal("lost run reply returned success", err)
	}
	operations, err := client.Resumes(t.Context())
	if err != nil || len(operations) != 1 || operations[0].Stage != "executing" {
		t.Fatal(operations, err)
	}
	attempt, err := r.launchAttempt(t.Context(), operations[0].AttemptID)
	if err != nil {
		t.Fatal(err)
	}
	// External VMM death after an uncertain run acknowledgement is not evidence
	// that the saved RAM was never executed.
	if err := physical.Stop(t.Context(), attempt, true); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ResumeMachine(t.Context(), machine.ID, request); err == nil || host.loads != 1 || host.runs != 1 || physical.activations != 2 {
		t.Fatal("lost process re-executed saved RAM", err)
	}
	if _, err := client.ResumeMachine(t.Context(), machine.ID, strings.Repeat("d", 32)); err == nil || host.loads != 1 || physical.activations != 2 {
		t.Fatal("new request bypassed consumed execution authority", err)
	}
	captures, err := client.Suspensions(t.Context())
	if err != nil || len(captures) != 1 || !reflect.DeepEqual(captures[0], saved) {
		t.Fatal("failed restore lost the original disk/RAM generation", err)
	}
	if _, err := client.StartMachine(t.Context(), machine.ID, strings.Repeat("e", 32)); err == nil {
		t.Fatal("failed restoration silently became a cold boot")
	}
	observed, err := client.ObserveMachines(t.Context())
	if err != nil || observed.Machines[0].State != "unknown" || observed.Machines[0].Desired != "running" || observed.Totals.JournalReservationBytes != 0 || observed.Totals.SavedStateBytes == 0 {
		t.Fatal("lost execution process fabricated recovery or RAM use", observed, err)
	}
}

func TestResumeRefusesDiskDriftAfterLoadBeforeCPUAuthority(t *testing.T) {
	t.Parallel()
	r, machine, physical, _, _, _, _ := networkedCanaryRegistry(t)
	defer func() { _ = r.Close() }()
	client := registryTestClient(t, r)
	defer client.Close()
	if _, err := client.StartMachine(t.Context(), machine.ID, strings.Repeat("a", 32)); err != nil {
		t.Fatal(err)
	}
	r.snapshots = &snapshotHostDouble{physical: physical}
	saved, err := client.SuspendMachine(t.Context(), machine.ID, strings.Repeat("b", 32))
	if err != nil {
		t.Fatal(err)
	}
	host := &resumeHostDouble{physical: physical}
	r.restorer = host
	host.hook = func(phase string, _ LaunchAttempt) {
		if phase == "load" {
			r.diskHost.(*diskHostDouble).fail = "saved-root"
		}
	}
	if _, err := client.ResumeMachine(t.Context(), machine.ID, strings.Repeat("c", 32)); err == nil || host.loads != 1 || host.runs != 0 {
		t.Fatal("changed loaded disk acquired CPU execution authority", err)
	}
	operations, err := client.Resumes(t.Context())
	if err != nil || len(operations) != 1 || operations[0].Stage != "loaded" {
		t.Fatal("failed loaded disk lost its recovery boundary", operations, err)
	}
	var grants int
	if err := r.db.QueryRowContext(t.Context(), "SELECT count(*) FROM machine_resume_authorities").Scan(&grants); err != nil || grants != 0 {
		t.Fatal("disk drift consumed an execution grant", grants, err)
	}
	captures, err := client.Suspensions(t.Context())
	if err != nil || len(captures) != 1 || !reflect.DeepEqual(captures[0], saved) {
		t.Fatal("disk drift overwrote the saved generation", err)
	}
}

func TestResumeRefusalRecordsAndReturnsItsCause(t *testing.T) {
	t.Parallel()
	for _, refusal := range []struct {
		name, detail string
		arrange      func(*Registry, *resumeHostDouble)
	}{
		{"memory admission", "preflight: " + ErrLaunchMemory.Error(), func(_ *Registry, host *resumeHostDouble) {
			// The native preflight joins admitMemory's refusal into ErrResume.
			host.preflightError = errors.Join(ErrResume, ErrLaunchMemory)
		}},
		{"retained disk", "check the retained disk: interrupted after host effect", func(r *Registry, _ *resumeHostDouble) {
			r.diskHost.(*diskHostDouble).fail = "saved-root"
		}},
	} {
		t.Run(refusal.name, func(t *testing.T) {
			t.Parallel()
			r, machine, physical, _, _, _, _ := networkedCanaryRegistry(t)
			defer func() { _ = r.Close() }()
			client := registryTestClient(t, r)
			defer client.Close()
			if _, err := client.StartMachine(t.Context(), machine.ID, strings.Repeat("a", 32)); err != nil {
				t.Fatal(err)
			}
			r.snapshots = &snapshotHostDouble{physical: physical}
			if _, err := client.SuspendMachine(t.Context(), machine.ID, strings.Repeat("b", 32)); err != nil {
				t.Fatal(err)
			}
			host := &resumeHostDouble{physical: physical}
			r.restorer = host
			refusal.arrange(r, host)
			request := strings.Repeat("c", 32)
			_, err := client.ResumeMachine(t.Context(), machine.ID, request)
			want := "host runtime machine-resume-incomplete: " + ErrResume.Error() + ": " + refusal.detail
			if err == nil || err.Error() != want || host.copies != 0 || physical.activations != 1 {
				t.Fatalf("refused resume reply = %v, want %q", err, want)
			}
			operations, err := client.Resumes(t.Context())
			if err != nil || len(operations) != 1 || operations[0].Stage != "planned" || operations[0].ErrorCode != "machine-resume-incomplete" || operations[0].ErrorDetail != refusal.detail {
				t.Fatal("refused resume lost its cause", operations, err)
			}
			host.preflightError = nil
			resumed, err := client.ResumeMachine(t.Context(), machine.ID, request)
			if err != nil || resumed.ErrorDetail != "" {
				t.Fatal("a successful retry kept the earlier refusal", resumed, err)
			}
		})
	}
}

func TestResumeErrorDetailIsOneBoundedLine(t *testing.T) {
	t.Parallel()
	if got := refusalDetail(errors.Join(ErrResume, stepRefusal{step: "preflight", cause: errors.Join(ErrResume, ErrLaunchMemory)})); got != "preflight: "+ErrLaunchMemory.Error() {
		t.Fatal(got)
	}
	if got := refusalDetail(stepRefusal{step: "the VMM reported an unexpected state", cause: ErrResume}); got != "the VMM reported an unexpected state" {
		t.Fatal(got)
	}
	if !errors.Is(stepRefusal{step: "preflight", cause: ErrLaunchMemory}, ErrLaunchMemory) {
		t.Fatal("a refusal hid its cause from errors.Is")
	}
	long := refusalDetail(errors.New(strings.Repeat("é", refusalDetailLimit)))
	if len(long) > refusalDetailLimit || !strings.HasSuffix(long, "...") || !utf8.ValidString(long) || refusalDetail(errors.New(long)) != long {
		t.Fatal("unbounded or unstable detail", len(long))
	}
}

func TestResumeSlowInputReviewDoesNotBlockAnotherMachineStop(t *testing.T) {
	t.Parallel()
	r, machine, physical, _, _, _, _ := networkedCanaryRegistry(t)
	defer func() { _ = r.Close() }()
	client := registryTestClient(t, r)
	defer client.Close()
	if _, err := client.StartMachine(t.Context(), machine.ID, strings.Repeat("a", 32)); err != nil {
		t.Fatal(err)
	}
	other, err := client.CreateMachine(t.Context(), coldDefinition(machine, "resume-stop-peer", strings.Repeat("b", 32)))
	if err != nil {
		t.Fatal(err)
	}
	r.snapshots = &snapshotHostDouble{physical: physical}
	if _, err := client.SuspendMachine(t.Context(), machine.ID, strings.Repeat("c", 32)); err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	defer once.Do(func() { close(release) })
	physical.verifyArtifacts = func(ctx context.Context, _ []runtimeimage.Description) error {
		close(entered)
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	r.restorer = &resumeHostDouble{physical: physical}
	finished := make(chan error, 1)
	go func() {
		_, err := client.ResumeMachine(t.Context(), machine.ID, strings.Repeat("d", 32))
		finished <- err
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("resume did not reach native input review")
	}
	stopCtx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if _, err := client.StopMachine(stopCtx, other.Machine.ID, true); err != nil {
		t.Fatal("slow resume review blocked an unrelated stop", err)
	}
	once.Do(func() { close(release) })
	select {
	case err := <-finished:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("resume failed to finish after review")
	}
}
