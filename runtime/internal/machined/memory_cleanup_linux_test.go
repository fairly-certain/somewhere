package machined

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

type memoryCleanupDouble struct {
	review            func(memoryResources)
	remove            func(memoryResources, []MemoryCleanupSet)
	reviews, removals int
	lostReply         bool
}

func (h *memoryCleanupDouble) Review(_ context.Context, r memoryResources) ([]MemoryCleanupSet, error) {
	h.reviews++
	if h.review != nil {
		h.review(r)
	}
	return memoryCleanupBindings(r), nil
}
func (h *memoryCleanupDouble) Remove(_ context.Context, r memoryResources, sets []MemoryCleanupSet) error {
	h.removals++
	if h.remove != nil {
		h.remove(r, sets)
	}
	if h.lostReply {
		h.lostReply = false
		return errors.New("memory removed but acknowledgement lost")
	}
	return nil
}

// The primary lifecycle contract lives at the Unix destruction boundary. Real
// SQLite triggers test intent and publication; only native file effects double.
func TestMemoryCleanupUnixDestructionRetainsHistoryAcrossInterruptedRemoval(t *testing.T) {
	t.Parallel()
	r, machine, physical, network, dns, firewall, directory := networkedCanaryRegistry(t)
	defer func() { _ = r.Close() }()
	client := registryTestClient(t, r)
	if _, err := client.StartMachine(t.Context(), machine.ID, strings.Repeat("a", 32)); err != nil {
		t.Fatal(err)
	}
	snapshot := &snapshotHostDouble{physical: physical}
	r.snapshots = snapshot
	saved, err := client.SuspendMachine(t.Context(), machine.ID, strings.Repeat("b", 32))
	if err != nil {
		t.Fatal(err)
	}
	r.restorer = &resumeHostDouble{physical: physical}
	resumed, err := client.ResumeMachine(t.Context(), machine.ID, strings.Repeat("c", 32))
	if err != nil {
		t.Fatal(err)
	}
	snapshot.failedCapture = true
	if _, err := client.SuspendMachine(t.Context(), machine.ID, strings.Repeat("d", 32)); err == nil {
		t.Fatal("partial capture acknowledged")
	}
	operations, err := client.Suspensions(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var abandoned MachineSuspension
	for _, op := range operations {
		if op.ID != saved.ID {
			abandoned, err = client.AbandonSuspension(t.Context(), op.ID)
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	if abandoned.Stage != "abandoned" {
		t.Fatal("missing abandoned capture")
	}
	host := &memoryCleanupDouble{}
	r.memoryFiles = host
	host.review = func(resources memoryResources) {
		var stage string
		if err := r.db.QueryRowContext(t.Context(), "SELECT stage FROM machine_memory_cleanups WHERE machine_id=?", machine.ID).Scan(&stage); err != nil || stage != "reviewing" {
			t.Error("native review preceded durable operation", stage, err)
		}
		for _, a := range resources.Attempts {
			if !launchTerminal(a.Stage) {
				t.Error("memory review preceded process retirement", a.Stage)
			}
		}
		if len(resources.Captures) != 2 || len(resources.Resumes) != 1 || len(resources.Attempts) != 2 {
			t.Error("cleanup omitted retained producer or consumer", resources)
		}
	}
	host.remove = func(_ memoryResources, sets []MemoryCleanupSet) {
		pending, err := r.MemoryCleanups(t.Context())
		if err != nil || len(pending) != 1 || pending[0].Stage != "removing" || len(pending[0].Sets) != 5 || !reflect.DeepEqual(pending[0].Sets, sets) {
			t.Error("native deletion lacks complete durable plan", pending, err)
		}
	}
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_memory_plan BEFORE UPDATE ON machine_memory_cleanups WHEN NEW.stage='removing' BEGIN SELECT RAISE(ABORT,'removal intent unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	request := strings.Repeat("e", 32)
	if _, err := client.DestroyMachine(t.Context(), machine.ID, request, true); err == nil || host.removals != 0 {
		t.Fatal("deletion crossed failed intent", err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_memory_plan"); err != nil {
		t.Fatal(err)
	}
	host.lostReply = true
	if _, err := client.DestroyMachine(t.Context(), machine.ID, request, true); err == nil || host.removals != 1 {
		t.Fatal("lost memory reply acknowledged", err)
	}
	files, err := client.FileCleanups(t.Context())
	if err != nil || len(files) != 0 {
		t.Fatal("jail cleanup crossed incomplete memory release", files, err)
	}
	storage, identities, disks, resolver := r.storage, r.identities, r.diskHost, r.resolver
	client.Close()
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	r, err = OpenRegistry(t.Context(), directory)
	if err != nil {
		t.Fatal(err)
	}
	r.launcher, r.network, r.networkServices, r.firewall, r.storage, r.identities, r.diskHost, r.resolver, r.memoryFiles = physical, network, dns, firewall, storage, identities, disks, resolver, host
	client = registryTestClient(t, r)
	defer client.Close()
	// Publication failure keeps saved storage conservative after native absence.
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_memory_ready BEFORE UPDATE ON machine_memory_cleanups WHEN NEW.stage='ready' BEGIN SELECT RAISE(ABORT,'memory publication unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.DestroyMachine(t.Context(), machine.ID, request, true); err == nil {
		t.Fatal("failed memory publication acknowledged")
	}
	obs, err := client.ObserveMachines(t.Context())
	if err != nil || obs.Totals.SavedStateBytes == 0 || obs.Totals.UnknownSavedStateCount != 1 {
		t.Fatal("unpublished removal erased retained storage", obs, err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_memory_ready"); err != nil {
		t.Fatal(err)
	}
	complete, err := client.DestroyMachine(t.Context(), machine.ID, request, true)
	if err != nil {
		t.Fatal(err)
	}
	obs, err = client.ObserveMachines(t.Context())
	if err != nil || obs.Machines[0].State != "destroyed" || obs.Totals.SavedStateBytes != 0 || obs.Totals.UnknownSavedStateCount != 0 {
		t.Fatal("completed release retained phantom memory storage", obs, err)
	}
	history, err := client.MemoryCleanups(t.Context())
	if err != nil || len(history) != 1 || history[0].Stage != "ready" {
		t.Fatal(history, err)
	}
	if again, err := client.SuspendMachine(t.Context(), machine.ID, saved.RequestID); err != nil || !reflect.DeepEqual(again, saved) {
		t.Fatal("cleanup changed historical suspension", again, err)
	}
	if again, err := client.ResumeMachine(t.Context(), machine.ID, resumed.RequestID); err != nil || !reflect.DeepEqual(again, resumed) {
		t.Fatal("cleanup changed historical resume", again, err)
	}
	replacement, err := client.DefineMachine(t.Context(), DefineMachineRequest{RequestID: strings.Repeat("1", 32), Spec: machine.Spec})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.PrepareHostIdentity(t.Context(), replacement.Machine.ID); err != nil {
		t.Fatal(err)
	}
	reads, removals := host.reviews, host.removals
	again, err := client.DestroyMachine(t.Context(), machine.ID, request, true)
	if err != nil || !reflect.DeepEqual(again, complete) || host.reviews != reads || host.removals != removals {
		t.Fatal("terminal retry reached released memory identity", again, err)
	}
}

func memoryFilesystemFixture(t *testing.T) (nativeMemoryCleanup, memoryResources, string) {
	t.Helper()
	launcher, a, parent := cleanupFilesystemFixture(t)
	a.Plan.Spec.MemoryMiB = 512
	capture := MemoryCapture{ID: strings.Repeat("c", 32), SuspensionID: strings.Repeat("d", 32), MachineID: a.MachineID, Stage: "incomplete"}
	root := filepath.Join(launcher.directory, "memory-captures", capture.ID)
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "memory"), []byte("partial moved RAM"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(parent, "root", captureMemoryName(capture.ID)), []byte("unacknowledged source RAM"), 0o600); err != nil {
		t.Fatal(err)
	}
	return nativeMemoryCleanup{launcher}, memoryResources{Captures: []memoryCaptureResource{{capture, a}}}, root
}

// Real directory handles and inodes cover deletion risks separately from SQL.
func TestMemoryCleanupFilesystemRetainsUnknownAndReplacementObjects(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"unknown", "symlink", "hardlink", "replacement", "changed-bytes", "unsafe-mode", "unknown-source-candidate", "foreign-plan-path"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			n, resources, root := memoryFilesystemFixture(t)
			sets, err := n.inspect(t.Context(), resources, nil)
			if err != nil {
				t.Fatal(err)
			}
			memory := filepath.Join(root, "memory")
			outside := filepath.Join(t.TempDir(), "preserved")
			switch kind {
			case "unknown":
				err = os.WriteFile(filepath.Join(root, "foreign"), []byte("must remain"), 0o600)
			case "symlink":
				if err = os.Rename(memory, outside); err == nil {
					err = os.Symlink(outside, memory)
				}
			case "hardlink":
				err = os.Link(memory, outside)
			case "replacement":
				if err = os.Rename(memory, outside); err == nil {
					err = os.WriteFile(memory, []byte("partial moved RAM"), 0o600)
				}
			case "changed-bytes":
				err = os.WriteFile(memory, []byte("changed RAM"), 0o600)
			case "unsafe-mode":
				err = os.Chmod(memory, 0o666)
			case "unknown-source-candidate":
				err = os.WriteFile(filepath.Join(resources.Captures[0].Source.Plan.JailRoot, "save-"+strings.Repeat("f", 32)+"-memory"), []byte("foreign"), 0o600)
			case "foreign-plan-path":
				name := "preserved-outside-memory"
				err = os.WriteFile(filepath.Join(n.directory, name), []byte("not a RAM resource"), 0o600)
				if err == nil {
					state, openErr := os.OpenRoot(n.directory)
					if openErr != nil {
						t.Fatal(openErr)
					}
					mount, mountErr := cleanupRootMount(state)
					if mountErr != nil {
						t.Fatal(mountErr)
					}
					item, inspectErr := inspectCleanupFile(t.Context(), state, name, mount)
					_ = state.Close()
					if inspectErr != nil {
						t.Fatal(inspectErr)
					}
					sets[0].Files = append(sets[0].Files, item)
					slices.SortFunc(sets[0].Files, func(a, b CleanupFileIdentity) int { return strings.Compare(a.Path, b.Path) })
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := n.Remove(t.Context(), resources, sets); err == nil {
				t.Fatal("unsafe memory removal accepted", kind)
			}
			scratch := filepath.Join(resources.Captures[0].Source.Plan.JailRoot, captureMemoryName(resources.Captures[0].Capture.ID))
			if _, err := os.Lstat(scratch); err != nil {
				t.Fatal("partial removal preceded full graph validation", err)
			}
		})
	}
}
func TestMemoryCleanupFilesystemAdoptsUnlinkReplyWithoutRecreatingRAM(t *testing.T) {
	t.Parallel()
	n, resources, root := memoryFilesystemFixture(t)
	memory := filepath.Join(root, "memory")
	file, err := os.OpenFile(memory, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Truncate(257 << 20); err != nil {
		t.Fatal(err)
	}
	_ = file.Close()
	sets, err := n.inspect(t.Context(), resources, nil)
	if err != nil {
		t.Fatal("RAM exceeds generic boot-file limit but fits producer bound", err)
	}
	if err := os.Remove(memory); err != nil {
		t.Fatal(err)
	}
	if err := n.Remove(t.Context(), resources, sets); err != nil {
		t.Fatal("lost unlink reply did not recover", err)
	}
	if _, err := os.Stat(root); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("capture directory retained", err)
	}
	if err := n.Remove(t.Context(), resources, sets); err != nil {
		t.Fatal("completed native retry recreated or rejected removed files", err)
	}
	if _, err := os.Stat(resources.Captures[0].Source.Plan.JailRoot); err != nil {
		t.Fatal("memory phase deleted ordinary jail", err)
	}
}

// A wake that a stop released before it started a VMM loses its resume record
// to the next wake and may never have created a boot directory. Destruction
// must not refuse it, while a bound or started attempt still must have one.
func TestMemoryCleanupAcceptsReleasedWakeWithoutBootDirectory(t *testing.T) {
	t.Parallel()
	launcher, a, _ := cleanupFilesystemFixture(t)
	released := a
	released.ID = strings.Repeat("e", 32)
	released.Plan.ReviewID = released.ID
	released.ResumeGenerationID = strings.Repeat("f", 32)
	released.Desired = "stopped"
	n := nativeMemoryCleanup{launcher}
	sets, err := n.inspect(t.Context(), memoryResources{Attempts: []LaunchAttempt{released}}, nil)
	if err != nil || len(sets) != 0 {
		t.Fatal("released wake refused", sets, err)
	}
	bound := memoryResources{Attempts: []LaunchAttempt{released}, Resumes: []memoryResumeResource{{Resume: MachineResume{AttemptID: released.ID, Stage: "ready"}, Attempt: released}}}
	if _, err := n.inspect(t.Context(), bound, nil); err == nil {
		t.Fatal("bound attempt without boot directory accepted", err)
	}
	started := released
	started.Process.InvocationID = strings.Repeat("1", 32)
	if _, err := n.inspect(t.Context(), memoryResources{Attempts: []LaunchAttempt{started}}, nil); err == nil {
		t.Fatal("started attempt without boot directory accepted", err)
	}
}
