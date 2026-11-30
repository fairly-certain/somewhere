package machined

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

type waitingRetirementHost struct {
	*launchHostDouble
	target           string
	entered, release chan struct{}
	once             sync.Once
}

type unavailableRetirementHost struct{ *launchHostDouble }

func (*unavailableRetirementHost) Retire(context.Context, LaunchAttempt, bool) (ProcessRetirementProof, error) {
	return ProcessRetirementProof{}, errors.New("graceful guest stop unavailable")
}

func (h *waitingRetirementHost) Retire(ctx context.Context, a LaunchAttempt, force bool) (ProcessRetirementProof, error) {
	if a.ID == h.target {
		h.once.Do(func() { close(h.entered) })
		select {
		case <-h.release:
		case <-ctx.Done():
			return ProcessRetirementProof{}, ctx.Err()
		}
	}
	return h.launchHostDouble.Retire(ctx, a, force)
}

// The real Unix and SQLite boundaries own intent, permanent exclusion, partial
// acknowledgements and recovery. Physical supervision is doubled in this test.
func TestProcessRetirementUnixLostAckKeepsExclusionAcrossRestart(t *testing.T) {
	r, machine, physical, _, _, _, directory := networkedCanaryRegistry(t)
	defer func() { _ = r.Close() }()
	first, err := r.StartMachine(t.Context(), machine.ID, strings.Repeat("a", 32), 123)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.StopMachine(t.Context(), machine.ID, true, 123); err != nil {
		t.Fatal(err)
	}
	second, err := r.StartMachine(t.Context(), machine.ID, strings.Repeat("b", 32), 123)
	if err != nil {
		t.Fatal(err)
	}
	other, err := r.DefineMachine(t.Context(), coldDefinition(machine, "zz-retirement-other", strings.Repeat("c", 32)), 123)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.StartMachine(t.Context(), other.Machine.ID, strings.Repeat("d", 32), 123); err != nil {
		t.Fatal(err)
	}
	waiting := &waitingRetirementHost{launchHostDouble: physical, target: second.ID, entered: make(chan struct{}), release: make(chan struct{})}
	defer func() {
		select {
		case <-waiting.release:
		default:
			close(waiting.release)
		}
	}()
	r.launcher = waiting
	client := registryTestClient(t, r)
	defer client.Close()
	held, err := client.ReserveMachineDestruction(t.Context(), machine.ID, strings.Repeat("e", 32))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_retirement_ack BEFORE UPDATE ON machine_process_retirements WHEN NEW.stage='inactive' BEGIN SELECT RAISE(ABORT,'lost final acknowledgement'); END"); err != nil {
		t.Fatal(err)
	}
	request := strings.Repeat("f", 32)
	result := make(chan error, 1)
	go func() { _, err := client.RetireMachineProcesses(t.Context(), held.ID, request, true); result <- err }()
	select {
	case <-waiting.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("retirement did not reach native boundary")
	}
	// A slow native stop must not hold the shared lifecycle admission lock.
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if stopped, err := client.StopMachine(ctx, other.Machine.ID, true); err != nil || stopped.Launch == nil || stopped.Launch.Stage != "stopped" {
		t.Fatal("native retirement blocked unrelated stop", stopped, err)
	}
	if _, err := client.AbandonMachineDestruction(ctx, held.ID); err == nil {
		t.Fatal("abandonment crossed committed retirement intent")
	}
	observed, err := client.ObserveMachines(ctx)
	if err != nil || observed.Machines[0].Machine.ID != machine.ID || observed.Machines[0].State != "destroying" || observed.Machines[0].PhysicalState != "running" || observed.Machines[0].ProcessRetirement == nil {
		t.Fatal("observation hid destructive intent or physical state", observed, err)
	}
	close(waiting.release)
	if err := <-result; err == nil {
		t.Fatal("lost acknowledgement was reported as success")
	}
	items, err := client.ProcessRetirements(t.Context())
	if err != nil || len(items) != 1 || items[0].Stage != "stopping" || len(items[0].Proofs) != 2 {
		t.Fatal("lost acknowledgement erased checked generations", items, err)
	}
	checked := map[string]bool{}
	for _, proof := range items[0].Proofs {
		checked[proof.AttemptID] = true
	}
	if !checked[first.ID] || !checked[second.ID] {
		t.Fatal("retirement skipped an earlier terminal generation")
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_retirement_ack"); err != nil {
		t.Fatal(err)
	}
	client.Close()
	old := r
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	r, err = OpenRegistry(t.Context(), directory)
	if err != nil {
		t.Fatal(err)
	}
	r.storage, r.diskHost, r.identities, r.launcher = old.storage, old.diskHost, old.identities, physical
	r.network, r.networkServices, r.firewall, r.resolver = old.network, old.networkServices, old.firewall, old.resolver
	client = registryTestClient(t, r)
	defer client.Close()
	before := physical.stops
	complete, err := client.RetireMachineProcesses(t.Context(), held.ID, request, true)
	if err != nil || complete.Stage != "inactive" || len(complete.Proofs) != 2 || physical.stops != before || complete.ID != items[0].ID {
		t.Fatal("retry repeated a native stop or changed its operation", complete, err)
	}
	again, err := client.RetireMachineProcesses(t.Context(), held.ID, request, true)
	if err != nil || !reflect.DeepEqual(again, complete) {
		t.Fatal("completed replay changed original checked evidence", again, err)
	}
	if _, err := client.RetireMachineProcesses(t.Context(), held.ID, request, false); err == nil {
		t.Fatal("retry changed immutable stop policy")
	}
	if _, err := client.RetireMachineProcesses(t.Context(), held.ID, strings.Repeat("9", 32), true); err == nil {
		t.Fatal("new request replaced irreversible owner")
	}
	if _, err := client.AbandonMachineDestruction(t.Context(), held.ID); err == nil {
		t.Fatal("completed process phase became abandonable after restart")
	}
	if _, err := client.StartMachine(t.Context(), machine.ID, strings.Repeat("8", 32)); err == nil {
		t.Fatal("retirement reopened boot admission")
	}
	observed, err = client.ObserveMachines(t.Context())
	if err != nil || observed.Machines[0].State != "destroying" || observed.Machines[0].PhysicalState != "stopped" || observed.Machines[0].ProcessRetirement.Stage != "inactive" || observed.Totals.JournalReservationBytes != 0 {
		t.Fatal("process retirement claimed full destruction or retained RAM", observed, err)
	}
	if root, err := r.rootDisk(t.Context(), machine.ID); err != nil || root == nil || *root != *held.Root {
		t.Fatal("process retirement changed retained disk", root, err)
	}
}

func TestProcessRetirementDeniedIntentHasNoNativeStopAndCanBeAbandoned(t *testing.T) {
	t.Parallel()
	r, machine, physical, _, _ := canaryRegistry(t)
	defer func() { _ = r.Close() }()
	if _, err := r.StartBootstrapCanary(t.Context(), machine.ID, strings.Repeat("a", 32), 123, false); err != nil {
		t.Fatal(err)
	}
	held, err := r.ReserveMachineDestruction(t.Context(), machine.ID, strings.Repeat("b", 32), 123)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_retirement BEFORE INSERT ON machine_process_retirements BEGIN SELECT RAISE(ABORT,'intent unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.RetireMachineProcesses(t.Context(), held.ID, strings.Repeat("c", 32), 123, true); err == nil {
		t.Fatal("uncommitted native intent acknowledged")
	}
	items, err := r.ProcessRetirements(t.Context())
	if err != nil || len(items) != 0 || physical.stops != 0 {
		t.Fatal("native effects preceded durable intent", items, err)
	}
	if _, err := r.AbandonMachineDestruction(t.Context(), held.ID, 123); err != nil {
		t.Fatal("failed intent made exclusion irreversible", err)
	}
}

func TestProcessRetirementGracefulFailureRecoversAfterAdministrativeForcedStop(t *testing.T) {
	t.Parallel()
	r, machine, physical, _, _, _, _ := networkedCanaryRegistry(t)
	defer func() { _ = r.Close() }()
	if _, err := r.StartMachine(t.Context(), machine.ID, strings.Repeat("a", 32), 123); err != nil {
		t.Fatal(err)
	}
	held, err := r.ReserveMachineDestruction(t.Context(), machine.ID, strings.Repeat("b", 32), 123)
	if err != nil {
		t.Fatal(err)
	}
	r.launcher = &unavailableRetirementHost{physical}
	request := strings.Repeat("c", 32)
	if _, err := r.RetireMachineProcesses(t.Context(), held.ID, request, 123, false); err == nil {
		t.Fatal("unavailable graceful stop acknowledged")
	}
	items, err := r.ProcessRetirements(t.Context())
	if err != nil || len(items) != 1 || items[0].ErrorCode != "process-retirement-incomplete" || physical.stops != 0 {
		t.Fatal("failed native check lost retained error", items, err)
	}
	if _, err := r.StopMachine(t.Context(), machine.ID, true, 456); err != nil {
		t.Fatal("held failed phase blocked forced administrative recovery", err)
	}
	r.launcher = physical
	item, err := r.RetireMachineProcesses(t.Context(), held.ID, request, 123, false)
	if err != nil || item.Stage != "inactive" || item.ErrorCode != "" || item.Force || physical.stops != 1 || !physical.forced {
		t.Fatal("original graceful request could not finish after forced recovery", item, err)
	}
}

func TestNativeRetirementChecksCurrentKernelForEarlierHostBoot(t *testing.T) {
	t.Parallel()
	r, machine, _, _, directory := canaryRegistry(t)
	t.Cleanup(func() { _ = r.Close() })
	attempt, err := r.StartBootstrapCanary(t.Context(), machine.ID, strings.Repeat("a", 32), 123, false)
	if err != nil {
		t.Fatal(err)
	}
	attempt.HostBootID = "00000000-1111-2222-3333-444444444444"
	boot, err := currentHostBootID()
	if err != nil || boot == attempt.HostBootID {
		t.Fatal("unexpected host boot", err)
	}
	for _, kind := range []string{"absent", "query-error", "loaded-without-file", "inconsistent-absence", "queued"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			properties := "LoadState=not-found\nActiveState=inactive\nSubState=dead\nMainPID=0\nInvocationID=\nControlGroup=\nJob=0\n"
			var queryError error
			switch kind {
			case "query-error":
				properties, queryError = "", errors.New("permission denied")
			case "loaded-without-file":
				properties = strings.Replace(properties, "not-found", "loaded", 1)
			case "inconsistent-absence":
				properties = strings.Replace(properties, "ActiveState=inactive", "ActiveState=active", 1)
			case "queued":
				properties = strings.Replace(properties, "Job=0", "Job=19", 1)
			}
			response := runner.FakeResult{Result: runner.Result{Stdout: []byte(properties)}, Err: queryError}
			fake := &runner.Fake{Responses: []runner.FakeResult{response, response}}
			native := nativeLauncher{directory: directory, runner: fake}
			proof, err := native.Retire(t.Context(), attempt, true)
			if kind == "absent" {
				if err != nil || proof.HostBootID != boot || proof.AttemptHostBootID != attempt.HostBootID || proof.UnitState != "absent" || proof.CgroupState != "absent" || validateProcessRetirementProof(proof) != nil {
					t.Fatal("positive current-kernel absence rejected", proof, err)
				}
			} else if err == nil {
				t.Fatal("host boot shortcut accepted unproven kernel state", kind, proof)
			}
			if len(fake.Calls) == 0 {
				t.Fatal("earlier boot bypassed kernel inspection")
			}
			for _, command := range fake.Calls {
				if command.Name != "/usr/bin/systemctl" || len(command.Args) == 0 || command.Args[0] != "show" {
					t.Fatal("unknown or absent unit was mutated", command)
				}
			}
		})
	}
}

// cgroup.events is an external kernel format. A missing, duplicate or populated
// value must never certify that a collector and every descendant have exited.
func TestProcessRetirementCgroupEventsRequireOneEmptyPopulatedValue(t *testing.T) {
	t.Parallel()
	for _, value := range []string{"", "frozen 0\n", "populated 1\n", "populated 0\npopulated 0\n", "populated\n", "populated 0 1\n"} {
		if err := inactiveCgroupEvents([]byte(value)); err == nil {
			t.Fatalf("accepted unproven inactivity %q", value)
		}
	}
	if err := inactiveCgroupEvents([]byte("populated 0\nfrozen 0\n")); err != nil {
		t.Fatal(err)
	}
}
