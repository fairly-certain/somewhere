package firecracker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/backend"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
)

// These are declared CLI responses, not imported runtime authority. The real
// publication/clone admission owner has separate Unix/SQLite proof. This owner
// checks provider selection, retries and command adaptation across that boundary.
type adapterRunner struct {
	replies  map[string]any
	calls    []runner.Command
	mutation func(runner.Command) (any, error)
}

func (r *adapterRunner) Run(_ context.Context, q runner.Command) (runner.Result, error) {
	r.calls = append(r.calls, q)
	if len(q.Args) < 3 || q.Args[0] != "host" || q.Args[1] != "runtime" {
		return runner.Result{}, fmt.Errorf("unexpected process %v", q.Args)
	}
	var value any
	var err error
	var found bool
	value, found = r.replies[q.Args[2]]
	if !found && q.Args[2] == "application-restores" {
		value, found = []machined.PortableRestore{}, true
	}
	if !found {
		if r.mutation == nil {
			return runner.Result{}, fmt.Errorf("unexpected operation %s", q.Args[2])
		}
		value, err = r.mutation(q)
	}
	if err != nil {
		return runner.Result{}, err
	}
	data, err := json.Marshal(value)
	return runner.Result{Stdout: data}, err
}
func (*adapterRunner) Replace(runner.Command) error {
	return errors.New("unexpected process replacement")
}
func testProvider() Backend {
	return New(Options{Binary: "/test/forge", Socket: "/test/runtime.sock", HostAddress: "172.31.240.1"})
}
func declaredClone() machined.GenerationClone {
	m := machined.Machine{ID: strings.Repeat("c", 32), GuestUser: "example", Architecture: "amd64", Spec: machined.MachineSpec{Name: "int-9054", CPUs: 5, MemoryMiB: 1536, Purpose: machined.GenerationClonePurpose}}
	return machined.GenerationClone{ID: strings.Repeat("f", 32), CandidateID: strings.Repeat("d", 32), PublicationID: strings.Repeat("a", 32), Stage: "preparing", Machine: m, Request: machined.GenerationCloneRequest{RequestID: strings.Repeat("e", 32), Name: m.Spec.Name, CPUs: 5, MemoryMiB: 1536}}
}
func declaredObservation(c machined.GenerationClone, state string) machined.MachineObservations {
	return machined.MachineObservations{Machines: []machined.MachineObservation{{Machine: c.Machine, State: state}}}
}
func arg(q runner.Command, key string) string {
	for i, s := range q.Args {
		if s == key && i+1 < len(q.Args) {
			return q.Args[i+1]
		}
	}
	return ""
}

func TestPublishedCreationReplaysOriginalRequestBeforeNewHeadOrDefaults(t *testing.T) {
	c := declaredClone()
	ready := c
	ready.Stage = "ready"
	r := &adapterRunner{replies: map[string]any{"generation-clones": []machined.GenerationClone{c}, "observations": declaredObservation(c, "stopped"), "clone-application-base": ready}}
	item := backend.Instance{ID: c.Machine.ID, Name: c.Request.Name, State: "creating"}
	result, err := testProvider().EnsureCreated(t.Context(), r, backend.CreationRequest{Name: c.Request.Name, Source: Base, Existing: &item, CPUs: 16, MemoryMiB: 24576})
	if err != nil || !result.Recovered || result.MemoryMiB != 1536 {
		t.Fatal(result, err)
	}
	if len(r.calls) != 3 || r.calls[2].Args[2] != "clone-application-base" {
		t.Fatal("recovery read a newer head or skipped original clone", r.calls)
	}
	q := r.calls[2]
	if !slices.Contains(q.Args, c.PublicationID) || arg(q, "--request-id") != c.Request.RequestID || arg(q, "--cpus") != "5" || arg(q, "--memory-mib") != "1536" {
		t.Fatal("recovery changed original publication or limits", q.Args)
	}
	if q.Name != "/test/forge" || arg(q, "--socket") != "/test/runtime.sock" {
		t.Fatal("recovery bypassed selected host executable/socket", q)
	}
}
func TestApplicationInventoryDoesNotAdoptTechnicalOrRetiredGuests(t *testing.T) {
	c := declaredClone()
	retired := c
	retired.ID = strings.Repeat("1", 32)
	retired.Machine.ID = strings.Repeat("2", 32)
	retired.Machine.Spec.Name = "old-ticket"
	candidate := c
	candidate.ID = strings.Repeat("3", 32)
	candidate.Machine.ID = strings.Repeat("4", 32)
	candidate.Machine.Spec.Name = "verification"
	candidate.PublicationID = ""
	candidate.Machine.Spec.Purpose = machined.BaseVerificationPurpose
	observations := declaredObservation(c, "stopped")
	observations.Machines = append(observations.Machines, machined.MachineObservation{Machine: retired.Machine, State: "retired", Retirement: &machined.MachineRetirement{Machine: retired.Machine}}, machined.MachineObservation{Machine: candidate.Machine, State: "stopped"}, machined.MachineObservation{Machine: machined.Machine{ID: strings.Repeat("5", 32), Spec: machined.MachineSpec{Name: "reboot-fixture"}}, State: "running"})
	r := &adapterRunner{replies: map[string]any{"observations": observations, "generation-clones": []machined.GenerationClone{c, retired, candidate}, "application-base": machined.ApplicationBaseHead{Publication: &machined.BasePublication{ID: strings.Repeat("b", 32)}}}}
	result, err := testProvider().List(t.Context(), r)
	if err != nil || len(result) != 2 || result[0].Name != Base || result[0].State != "snapshot" || result[1].Name != c.Request.Name || result[1].State != "creating" {
		t.Fatal(result, err)
	}
	if len(r.calls) != 4 {
		t.Fatal("passive inventory performed extra work", r.calls)
	}
}
func TestRetiredNameGetsANewRequestAndCurrentPublishedSource(t *testing.T) {
	old := declaredClone()
	old.Stage = "ready"
	obs := declaredObservation(old, "retired")
	obs.Machines[0].Retirement = &machined.MachineRetirement{Machine: old.Machine}
	head := strings.Repeat("b", 32)
	r := &adapterRunner{replies: map[string]any{"generation-clones": []machined.GenerationClone{old}, "observations": obs, "application-base": machined.ApplicationBaseHead{Publication: &machined.BasePublication{ID: head}}, "network": machined.NetworkInventory{Topology: &machined.NetworkTopology{Stage: "topology-ready", Gateway: "172.31.240.1"}}}}
	r.mutation = func(q runner.Command) (any, error) {
		if q.Args[2] != "clone-application-base" {
			return nil, fmt.Errorf("unexpected mutation %v", q.Args)
		}
		if !slices.Contains(q.Args, head) || arg(q, "--request-id") == old.Request.RequestID || !validID(arg(q, "--request-id")) {
			t.Error("retired creation request was reused", q.Args)
		}
		fresh := old
		fresh.ID = strings.Repeat("6", 32)
		fresh.Machine.ID = strings.Repeat("7", 32)
		fresh.PublicationID = head
		fresh.Request.RequestID = arg(q, "--request-id")
		fresh.Request.CPUs = 3
		fresh.Request.MemoryMiB = 4096
		return fresh, nil
	}
	b := testProvider()
	b.options.ImportedBaseGenerations = []string{strings.Repeat("9", 32)}
	result, err := b.EnsureCreated(t.Context(), r, backend.CreationRequest{Name: old.Request.Name, Source: Base, CPUs: 3, MemoryMiB: 4096})
	if err != nil || result.Recovered || result.MemoryMiB != 4096 {
		t.Fatal(result, err)
	}
	if len(r.calls) != 5 || arg(r.calls[4], "--cpus") != "3" || arg(r.calls[4], "--memory-mib") != "4096" {
		t.Fatal("new generation lost explicit resource limits", r.calls)
	}
}
func TestColdStartRetryKeepsRetainedBootRequest(t *testing.T) {
	c := declaredClone()
	c.Stage = "ready"
	observed := declaredObservation(c, "starting")
	observed.Machines[0].AttemptID = strings.Repeat("8", 32)
	request := strings.Repeat("9", 32)
	launch := machined.LaunchAttempt{ID: observed.Machines[0].AttemptID, MachineID: c.Machine.ID, RequestID: request, Stage: "starting", Desired: "running"}
	r := &adapterRunner{replies: map[string]any{"observations": observed, "generation-clones": []machined.GenerationClone{c}, "application-base": machined.ApplicationBaseHead{}, "launches": []machined.LaunchAttempt{launch}}}
	r.mutation = func(q runner.Command) (any, error) {
		switch q.Args[2] {
		case "start":
			if arg(q, "--request-id") != request {
				t.Error("cold retry replaced its retained boot request", q.Args)
			}
			launch.Stage = "running"
			return launch, nil
		case "exec":
			if !slices.Contains(q.Args, "--ping") {
				t.Error("readiness probe executed a guest command")
			}
			return map[string]int{"protocol": 1}, nil
		}
		return nil, fmt.Errorf("unexpected operation %v", q.Args)
	}
	if err := testProvider().Start(t.Context(), r, c.Request.Name); err != nil {
		t.Fatal(err)
	}
	started, pinged := false, false
	for _, q := range r.calls {
		started = started || q.Args[2] == "start"
		pinged = pinged || (q.Args[2] == "exec" && slices.Contains(q.Args, "--ping"))
	}
	if !started || !pinged {
		t.Fatal("cold retry omitted original start or readiness", r.calls)
	}
}
func TestSavedResumeAndCaptureRetriesUseOriginalOperations(t *testing.T) {
	for _, action := range []string{"resume", "suspend"} {
		t.Run(action, func(t *testing.T) {
			c := declaredClone()
			c.Stage = "ready"
			observed := declaredObservation(c, "suspending")
			request := strings.Repeat("9", 32)
			observed.Machines[0].Suspension = &machined.SuspensionOperation{ID: strings.Repeat("8", 32), Stage: "planned"}
			replies := map[string]any{"observations": observed, "generation-clones": []machined.GenerationClone{c}, "application-base": machined.ApplicationBaseHead{}}
			if action == "resume" {
				observed.Machines[0].State = "resuming"
				observed.Machines[0].Resume = &machined.ResumeOperation{ID: strings.Repeat("7", 32), Stage: "loading"}
				replies["observations"] = observed
				replies["resumes"] = []machined.MachineResume{{ID: strings.Repeat("7", 32), MachineID: c.Machine.ID, RequestID: request}}
			} else {
				replies["suspensions"] = []machined.MachineSuspension{{ID: strings.Repeat("8", 32), Machine: c.Machine, RequestID: request}}
			}
			r := &adapterRunner{replies: replies, mutation: func(q runner.Command) (any, error) {
				if q.Args[2] == "exec" {
					return map[string]int{"protocol": 1}, nil
				}
				if q.Args[2] != action || arg(q, "--request-id") != request {
					t.Error("saved retry changed its operation", q.Args)
				}
				if action == "resume" {
					return machined.MachineResume{MachineID: c.Machine.ID, RequestID: request, Stage: "ready"}, nil
				}
				return machined.MachineSuspension{Machine: c.Machine, RequestID: request, Stage: "ready"}, nil
			}}
			if action == "resume" {
				if err := testProvider().Start(t.Context(), r, c.Request.Name); err != nil {
					t.Fatal(err)
				}
			} else {
				state, err := testProvider().Sleep(t.Context(), r, c.Request.Name)
				if err != nil || state != "suspended" {
					t.Fatal(state, err)
				}
			}
		})
	}
}

// refusingRunner fails one runtime operation the way the forge process does:
// a non-zero exit with the runtime's reply on stderr.
type refusingRunner struct {
	*adapterRunner
	operation, stderr string
}

func (r refusingRunner) Run(ctx context.Context, q runner.Command) (runner.Result, error) {
	if len(q.Args) > 2 && q.Args[2] == r.operation {
		r.calls = append(r.calls, q)
		return runner.Result{Stderr: []byte(r.stderr + "\n")}, errors.New("exit status 1")
	}
	return r.adapterRunner.Run(ctx, q)
}

func TestRefusedResumeNamesTheRuntimeCause(t *testing.T) {
	c := declaredClone()
	c.Stage = "ready"
	observed := declaredObservation(c, "suspended")
	observed.Machines[0].Suspension = &machined.SuspensionOperation{ID: strings.Repeat("8", 32), Stage: "ready"}
	reply := "Error: host runtime machine-resume-incomplete: " + machined.ErrResume.Error() + ": preflight: " + machined.ErrLaunchMemory.Error()
	r := refusingRunner{adapterRunner: &adapterRunner{replies: map[string]any{"observations": observed, "generation-clones": []machined.GenerationClone{c}, "application-base": machined.ApplicationBaseHead{}}}, operation: "resume", stderr: reply}
	err := testProvider().Start(t.Context(), r, c.Request.Name)
	if err == nil || err.Error() != "firecracker resume: exit status 1: "+reply {
		t.Fatal("wake failure lost the runtime's refusal cause", err)
	}
}

func TestRefusedSuspensionNamesTheRuntimeCause(t *testing.T) {
	c := declaredClone()
	c.Stage = "ready"
	observed := declaredObservation(c, "running")
	observed.Machines[0].AttemptID = strings.Repeat("9", 32)
	reply := "Error: host runtime machine-suspension-incomplete: " + machined.ErrSuspension.Error() + ": capture guest memory: " + machined.ErrLaunchMemory.Error() + ": available 3.00 GiB, reserve 2.00 GiB, needed 0.00 GiB, outstanding commitments 1.00 GiB"
	r := refusingRunner{adapterRunner: &adapterRunner{replies: map[string]any{"observations": observed, "generation-clones": []machined.GenerationClone{c}, "application-base": machined.ApplicationBaseHead{}}}, operation: "suspend", stderr: reply}
	state, err := testProvider().Sleep(t.Context(), r, c.Request.Name)
	if err == nil || state != "" || err.Error() != "firecracker suspend: exit status 1: "+reply {
		t.Fatal("sleep failure lost the runtime's refusal cause", state, err)
	}
}
func TestCheckedDeletionUsesReviewedIdentityAndExplicitForce(t *testing.T) {
	for _, source := range []string{"published", "imported", "generation"} {
		for _, changed := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/changed=%t", source, changed), func(t *testing.T) {
				c := declaredClone()
				b := testProvider()
				target := backend.Instance{ID: c.Machine.ID, Name: c.Request.Name, Username: c.Machine.GuestUser}
				clones := []machined.GenerationClone{c}
				if source == "imported" {
					c.Machine.Spec.Purpose = ""
					clones = nil
					b.options.ImportedMachineIDs = []string{target.ID}
				}
				if source == "generation" {
					c.PublicationID = ""
					c.CandidateID = ""
					c.Source = machined.DiskGeneration{ID: strings.Repeat("9", 32), Stage: "ready"}
					c.Request.GenerationID = c.Source.ID
					clones = []machined.GenerationClone{c}
					b.options.ImportedBaseGenerations = []string{c.Source.ID}
				}
				if changed {
					c.Machine.ID = strings.Repeat("8", 32)
					if source == "imported" {
						b.options.ImportedMachineIDs = append(b.options.ImportedMachineIDs, c.Machine.ID)
					} else {
						clones = []machined.GenerationClone{c}
					}
				}
				mutations := 0
				r := &adapterRunner{replies: map[string]any{"observations": declaredObservation(c, "stopped"), "generation-clones": clones}, mutation: func(q runner.Command) (any, error) {
					mutations++
					if q.Args[2] != "destroy" || !slices.Contains(q.Args, target.ID) || !slices.Contains(q.Args, "--force") {
						t.Error("deletion changed reviewed identity/policy", q.Args)
					}
					return machined.MachineDestructionReceipt{Force: true, Retirement: machined.MachineRetirement{Machine: c.Machine, RequestID: arg(q, "--request-id")}}, nil
				}}
				err := b.DeleteInstance(t.Context(), r, target, true)
				if changed {
					if err == nil || mutations != 0 {
						t.Fatal("reassigned target was destroyed", err, mutations)
					}
					return
				}
				if err != nil || mutations != 1 {
					t.Fatal(err, mutations)
				}
			})
		}
	}
}
