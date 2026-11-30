package machined

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// scaleRegistry holds retired machines, each with a run of launches, beside one
// stopped machine and one running machine with launches of their own. With pad,
// every launch record is padded to the size a networked launch's plan reaches on
// a real host, where the firewall and the lease table make it about 77 KB.
func scaleRegistry(t *testing.T, retired, launches int, pad bool) (*Registry, Machine, Machine, []Machine) {
	t.Helper()
	r, machine, _, _, _ := canaryRegistry(t)
	ctx := t.Context()
	n := 0
	request := func() string { n++; return fmt.Sprintf("%032x", n) }
	cycle := func(id string, times int) {
		for range times {
			if _, err := r.StartBootstrapCanary(ctx, id, request(), 123, false); err != nil {
				t.Fatal(err)
			}
			if _, err := r.StopBootstrapCanary(ctx, id, true, 123); err != nil {
				t.Fatal(err)
			}
		}
	}
	define := func(name string) Machine {
		created, err := r.DefineMachine(ctx, coldDefinition(machine, name, request()), 123)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := r.PrepareRootDisk(ctx, created.Machine.ID, 123); err != nil {
			t.Fatal(err)
		}
		if _, err := r.PrepareHostIdentity(ctx, created.Machine.ID, 123); err != nil {
			t.Fatal(err)
		}
		return created.Machine
	}
	gone := []Machine{}
	for i := range retired {
		m := define(fmt.Sprintf("retired-%03d", i))
		cycle(m.ID, launches)
		if _, err := r.DestroyMachine(ctx, m.ID, request(), 123, false); err != nil {
			t.Fatal(err)
		}
		gone = append(gone, m)
	}
	stopped := define("stopped")
	cycle(stopped.ID, launches)
	cycle(machine.ID, launches)
	if _, err := r.StartBootstrapCanary(ctx, machine.ID, request(), 123, false); err != nil {
		t.Fatal(err)
	}
	if pad {
		if _, err := r.db.ExecContext(ctx, "UPDATE launch_attempts SET record=json_set(record,'$.padding',?)", strings.Repeat("x", 76<<10)); err != nil {
			t.Fatal(err)
		}
	}
	return r, machine, stopped, gone
}

// A retired machine's launches are never read: a record the read would refuse
// leaves the observation whole, and the retired machine is still destroyed.
func TestMachineObservationsDoNotReadRetiredMachinesLaunches(t *testing.T) {
	t.Parallel()
	r, running, stopped, gone := scaleRegistry(t, 2, 2, false)
	defer func() { _ = r.Close() }()
	if _, err := r.db.ExecContext(t.Context(), "UPDATE launch_attempts SET record=json_set(record,'$.machine_id',?) WHERE machine_id IN (?,?)", strings.Repeat("e", 32), gone[0].ID, gone[1].ID); err != nil {
		t.Fatal(err)
	}
	result, err := r.ObserveMachines(t.Context())
	if err != nil || len(result.Machines) != 4 {
		t.Fatal("a retired machine's launch record reached the read", result, err)
	}
	for _, item := range result.Machines {
		switch item.Machine.ID {
		case running.ID:
			if item.State != "running" || item.Source != "live" || item.AttemptID == "" {
				t.Fatal("the running machine lost its launch", item)
			}
		case stopped.ID:
			if item.State != "stopped" || item.AttemptID == "" || item.Stage != "stopped" {
				t.Fatal("the stopped machine lost its last launch", item)
			}
		default:
			if item.State != "destroyed" || item.Retirement == nil || item.AttemptID != "" || item.MemoryCurrentBytes != nil {
				t.Fatal("a retired machine was observed as anything but destroyed", item)
			}
		}
	}
	// The same record on a machine that is not retired still fails the read closed.
	if _, err := r.db.ExecContext(t.Context(), "UPDATE launch_attempts SET record=json_set(record,'$.machine_id',?) WHERE machine_id=?", strings.Repeat("e", 32), stopped.ID); err != nil {
		t.Fatal(err)
	}
	r.observations = observationCache{}
	if _, err := r.ObserveMachines(t.Context()); err == nil {
		t.Fatal("a live machine's refused launch record was read past")
	}
}

// One machine's observation is the whole read's row for that machine, probes no
// other machine and totals that machine alone.
func TestMachineObservationOfOneMachineMatchesTheWholeRead(t *testing.T) {
	t.Parallel()
	r, running, stopped, gone := scaleRegistry(t, 1, 2, false)
	defer func() { _ = r.Close() }()
	client := registryTestClient(t, r)
	defer client.Close()
	whole, err := client.ObserveMachines(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	rows := map[string]MachineObservation{}
	for _, item := range whole.Machines {
		rows[item.Machine.ID] = item
	}
	host := r.launcher.(*launchHostDouble)
	for _, m := range []Machine{running, stopped, gone[0]} {
		probes := host.observations
		one, err := client.ObserveMachine(t.Context(), m.ID)
		if err != nil || len(one.Machines) != 1 {
			t.Fatal(m.Spec.Name, one, err)
		}
		got, want := one.Machines[0], rows[m.ID]
		if got.Machine != want.Machine || got.State != want.State || got.Desired != want.Desired || got.Source != want.Source || got.AttemptID != want.AttemptID || got.Reason != want.Reason || got.ControlReady != want.ControlReady {
			t.Fatal("one machine's observation differs from the whole read", got, want)
		}
		wantProbes := probes
		if m.ID == running.ID {
			wantProbes++
		}
		if host.observations != wantProbes {
			t.Fatal("one machine's observation probed another machine", m.Spec.Name, host.observations-probes)
		}
		// The whole read's totals leave retired machines out, and so does this.
		cpus := uint64(m.Spec.CPUs)
		if want.Retirement != nil {
			cpus = 0
		}
		if one.Totals.ConfiguredCPUs != cpus || one.Totals.JournalReservationBytes != want.JournalReservationBytes {
			t.Fatal("one machine's totals counted other machines", one.Totals)
		}
	}
	none, err := client.ObserveMachine(t.Context(), strings.Repeat("d", 32))
	if err != nil || len(none.Machines) != 0 || none.Machines == nil {
		t.Fatal("an unknown machine was not an empty observation", none, err)
	}
	for _, query := range []string{"machine=NOT-AN-ID", "machine=" + running.ID + "&machine=" + stopped.ID, "other=1", "machine=" + running.ID + "&other=1"} {
		var out MachineObservations
		err := client.request(t.Context(), http.MethodGet, "/v1/observations?"+query, nil, &out)
		var refusal *RuntimeError
		if !errors.As(err, &refusal) || refusal.Status != http.StatusBadRequest || refusal.Code != "invalid-observation-machine" {
			t.Fatal("a malformed observation query was accepted", query, err)
		}
	}
}

// A runtime without machine-observation-filter observes every machine, and the
// client keeps the one row; a filtered answer that holds another machine is
// refused.
func TestMachineObservationClientFallsBackAndRejectsAnotherMachine(t *testing.T) {
	r, running, stopped, _ := scaleRegistry(t, 0, 1, false)
	defer func() { _ = r.Close() }()
	for _, kind := range []string{"older-runtime", "another-machine"} {
		t.Run(kind, func(t *testing.T) {
			client := registryTestClient(t, r)
			defer client.Close()
			var paths []string
			client.http.Transport = runtimeResponseTransport{base: client.http.Transport, change: func(q *http.Request, response *http.Response) error {
				if q.URL.Path == "/v1/status" && kind == "older-runtime" {
					var status Status
					if err := json.NewDecoder(response.Body).Decode(&status); err != nil {
						return err
					}
					status.Capabilities = slices.DeleteFunc(status.Capabilities, func(c string) bool { return c == machineObservationFilterCapability })
					return replaceRuntimeResponse(response, status)
				}
				if q.URL.Path != "/v1/observations" {
					return nil
				}
				paths = append(paths, q.URL.RequestURI())
				if kind != "another-machine" {
					return nil
				}
				var result MachineObservations
				if err := json.NewDecoder(response.Body).Decode(&result); err != nil {
					return err
				}
				other := result.Machines[0]
				other.Machine.ID = stopped.ID
				result.Machines = append(result.Machines, other)
				return replaceRuntimeResponse(response, result)
			}}
			one, err := client.ObserveMachine(t.Context(), running.ID)
			if kind == "older-runtime" {
				if err != nil || len(one.Machines) != 1 || one.Machines[0].Machine.ID != running.ID || one.Machines[0].State != "running" || len(paths) != 1 || paths[0] != "/v1/observations" {
					t.Fatal("the fallback differs from the machine's row", one, paths, err)
				}
			} else if err == nil || one.Machines != nil || len(paths) != 1 || paths[0] != "/v1/observations?machine="+running.ID {
				t.Fatal("the client returned another machine's observation", one, paths, err)
			}
		})
	}
	client := registryTestClient(t, r)
	defer client.Close()
	if _, err := client.ObserveMachine(t.Context(), "not-a-machine"); !errors.Is(err, ErrMachineNotFound) {
		t.Fatal("the client sent a malformed machine", err)
	}
}

// The cost of the whole read and of one machine's read at the size of the host
// the live gates ran on in November 2026: 140 retired machines and two more,
// with six launches each, padded to the size of a real networked launch. It
// takes about a minute to build, so it runs only with SOMEWHERE_OBSERVATION_SCALE=1.
func TestMachineObservationCostAtGateScale(t *testing.T) {
	if os.Getenv("SOMEWHERE_OBSERVATION_SCALE") != "1" {
		t.Skip("SOMEWHERE_OBSERVATION_SCALE=1 measures the observation read at gate scale")
	}
	began := time.Now()
	r, running, _, _ := scaleRegistry(t, 140, 6, true)
	defer func() { _ = r.Close() }()
	t.Logf("built 142 machines and %d launches in %s", 6*142+1, time.Since(began).Round(time.Second))
	var whole, one time.Duration
	const rounds = 5
	for range rounds {
		r.observations = observationCache{}
		began := time.Now()
		result, err := r.ObserveMachines(t.Context())
		if err != nil || len(result.Machines) != 142 {
			t.Fatal(len(result.Machines), err)
		}
		whole += time.Since(began)
		began = time.Now()
		if result, err := r.ObserveMachine(t.Context(), running.ID); err != nil || len(result.Machines) != 1 {
			t.Fatal(result, err)
		}
		one += time.Since(began)
	}
	t.Logf("whole read %s, one machine %s (mean of %d)", whole/rounds, one/rounds, rounds)
}
