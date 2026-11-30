package firecracker

import (
	"encoding/json"
	"errors"
	"runtime"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capacity"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
)

func TestFirecrackerCapacityReportsOwnedPoolAndPreservesMemoryWhenItIsUnavailable(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux host memory reading")
	}
	for _, scenario := range []string{"observed", "unavailable", "invalid size"} {
		t.Run(scenario, func(t *testing.T) {
			pool := machined.StorageStatus{
				Store:       &machined.StoragePool{Stage: "ready", GUID: "42"},
				Observation: &machined.PoolObservation{GUID: "42", Health: "ONLINE", SizeBytes: 1000000, AllocatedBytes: 800000},
			}
			if scenario == "invalid size" {
				pool.Observation.SizeBytes = 0
			}
			data, err := json.Marshal(pool)
			if err != nil {
				t.Fatal(err)
			}
			storage := runner.FakeResult{Result: runner.Result{Stdout: data}}
			if scenario == "unavailable" {
				storage = runner.FakeResult{Err: errors.New("pool observation unavailable")}
			}
			fake := &runner.Fake{Responses: []runner.FakeResult{
				{Result: runner.Result{Stdout: []byte("Mem: 16000 10000 2000 0 4000 4500\n")}},
				storage,
				{Result: runner.Result{Stdout: []byte(`{"machines":[],"totals":{}}`)}},
			}}
			report, err := capacity.Read(t.Context(), fake, New(Options{Binary: "/test/forge"}))
			if err != nil || report.AvailableMiB != 4500 || report.Runtime == nil {
				t.Fatal(report, err)
			}
			if scenario != "observed" {
				if report.StorageTotal != 0 || !strings.Contains(report.Warning, "Storage usage unavailable") {
					t.Fatal(report)
				}
			} else if report.StorageTotal != 1000000 || report.StorageUsed != 800000 || report.Warning != "" {
				t.Fatal(report)
			}
		})
	}
}
